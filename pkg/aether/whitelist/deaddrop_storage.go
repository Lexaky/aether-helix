package whitelist

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// PROTOTYPE 5B: HELIX-DEADDROP CLOUD STORAGE (YANDEX DISK WEBDAV / S3 BUCKET)
//
// Inspired by CloudTransport (Brubaker et al., FOCI 2014) & WhiteTransport:
//   - Works out-of-the-box against Yandex Disk WebDAV (https://webdav.yandex.ru),
//     Yandex Object Storage (https://storage.yandexcloud.net), or any HTTP PUT/GET/DELETE store.
//   - Zero domestic VPS, zero custom domain, pure HTTPS 443 to whitelisted Russian storage!
//   - Uses pipelined concurrent chunk uploads/downloads (up to 256KB/chunk) with adaptive
//     backoff polling (15ms -> 300ms) and automatic DELETE cleanup after consumption.
// =============================================================================

type StorageDeadDropConfig struct {
	BaseURL      string        // e.g. "https://webdav.yandex.ru/helix-sync" or "https://storage.yandexcloud.net/<bucket>"
	AuthHeader   string        // e.g. "OAuth <token>" or "Basic <base64>" (optional for test buckets)
	SessionID    string        // Shared session name (HMAC-scoped with PSK)
	PSK          string        // Prevents object namespace guessing
	IsServer     bool          // false = Client writes c2s/ reads s2c/; true = inverse
	ChunkSize    int           // Max bytes per object PUT (default 128KB)
	MinPollDelay time.Duration // Active burst poll interval (default 15ms)
	MaxPollDelay time.Duration // Idle backoff cap (default 300ms)
	HTTPClient   *http.Client
}

type StorageDeadDropConn struct {
	cfg      StorageDeadDropConfig
	cli      *http.Client
	txPrefix string
	rxPrefix string

	txMu      sync.Mutex
	txSeq     uint64
	rxNextSeq atomic.Uint64
	rxQueue   *byteQueue

	closed    atomic.Bool
	stopCh    chan struct{}
	closeOnce sync.Once

	ObjectsPut atomic.Int64
	ObjectsGot atomic.Int64
}

func computeStorageNamespace(psk, sessionID, dir string) string {
	mac := hmac.New(sha256.New, []byte("helix-storage-v1:"+psk))
	mac.Write([]byte(sessionID + ":" + dir))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func DialStorageDeadDrop(cfg StorageDeadDropConfig) (*StorageDeadDropConn, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("storage deaddrop: BaseURL required")
	}
	if cfg.SessionID == "" {
		cfg.SessionID = "default"
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = 128 * 1024
	}
	if cfg.MinPollDelay <= 0 {
		// Wave C Anti-Abuse Fix: >=350ms backoff prevents 66 RPS floods & WebDAV HTTP 429 bans!
		cfg.MinPollDelay = 350 * time.Millisecond
	}
	if cfg.MaxPollDelay <= 0 {
		cfg.MaxPollDelay = 1500 * time.Millisecond
	}
	cli := cfg.HTTPClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	}
	txDir, rxDir := "c2s", "s2c"
	if cfg.IsServer {
		txDir, rxDir = "s2c", "c2s"
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	c := &StorageDeadDropConn{
		cfg:      cfg,
		cli:      cli,
		txPrefix: base + "/" + computeStorageNamespace(cfg.PSK, cfg.SessionID, txDir),
		rxPrefix: base + "/" + computeStorageNamespace(cfg.PSK, cfg.SessionID, rxDir),
		rxQueue:  newByteQueue(),
		stopCh:   make(chan struct{}),
	}
	c.rxNextSeq.Store(1)
	go c.pollRxLoop()
	return c, nil
}

func (c *StorageDeadDropConn) objectURL(prefix string, seq uint64) string {
	return fmt.Sprintf("%s_%012d.bin", prefix, seq)
}

func (c *StorageDeadDropConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, ErrTransportClosed
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > c.cfg.ChunkSize {
			n = c.cfg.ChunkSize
		}
		c.txMu.Lock()
		c.txSeq++
		seq := c.txSeq
		c.txMu.Unlock()

		url := c.objectURL(c.txPrefix, seq)
		req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(p[:n]))
		if err != nil {
			return written, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		if c.cfg.AuthHeader != "" {
			req.Header.Set("Authorization", c.cfg.AuthHeader)
		}
		resp, err := c.cli.Do(req)
		if err != nil {
			return written, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return written, fmt.Errorf("storage PUT %s failed: HTTP %d", url, resp.StatusCode)
		}
		c.ObjectsPut.Add(1)
		p = p[n:]
		written += n
	}
	return written, nil
}

func (c *StorageDeadDropConn) pollRxLoop() {
	delay := c.cfg.MinPollDelay
	for !c.closed.Load() {
		seq := c.rxNextSeq.Load()
		url := c.objectURL(c.rxPrefix, seq)
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return
		}
		if c.cfg.AuthHeader != "" {
			req.Header.Set("Authorization", c.cfg.AuthHeader)
		}
		resp, err := c.cli.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			data, rerr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			if rerr == nil && len(data) > 0 {
				c.rxQueue.Push(data)
				c.rxNextSeq.Add(1)
				c.ObjectsGot.Add(1)
				delay = c.cfg.MinPollDelay
				// Async garbage-collect consumed object from WebDAV/S3 bucket
				go c.deleteObject(url)
				continue
			}
		} else if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}

		select {
		case <-c.stopCh:
			return
		case <-time.After(delay):
			delay = min(delay*2, c.cfg.MaxPollDelay)
		}
	}
}

func (c *StorageDeadDropConn) deleteObject(url string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return
	}
	if c.cfg.AuthHeader != "" {
		req.Header.Set("Authorization", c.cfg.AuthHeader)
	}
	if resp, err := c.cli.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func (c *StorageDeadDropConn) Read(p []byte) (int, error)         { return c.rxQueue.Read(p) }
func (c *StorageDeadDropConn) LocalAddr() net.Addr                { return wlAddr{"storage-dd", c.cfg.SessionID} }
func (c *StorageDeadDropConn) RemoteAddr() net.Addr               { return wlAddr{"storage-dd", c.cfg.BaseURL} }
func (c *StorageDeadDropConn) SetReadDeadline(t time.Time) error  { c.rxQueue.SetReadDeadline(t); return nil }
func (c *StorageDeadDropConn) SetWriteDeadline(time.Time) error   { return nil }
func (c *StorageDeadDropConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }

func (c *StorageDeadDropConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopCh)
		c.rxQueue.Close(io.EOF)
	})
	return nil
}

// =============================================================================
// EMBEDDED IN-MEMORY WEBDAV/S3 BUCKET HTTP HANDLER (FOR E2E BENCHMARKS)
// =============================================================================

type MemoryObjectBucket struct {
	mu      sync.RWMutex
	objects map[string][]byte
}

func NewMemoryObjectBucket() *MemoryObjectBucket {
	return &MemoryObjectBucket{objects: make(map[string][]byte)}
}

func (b *MemoryObjectBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Path
	switch r.Method {
	case http.MethodPut:
		data, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		if err != nil {
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		b.objects[key] = data
		b.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet:
		b.mu.RLock()
		data, ok := b.objects[key]
		b.mu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	case http.MethodDelete:
		b.mu.Lock()
		delete(b.objects, key)
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
