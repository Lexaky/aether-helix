package mail_carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/emersion/go-imap/v2"
)

// ProbeResult describes a live IMAP mailbox connectivity, capability, and draft round-trip check.
type ProbeResult struct {
	OK           bool    `json:"ok"`
	Provider     string  `json:"provider"`
	ServerAddr   string  `json:"server_addr"`
	Username     string  `json:"username"`
	ConnectMs    float64 `json:"connect_ms"`
	DraftRTTMs   float64 `json:"draft_rtt_ms,omitempty"`
	TxFolder     string  `json:"tx_folder,omitempty"`
	RxFolder     string  `json:"rx_folder,omitempty"`
	SingleFolder bool    `json:"single_folder"`
	HasIdle      bool    `json:"has_idle"`
	HasLiteralP  bool    `json:"has_literal_plus"`
	HasUIDPlus   bool    `json:"has_uidplus"`
	Capabilities string  `json:"capabilities,omitempty"`
	Error        string  `json:"error,omitempty"`
}

// Probe performs an end-to-end IMAP login, capability discovery, folder check, and optional
// signed draft write -> read -> delete round-trip measurement.
func Probe(ctx context.Context, cfg Config, roundTripDraft bool) (*ProbeResult, error) {
	cfg = cfg.Normalized()
	res := &ProbeResult{
		Provider:   cfg.Provider,
		ServerAddr: cfg.ServerAddr,
		Username:   cfg.Username,
	}
	if err := cfg.Validate(); err != nil {
		res.Error = err.Error()
		return res, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	t0 := time.Now()
	sess, err := connectIMAPSession(ctx, cfg)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	defer sess.Close()
	res.ConnectMs = float64(time.Since(t0).Microseconds()) / 1000.0
	res.HasIdle = sess.hasCap(imap.CapIdle)
	res.HasLiteralP = sess.hasCap(imap.CapLiteralPlus)
	res.HasUIDPlus = sess.hasCap(imap.CapUIDPlus)
	res.Capabilities = formatCapsSummary(sess.caps)

	txFolder, rxFolder, single, err := sess.resolveFolders(ctx, false)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	res.TxFolder = txFolder
	res.RxFolder = rxFolder
	res.SingleFolder = single

	if roundTripDraft {
		tDraft := time.Now()
		key := deriveDirKey(cfg.PSK, cfg.Channel, "PROBE")
		pref := subjectTagPrefix(key, "PROBE")
		var cid [8]byte
		_, _ = rand.Read(cid[:])
		token := []byte("AETHER-MAIL-PROBE-OK")
		envBytes, err := encodeEnvelope(key, envelope{
			Flags:     FlagDATA,
			ConnID:    cid,
			Seq:       1,
			Timestamp: time.Now().Unix(),
			Payload:   token,
		})
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		subj := formatDraftSubject(pref, cid, 1)
		mimeBody := encodeDraftMIME(cfg.Username, subj, envBytes)

		uid, err := sess.appendDraft(ctx, txFolder, mimeBody, single)
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		if _, err := sess.selectMailbox(ctx, txFolder); err != nil {
			res.Error = err.Error()
			return res, err
		}
		minUID := imap.UID(1)
		if uid > 0 {
			minUID = uid
		}
		// R2-NC-18: Stream probe drafts one-by-one instead of buffering up to 48*4 MiB in memory.
		matched := false
		var delUIDs []imap.UID
		skip := make(map[imap.UID]struct{})
		_, _, _, err = sess.fetchDraftsStream(ctx, minUID, subj, false, skip, func(d fetchedDraft) bool {
			rawEnv, ok := decodeDraftMIME(d.Body)
			if !ok {
				return true
			}
			env, derr := decodeEnvelope(key, rawEnv)
			if derr != nil || env.ConnID != cid {
				return true
			}
			delUIDs = append(delUIDs, d.UID)
			if bytes.Equal(env.Payload, token) {
				matched = true
				return false
			}
			return true
		})
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		if len(delUIDs) > 0 {
			_ = sess.deleteDrafts(ctx, delUIDs)
		}
		if !matched {
			err := fmt.Errorf("mail probe: черновик записан в %q, но не найден при чтении", txFolder)
			res.Error = err.Error()
			return res, err
		}
		res.DraftRTTMs = float64(time.Since(tDraft).Microseconds()) / 1000.0
	}

	res.OK = true
	return res, nil
}
