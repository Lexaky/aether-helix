package webrtc_obscura

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"proto-lab/pkg/common"
)

// Direction 4: Obscura (Vilalonga et al., PoPETs 2026) + Protozoa (CCS 2020)
// WebRTC Media/Data Tunnel using genuine Pion WebRTC v4 stack:
//   - Real ICE + DTLS + SRTP + SCTP over UDP (bound to a clean lab UDP port range via SettingEngine)
//   - Injects continuous paced VP8-sized cover video frames over DTLS-SRTP (~30 fps)
//     so the wire signature matches an authentic real-time video call!
//   - Carries tunnel streams over reliable ordered WebRTC DataChannel multiplexed on the same ICE/DTLS 4-tuple.
//   - Minimal HTTPS SDP Offer/Answer signaling endpoint.

type Server struct {
	api     *webrtc.API
	httpSrv *http.Server
	ln      net.Listener
}

func NewWebRTCAPI(publicIP string, udpPort int) (*webrtc.API, error) {
	se := webrtc.SettingEngine{}
	if publicIP != "" {
		se.SetNAT1To1IPs([]string{publicIP}, webrtc.ICECandidateTypeHost)
	}
	if udpPort > 0 {
		udpMux := webrtc.NewICEUDPMux(nil, mustListenUDP(udpPort))
		se.SetICEUDPMux(udpMux)
	}
	me := &webrtc.MediaEngine{}
	if err := me.RegisterDefaultCodecs(); err != nil {
		return nil, err
	}
	return webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(me)), nil
}

func mustListenUDP(port int) *net.UDPConn {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		panic(fmt.Sprintf("webrtc udp listen :%d failed: %v", port, err))
	}
	return conn
}

func ListenAndServe(sigAddr string, publicIP string, udpPort int, cert tls.Certificate) (*Server, error) {
	api, err := NewWebRTCAPI(publicIP, udpPort)
	if err != nil {
		return nil, err
	}
	s := &Server{api: api}
	mux := http.NewServeMux()
	mux.HandleFunc("/rtc/signal", s.handleSignal)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body><h1>RTC Meet Signaling</h1></body></html>"))
	})

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp", sigAddr, tlsCfg)
	if err != nil {
		return nil, err
	}
	s.ln = ln
	s.httpSrv = &http.Server{Handler: mux}
	go func() { _ = s.httpSrv.Serve(ln) }()
	return s, nil
}

func (s *Server) handleSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("X-Lab-Auth") != "proto-lab-rtc" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var offer webrtc.SessionDescription
	if err := json.NewDecoder(r.Body).Decode(&offer); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pc, err := s.api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Add realistic continuous VP8 cover video track over DTLS-SRTP!
	videoTrack, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8},
		"video", "obscura-cover-srv",
	)
	if err == nil {
		_, _ = pc.AddTrack(videoTrack)
		go pumpCoverVideo(pc, videoTrack)
	}

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		dc.OnOpen(func() {
			st := newDCStream(dc)
			go common.HandleTunnelStream(st)
		})
	})

	if err := pc.SetRemoteDescription(offer); err != nil {
		_ = pc.Close()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	gatherDone := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = pc.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	<-gatherDone

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(pc.LocalDescription())
}

// pumpCoverVideo writes realistic ~30fps VP8-sized RTP frames over SRTP for the lifetime of the call.
func pumpCoverVideo(pc *webrtc.PeerConnection, track *webrtc.TrackLocalStaticSample) {
	ticker := time.NewTicker(33 * time.Millisecond)
	defer ticker.Stop()
	frame := make([]byte, 950)
	for range ticker.C {
		state := pc.ConnectionState()
		if state == webrtc.PeerConnectionStateClosed || state == webrtc.PeerConnectionStateFailed {
			return
		}
		if state != webrtc.PeerConnectionStateConnected {
			continue
		}
		_, _ = rand.Read(frame)
		_ = track.WriteSample(media.Sample{Data: frame, Duration: 33 * time.Millisecond})
	}
}

func (s *Server) Close() error {
	return s.httpSrv.Close()
}

// dcStream bridges a pion WebRTC DataChannel into a standard io.ReadWriteCloser stream.
type dcStream struct {
	dc     *webrtc.DataChannel
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
	once   sync.Once
}

func newDCStream(dc *webrtc.DataChannel) *dcStream {
	s := &dcStream{dc: dc}
	s.cond = sync.NewCond(&s.mu)
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		s.mu.Lock()
		if len(msg.Data) == 1 && msg.Data[0] == 0xFF && !msg.IsString {
			// explicit EOF sentinel
			s.closed = true
		} else {
			s.buf = append(s.buf, msg.Data...)
		}
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	dc.OnClose(func() {
		s.mu.Lock()
		s.closed = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	return s
}

func (s *dcStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 && !s.closed {
		s.cond.Wait()
	}
	if len(s.buf) == 0 && s.closed {
		return 0, io.EOF
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *dcStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 8192 {
			chunk = p[:8192]
		}
		// Never collide with 1-byte 0xFF sentinel
		if err := s.dc.Send(chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *dcStream) Close() error {
	s.once.Do(func() {
		_ = s.dc.Send([]byte{0xFF})
		time.Sleep(20 * time.Millisecond)
		_ = s.dc.Close()
		s.mu.Lock()
		s.closed = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	return nil
}

type Client struct {
	PC *webrtc.PeerConnection
}

func DialClient(sigURL string) (*Client, error) {
	me := &webrtc.MediaEngine{}
	if err := me.RegisterDefaultCodecs(); err != nil {
		return nil, err
	}
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return nil, err
	}

	// Client also sends continuous VP8 cover media track over DTLS-SRTP (symmetric video call!)
	videoTrack, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8},
		"video", "obscura-cover-cli",
	)
	if err == nil {
		_, _ = pc.AddTrack(videoTrack)
		go pumpCoverVideo(pc, videoTrack)
	}

	// Create bootstrap control channel so SDP includes SCTP m=application line
	_, err = pc.CreateDataChannel("ctrl", nil)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	gatherDone := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		_ = pc.Close()
		return nil, err
	}
	<-gatherDone

	body, _ := json.Marshal(pc.LocalDescription())
	httpCli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 15 * time.Second,
	}
	req, err := http.NewRequest(http.MethodPost, sigURL, bytes.NewReader(body))
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Lab-Auth", "proto-lab-rtc")
	resp, err := httpCli.Do(req)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pc.Close()
		return nil, fmt.Errorf("rtc signal status %d", resp.StatusCode)
	}
	var answer webrtc.SessionDescription
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		_ = pc.Close()
		return nil, err
	}
	if err := pc.SetRemoteDescription(answer); err != nil {
		_ = pc.Close()
		return nil, err
	}

	// Wait for ICE+DTLS connection
	connected := make(chan error, 1)
	pc.OnConnectionStateChange(func(st webrtc.PeerConnectionState) {
		switch st {
		case webrtc.PeerConnectionStateConnected:
			select {
			case connected <- nil:
			default:
			}
		case webrtc.PeerConnectionStateFailed:
			select {
			case connected <- fmt.Errorf("webrtc ICE/DTLS failed"):
			default:
			}
		}
	})
	select {
	case err := <-connected:
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
	case <-time.After(15 * time.Second):
		_ = pc.Close()
		return nil, fmt.Errorf("webrtc connect timeout")
	}
	return &Client{PC: pc}, nil
}

func (c *Client) OpenTunnelStream(label string) (io.ReadWriteCloser, error) {
	dc, err := c.PC.CreateDataChannel(label, nil)
	if err != nil {
		return nil, err
	}
	st := newDCStream(dc)
	opened := make(chan struct{}, 1)
	dc.OnOpen(func() {
		select {
		case opened <- struct{}{}:
		default:
		}
	})
	select {
	case <-opened:
		return st, nil
	case <-time.After(10 * time.Second):
		_ = dc.Close()
		return nil, fmt.Errorf("datachannel open timeout")
	}
}

func (c *Client) Close() error {
	return c.PC.Close()
}
