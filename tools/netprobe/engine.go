package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/core"
)

// engineCold starts a fresh production ClientEngine with no remembered network profile and
// measures the time from Start to the first byte fetched through the tunnel.
func engineCold(cfg core.Config, target string, budget time.Duration) Result {
	res := Result{
		Test: "engine", Time: time.Now().UTC().Format(time.RFC3339), Target: target, Mode: cfg.DesyncMode,
	}
	var (
		mu       sync.Mutex
		attempts []string
	)
	start := time.Now()
	eng := core.NewClientEngine()
	eng.SetDialLogHook(func(r core.DialDecisionRecord) {
		if r.Kind != "attempt" {
			return
		}
		mode := r.ChosenArm.DesyncMode
		if mode == "" {
			mode = "none"
		}
		mu.Lock()
		attempts = append(attempts, fmt.Sprintf("%s/%s:%s@%.1fs", r.ChosenArm.Carrier, mode, r.EndPhase, time.Since(start).Seconds()))
		mu.Unlock()
	})
	if err := eng.Start(cfg); err != nil {
		res.Outcome, res.Err = "error", err.Error()
		return res
	}
	defer eng.Stop()

	first := make(chan error, 1)
	go func() {
		for {
			err := fetchFirstByte(eng, target)
			if err == nil || time.Since(start) > budget {
				first <- err
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	select {
	case err := <-first:
		res.Outcome = "pass"
		if err != nil {
			res.Outcome, res.Err = "error", err.Error()
		}
	case <-time.After(budget):
		res.Outcome = "timeout"
	}
	res.TotalMs = ms(time.Since(start))
	mu.Lock()
	res.Attempts = append([]string(nil), attempts...)
	mu.Unlock()
	return res
}

func fetchFirstByte(eng *core.ClientEngine, target string) error {
	st, err := eng.DialTarget(target)
	if err != nil {
		return err
	}
	defer st.Close()
	host, _, _ := strings.Cut(target, ":")
	if _, err := io.WriteString(st, "HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	_, err = io.ReadFull(st, make([]byte, 1))
	return err
}

// readConfig reads a client config from r (normally stdin, so that the PSK never lands in a file
// on the probed device or in its process list) and keeps the local proxy ports out of the way.
func readConfig(r io.Reader) (core.Config, error) {
	var cfg core.Config
	if err := json.NewDecoder(r).Decode(&cfg); err != nil {
		return cfg, err
	}
	cfg.SocksAddr, cfg.HTTPAddr = "127.0.0.1:0", "127.0.0.1:0"
	return cfg, nil
}
