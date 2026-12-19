package helix_crypto

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
)

func TestV76ScheduleDrivenSlotPacerDAITAMaxDecouplesWritesAndEmitsCover(t *testing.T) {
	const psk = "v76-obfsgen-slot-pacer-daita-max-psk"
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	schedCfg := morph.ScheduleConfig{
		MinSlotInterval:   4 * time.Millisecond,
		MaxSlotInterval:   12 * time.Millisecond,
		MaxIdleCoverSlots: 3,
	}
	errCh := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var err error
		srvSt, err = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
			StealthProfile: string(morph.ProfileDAITAMax),
		})
		errCh <- err
	}()
	cliSt, err := ClientHandshake(c, psk, Options{
		StealthProfile:       string(morph.ProfileDAITAMax),
		EnableScheduleDriven: true,
		ScheduleConfig:       schedCfg,
	})
	if err != nil {
		t.Fatalf("client hs: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server hs: %v", err)
	}
	defer cliSt.Close()
	defer srvSt.Close()

	// Continuously read on server so net.Pipe never blocks cover or data slots.
	expected := bytes.Repeat([]byte("ssh-keystroke-17b"), 12)
	gotCh := make(chan []byte, 1)
	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(expected))
		_, rerr := io.ReadFull(srvSt, buf)
		readErrCh <- rerr
		gotCh <- buf
	}()

	// Emit 12 tiny 17-byte interactive writes with an idle pause in between to exercise both
	// data slot coalescence/padding AND idle cover slot emission!
	for i := 0; i < 6; i++ {
		if _, err := cliSt.Write([]byte("ssh-keystroke-17b")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	time.Sleep(55 * time.Millisecond) // Let schedule-driven pacer emit >=1 idle cover slot!
	for i := 6; i < 12; i++ {
		if _, err := cliSt.Write([]byte("ssh-keystroke-17b")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if err := cliSt.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if rerr := <-readErrCh; rerr != nil {
		t.Fatalf("server ReadFull: %v", rerr)
	}
	if got := <-gotCh; !bytes.Equal(got, expected) {
		t.Fatalf("payload mismatch under schedule-driven DAITA-Max pacer")
	}
	if cliSt.ScheduledDataSlots.Load() == 0 {
		t.Fatalf("expected ScheduledDataSlots > 0, got 0")
	}
	if cliSt.ScheduledCoverSlots.Load() == 0 {
		t.Fatalf("expected ScheduledCoverSlots > 0 during idle gap, got 0")
	}
	t.Logf("PASS obfsgen DAITA-Max pacer: dataSlots=%d coverSlots=%d",
		cliSt.ScheduledDataSlots.Load(), cliSt.ScheduledCoverSlots.Load())
}

func TestV76ScheduleDrivenSlotPacerBalancedExitsToBulkBypass(t *testing.T) {
	const psk = "v76-obfsgen-slot-pacer-balanced-bypass-psk"
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	schedCfg := morph.ScheduleConfig{
		BalancedEarlyWindow: 60 * time.Millisecond,
		BalancedMaxSlots:    3,
		MinSlotInterval:     2 * time.Millisecond,
		MaxSlotInterval:     6 * time.Millisecond,
		MaxIdleCoverSlots:   1,
	}
	errCh := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var err error
		srvSt, err = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
			StealthProfile: string(morph.ProfileBalanced),
		})
		errCh <- err
	}()
	cliSt, err := ClientHandshake(c, psk, Options{
		StealthProfile:       string(morph.ProfileBalanced),
		EnableScheduleDriven: true,
		ScheduleConfig:       schedCfg,
	})
	if err != nil {
		t.Fatalf("client hs: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server hs: %v", err)
	}
	defer cliSt.Close()
	defer srvSt.Close()

	// Send initial chunks during early window + 256 KiB bulk AFTER early window expires
	bulk := bytes.Repeat([]byte("BULK-DATA-ZERO-DELAY-V76!"), 10240) // 256 KB
	early := []byte("early-window-message-0123456789")
	totalWant := append(append([]byte(nil), early...), bulk...)

	readErrCh := make(chan error, 1)
	got := make([]byte, len(totalWant))
	go func() {
		_, rerr := io.ReadFull(srvSt, got)
		readErrCh <- rerr
	}()

	if _, err := cliSt.Write(early); err != nil {
		t.Fatalf("early write: %v", err)
	}
	time.Sleep(85 * time.Millisecond) // Allow Balanced early window to finish and exit to bulk bypass!

	if _, err := cliSt.Write(bulk); err != nil {
		t.Fatalf("bulk write after bypass: %v", err)
	}
	if err := cliSt.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if rerr := <-readErrCh; rerr != nil {
		t.Fatalf("server read: %v", rerr)
	}
	if !bytes.Equal(got, totalWant) {
		t.Fatalf("data corruption across Balanced schedule -> bulk bypass transition!")
	}
	if cliSt.pacer != nil && cliSt.pacer.IsActive() {
		t.Fatalf("expected Balanced pacer to transition to inactive zero-delay bulk bypass")
	}
}
