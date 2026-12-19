package storm

import (
	"bytes"
	"testing"
)

func TestSTORMPriorityBypassAndProactiveRedundancy(t *testing.T) {
	sched := NewScheduler(DefaultConfig())
	// Fill P1 bulk queue first
	for i := 0; i < 10; i++ {
		sched.Enqueue(PlaneP1Bulk, []byte("bulk"))
	}
	// Enqueue one P0 packet -> MUST preempt all 10 bulk items
	sched.Enqueue(PlaneP0RealTime, []byte("voip"))
	item, ok := sched.Dequeue()
	if !ok || item.Plane != PlaneP0RealTime || !bytes.Equal(item.Payload, []byte("voip")) {
		t.Fatalf("expected P0 preemption, got %+v ok=%v", item, ok)
	}

	// Below loss threshold -> 1 packet; above loss threshold -> proactive redundancy (2 copies)
	sched.SetLossEWMA(0.01)
	if pkts := sched.NextP0Packet(100, make([]byte, 160)); len(pkts) != 1 {
		t.Fatalf("low loss: got %d copies, want 1", len(pkts))
	}
	sched.SetLossEWMA(0.06)
	pkts := sched.NextP0Packet(200, make([]byte, 160))
	if len(pkts) != 2 || !pkts[1].Redundant {
		t.Fatalf("high loss: expected 2 copies with redundant flag, got %+v", pkts)
	}

	// Partial-order delivery + dedup
	rx := NewP0Receiver()
	if !rx.Deliver(2, 82.0) {
		t.Fatal("seq 2 should deliver immediately (partial-order)")
	}
	if !rx.Deliver(1, 88.0) {
		t.Fatal("seq 1 should deliver out-of-order")
	}
	if rx.Deliver(1, 90.0) {
		t.Fatal("duplicate seq 1 should be suppressed")
	}
	sum := rx.Summary(3)
	if sum.Delivered != 2 || sum.DuplicatesDedup != 1 || sum.OutOfOrder != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Marshal round-trip
	raw := MarshalP0(pkts[1])
	dec, err := UnmarshalP0(raw)
	if err != nil || dec.Seq != pkts[1].Seq || !dec.Redundant || len(dec.Payload) != 160 {
		t.Fatalf("marshal/unmarshal mismatch: %+v err=%v", dec, err)
	}
}
