package main

import (
	"io"
	"net"
	"testing"
	"time"
)

// A slot's redials: quick after a carrier that ran fine, doubling while dials fail, never past
// reconnectMax, always spread by ±50 %.
func TestBackoff(t *testing.T) {
	var b backoff
	in := func(d, base time.Duration) {
		t.Helper()
		if d < base/2 || d >= base/2+base {
			t.Fatalf("wait %v outside %v ±50 %%", d, base)
		}
	}
	in(b.next(time.Hour), reconnectMin)
	in(b.next(time.Second), 2*reconnectMin)
	in(b.next(time.Second), 4*reconnectMin)
	for i := 0; i < 20; i++ {
		b.next(0)
	}
	in(b.next(0), reconnectMax)
	in(b.next(reconnectHealthy), reconnectMin)
}

// The client waits for pings by the server's rhythm: an older server (10 s) keeps the old
// 20 s, a newer one (2 s) lets a dead carrier be found in clientPingWait.
func TestPingWatch(t *testing.T) {
	var w pingWatch
	if w.wait() != heartbeat+setupTimeout {
		t.Fatalf("before any ping: %v", w.wait())
	}
	now := time.Now()
	w.seen(now)
	w.seen(now.Add(pingEvery))
	if w.wait() != clientPingWait {
		t.Fatalf("new server: %v, want %v", w.wait(), clientPingWait)
	}
	w.seen(now.Add(pingEvery + heartbeat))
	if w.wait() != heartbeat+setupTimeout {
		t.Fatalf("old server: %v", w.wait())
	}
	w.seen(now.Add(pingEvery + heartbeat + 5*time.Second)) // a pong held up 3 s by a busy carrier
	if got := w.wait(); got != 12*time.Second {
		t.Fatalf("slow ping: %v", got)
	}
}

// New flows avoid a carrier whose round trip grew far above the others'; among the rest the
// one with the fewest streams is picked, and unmeasured carriers count as fast.
func TestPickCarrierAvoidsSlow(t *testing.T) {
	mk := func(rtt time.Duration) *peer {
		p := &peer{}
		if rtt > 0 {
			p.rtt.add(rtt)
		}
		return p
	}
	fast, slow, fresh := mk(100*time.Millisecond), mk(900*time.Millisecond), mk(0)
	var next int
	for i := 0; i < 20; i++ {
		if got := pickCarrier([]*peer{fast, slow, fresh}, &next); got == slow {
			t.Fatal("picked the slow carrier")
		}
	}
	if got := pickCarrier([]*peer{slow}, &next); got != slow {
		t.Fatal("the only carrier must be used even when slow")
	}
	near := mk(220 * time.Millisecond) // within 2x + slowCarrier of 100 ms
	seen := map[*peer]bool{}
	for i := 0; i < 10; i++ {
		seen[pickCarrier([]*peer{fast, near}, &next)] = true
	}
	if !seen[near] || !seen[fast] {
		t.Fatal("carriers of similar round trip must share new flows")
	}
	if pickCarrier(nil, &next) != nil {
		t.Fatal("no carrier")
	}
}

func TestRTTStats(t *testing.T) {
	var r rttStats
	for i := 0; i < 50; i++ {
		r.add(100 * time.Millisecond)
	}
	srtt, jitter := r.get()
	if srtt != 100*time.Millisecond || jitter > time.Millisecond {
		t.Fatalf("steady 100 ms: srtt %v jitter %v", srtt, jitter)
	}
	for i := 0; i < 50; i++ {
		r.add(time.Duration(80+40*(i%2)) * time.Millisecond)
	}
	srtt, jitter = r.get()
	if srtt < 90*time.Millisecond || srtt > 110*time.Millisecond || jitter < 15*time.Millisecond {
		t.Fatalf("80/120 ms alternating: srtt %v jitter %v", srtt, jitter)
	}
}

// The server's heartbeat measures each carrier's round trip.
func TestHeartbeatMeasuresRTT(t *testing.T) {
	addr, peers := relayPairN(t, "tcpmux", true, 0, 2)
	waitCarriers(t, peers, 2)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoOnce(t, c, 1)
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		peers.mu.Lock()
		measured := 0
		for _, p := range peers.peers {
			if r, _ := p.rtt.get(); r > 0 {
				measured++
			}
		}
		peers.mu.Unlock()
		if measured == 2 {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("%d of 2 carriers measured", measured)
		}
	}
}

// A flow takes a pooled connection even while no carrier is up (all being redialed).
func TestPooledFlowWithoutCarrier(t *testing.T) {
	peers := &peerSlot{}
	server, client := net.Pipe()
	defer client.Close()
	if !peers.pool.put(server) {
		t.Fatal("pool refused")
	}
	ingress := tcpListen(t)
	defer ingress.Close()
	go serveTCP(ingress, route{ID: "stream", Network: "tcp"}, peers, make(chan struct{}, 4), time.Minute)
	c, err := net.Dial("tcp", ingress.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	want := routeHeader(route{ID: "stream", Network: "tcp"})
	got := make([]byte, len(want))
	if _, err := io.ReadFull(client, got); err != nil || string(got) != string(want) {
		t.Fatalf("route header on the pooled connection: %q %v", got, err)
	}
}
