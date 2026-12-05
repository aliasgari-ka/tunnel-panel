package main

import (
	"os"
	"net"
	"testing"
	"time"
)

func waitPool(t *testing.T, peers *peerSlot, n int) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); peers.pool.size() < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d pooled connections ready, want %d", peers.pool.size(), n)
		}
	}
}

// New TCP flows take a pooled connection of their own, and the client opens the next one.
func TestPoolCarriesFlows(t *testing.T) {
	for _, transport := range []string{"tcpmux", "tcp", "wssmux"} {
		t.Run(transport, func(t *testing.T) {
			addr, peers := relayPairWith(t, transport, true, 0, func(c *config) { c.Pool = 4 })
			waitPool(t, peers, 4)
			for i := 0; i < 3; i++ {
				c, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				echoOnce(t, c, byte('a'+i))
			}
			if n := peers.pool.taken.Load(); n != 3 {
				t.Fatalf("%d flows went out on pooled connections, want 3", n)
			}
			waitPool(t, peers, 4) // refilled
		})
	}
}

// More new flows than pooled connections at once: the rest take the carriers, none fails.
func TestPoolRunsDry(t *testing.T) {
	addr, peers := relayPairWith(t, "tcpmux", true, 0, func(c *config) { c.Pool = 2 })
	waitPool(t, peers, 2)
	var flows []net.Conn
	for i := 0; i < 12; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		flows = append(flows, c)
	}
	for i, c := range flows {
		echoOnce(t, c, byte(i))
	}
	if n := peers.pool.taken.Load(); n < 2 || n == 12 {
		t.Fatalf("%d of 12 flows on pooled connections, want some (>= 2) but not all", n)
	}
}

// Pooled connections the server has held too long are not handed out (a middlebox may have
// forgotten them); the flow still goes through.
func TestPoolDropsOld(t *testing.T) {
	var p connPool
	a, b := net.Pipe()
	defer b.Close()
	p.put(a)
	p.conns[0].until = time.Now().Add(-time.Second)
	if p.take() != nil {
		t.Fatal("an old pooled connection was handed out")
	}
	if _, err := a.Write([]byte{1}); err == nil {
		t.Fatal("the old pooled connection was not closed")
	}
	addr, peers := relayPairWith(t, "tcpmux", true, 0, func(c *config) { c.Pool = 1 })
	waitPool(t, peers, 1)
	peers.pool.mu.Lock()
	peers.pool.conns[0].until = time.Now().Add(-time.Second)
	peers.pool.mu.Unlock()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoOnce(t, c, 'o')
	if peers.pool.taken.Load() != 0 {
		t.Fatal("the old pooled connection carried the flow")
	}
}

func TestPoolSetting(t *testing.T) {
	for pool, ok := range map[int]bool{0: true, 16: true, maxPool: true, maxPool + 1: false, -1: false} {
		c := config{Role: "client", Transport: "tcpmux", Address: "127.0.0.1:1", TokenEnv: "X", token: testSecret, Pool: pool,
			Routes: []route{{"s", "tcp", "127.0.0.1:80"}}}
		if err := c.validate(); (err == nil) != ok {
			t.Errorf("pool %d: %v", pool, err)
		}
	}
}

// Lifetimes are spread over poolIdle/4-poolIdle and stay below the client's own timeout; the
// sweep closes only the expired ones.
func TestPoolLife(t *testing.T) {
	lo, hi := poolIdle, time.Duration(0)
	for i := 0; i < 2000; i++ {
		l := poolLife()
		lo, hi = min(lo, l), max(hi, l)
	}
	if lo < poolIdle/4 || hi > poolIdle || hi-lo < poolIdle/2 || poolIdle >= poolClientIdle {
		t.Fatalf("lifetimes %v-%v not spread over %v-%v (client idle %v)", lo, hi, poolIdle/4, poolIdle, poolClientIdle)
	}
	var p connPool
	old, oldPeer := net.Pipe()
	fresh, freshPeer := net.Pipe()
	defer oldPeer.Close()
	defer freshPeer.Close()
	p.put(old)
	p.put(fresh)
	p.conns[0].until = time.Now().Add(-time.Second)
	p.sweep()
	if p.size() != 1 || p.conns[0].ch != fresh {
		t.Fatal("the sweep kept an expired connection or dropped a live one")
	}
	if _, err := old.Write([]byte{1}); err == nil {
		t.Fatal("the expired connection was not closed")
	}
}

// The wanted pool follows the rate of flows that take a pooled connection: at once on a rise,
// slowly on a fall, never below the configured stock nor above poolCeiling.
func TestPoolSizeFollowsRate(t *testing.T) {
	p := poolSize{floor: 8}
	var taken int64
	step := func(perSecond int) int {
		taken += int64(perSecond) / 4
		return p.next(taken, poolTick)
	}
	if n := step(0); n != 8 {
		t.Fatalf("quiet: %d, want the floor 8", n)
	}
	if n := step(100); n != 400 { // 100 flows/s x poolLead (4 s)
		t.Fatalf("100 flows/s: %d, want 400", n)
	}
	// the burst ends: the size falls slowly (poolDecay), not at once
	n := step(0)
	if n < 390 {
		t.Fatalf("right after a burst: %d, want ~400", n)
	}
	for i := 0; i < int(5*poolDecay/poolTick); i++ {
		n = step(0)
	}
	if n != 8 {
		t.Fatalf("long after the burst: %d, want the floor 8", n)
	}
	if n := step(100000); n != poolCeiling {
		t.Fatalf("flood: %d, want the ceiling %d", n, poolCeiling)
	}
}

// A stream of new flows makes the client keep many more pooled connections than the
// configured stock (xe107-de5: 32 ran dry under ~8,000 users).
func TestPoolGrowsWithNewFlows(t *testing.T) {
	addr, peers := relayPairWith(t, "tcpmux", true, 0, func(c *config) { c.Pool = 2 })
	waitPool(t, peers, 2)
	until := time.Now().Add(3 * time.Second)
	flows := 0
	for time.Now().Before(until) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		echoOnce(t, c, byte(flows))
		c.Close()
		flows++
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("%d flows, %d on pooled connections, stock now %d", flows, peers.pool.taken.Load(), peers.pool.size())
	// under qemu-user (CI's other CPUs, TP_EMULATED=1) every pooled connection's TLS handshake
	// runs ~10x slower, so the pool refills behind the flows: half is the bar there
	share := int64(9)
	if os.Getenv("TP_EMULATED") != "" {
		share = 5
	}
	if peers.pool.taken.Load() < int64(flows)*share/10 {
		t.Fatalf("only %d of %d flows found a pooled connection", peers.pool.taken.Load(), flows)
	}
	waitPool(t, peers, 100)
	if n := peers.pool.size(); n > serverPoolStock {
		t.Fatalf("stock %d above the server's %d", n, serverPoolStock)
	}
}

// The server keeps at most serverPoolStock idle pooled connections; the rest are refused.
func TestPoolServerStockBound(t *testing.T) {
	var p connPool
	var peers []net.Conn
	defer func() {
		for _, c := range peers {
			c.Close()
		}
	}()
	for i := 0; i < serverPoolStock; i++ {
		a, b := net.Pipe()
		peers = append(peers, a, b)
		if !p.put(a) {
			t.Fatalf("refused at %d", i)
		}
	}
	a, b := net.Pipe()
	peers = append(peers, a, b)
	if p.put(a) {
		t.Fatal("the stock grew past serverPoolStock")
	}
	if poolCeiling > serverPoolStock || clientDialing+maxCarriers > maxPreAuthPerSource {
		t.Fatal("client limits above the server's")
	}
}
