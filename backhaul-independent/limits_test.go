package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"
	"time"
)

// relayPair starts a server and a client over transport and returns the server's TCP
// ingress for a route to an echo target that answers as data arrives (no FIN wait).
func relayPair(t testing.TB, transport string, secure bool, idle int) string {
	t.Helper()
	addr, _ := relayPairN(t, transport, secure, idle, 0)
	return addr
}

// relayPairN is relayPair with carriers mux carriers (0 = default); it also returns the
// server's carriers.
func relayPairN(t testing.TB, transport string, secure bool, idle, carriers int) (string, *peerSlot) {
	t.Helper()
	return relayPairWith(t, transport, secure, idle, func(c *config) { c.Carriers = carriers })
}

// relayPairWith is relayPairN with the client's config set by client.
func relayPairWith(t testing.TB, transport string, secure bool, idle int, client func(*config)) (string, *peerSlot) {
	t.Helper()
	serverTLS, clientTLS := testTLS(t)
	backbone, ingress, target := tcpListen(t), tcpListen(t), tcpListen(t)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); ingress.Close(); workers.Wait() })
	start := func(fn func()) { workers.Add(1); go func() { defer workers.Done(); fn() }() }
	sc := config{Role: "server", Transport: transport, Address: backbone.Addr().String(), token: testSecret, IdleTimeout: idle}
	cc := config{Role: "client", Transport: transport, Address: sc.Address, token: testSecret, IdleTimeout: idle,
		Routes: []route{{"stream", "tcp", target.Addr().String()}}}
	client(&cc)
	var sTLS, cTLS *tls.Config
	if secure {
		sTLS, cTLS = serverTLS, clientTLS
	}
	peers := &peerSlot{}
	slots := make(chan struct{}, maxFlows)
	start(func() {
		serveCarriers(ctx, backbone, sc, sTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
	})
	start(func() { serveTCP(ingress, route{ID: "stream", Network: "tcp"}, peers, slots, sc.idle()) })
	start(func() { runClient(ctx, cc, cTLS) })
	until := time.Now().Add(5 * time.Second)
	for peers.current() == nil {
		if time.Now().After(until) {
			t.Fatal("control channel did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ingress.Addr().String(), peers
}

// TestManyFlows: far more than the old 128-flow cap stay open at the same time.
func TestManyFlows(t *testing.T) {
	const n = 600
	for _, m := range []struct {
		tr     string
		secure bool
	}{{"wssmux", true}, {"tcpmux", true}, {"tcp", true}, {"wss", true}} {
		t.Run(m.tr, func(t *testing.T) {
			addr := relayPair(t, m.tr, m.secure, 0)
			conns := make([]net.Conn, n)
			var wg sync.WaitGroup
			errs := make(chan error, n)
			for i := range conns {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					c, err := net.DialTimeout("tcp", addr, 5*time.Second)
					if err != nil {
						errs <- err
						return
					}
					conns[i] = c
					c.SetDeadline(time.Now().Add(20 * time.Second))
					msg := []byte(fmt.Sprintf("flow-%04d", i))
					if _, err := c.Write(msg); err != nil {
						errs <- err
						return
					}
					got := make([]byte, len(msg))
					if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
						errs <- fmt.Errorf("flow %d: %q %v", i, got, err)
					}
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			// all n are still open: one more round trip on each
			for i, c := range conns {
				if _, err := c.Write([]byte{byte(i)}); err != nil {
					t.Fatalf("flow %d closed: %v", i, err)
				}
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err != nil || b[0] != byte(i) {
					t.Fatalf("flow %d second round: %v", i, err)
				}
				c.Close()
			}
		})
	}
}

// TestIdleTimeout: a flow that passes nothing either way is closed after idle_timeout,
// one that keeps talking is not.
func TestIdleTimeout(t *testing.T) {
	addr := relayPair(t, "wssmux", true, 1)
	quiet, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	busy, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	b := make([]byte, 1)
	for i := 0; i < 8; i++ { // 2 s of traffic every 250 ms
		busy.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := busy.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(busy, b); err != nil {
			t.Fatalf("busy flow closed at round %d: %v", i, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	quiet.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := quiet.Read(b); err == nil {
		t.Fatal("idle flow returned data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("idle flow was not closed")
	}
}

// TestPreAuthLimits: unauthenticated carriers are bounded per source and in all, and a
// slot comes back once released (twice releasing is harmless).
func TestPreAuthLimits(t *testing.T) {
	var p preAuth
	var rel []func()
	for i := 0; i < maxPreAuthPerSource; i++ {
		r, ok := p.take("192.0.2.1:1000")
		if !ok {
			t.Fatalf("slot %d refused", i)
		}
		rel = append(rel, r)
	}
	if _, ok := p.take("192.0.2.1:2000"); ok {
		t.Fatal("one source got more than maxPreAuthPerSource")
	}
	if r, ok := p.take("192.0.2.2:1"); !ok {
		t.Fatal("another source was refused")
	} else {
		r()
	}
	rel[0]()
	rel[0]()
	if _, ok := p.take("192.0.2.1:3000"); !ok {
		t.Fatal("released slot did not come back")
	}
	if p.by["192.0.2.1"] != maxPreAuthPerSource || p.total != maxPreAuthPerSource {
		t.Fatalf("counts %d/%d after double release", p.by["192.0.2.1"], p.total)
	}
	var q preAuth
	for i := 0; i < maxPreAuth; i++ {
		if _, ok := q.take(fmt.Sprintf("198.51.100.%d:%d", i%250, i)); !ok {
			t.Fatalf("global slot %d refused", i)
		}
	}
	if _, ok := q.take("203.0.113.9:1"); ok {
		t.Fatal("more than maxPreAuth unauthenticated carriers")
	}
}

// TestScannerDoesNotBlockPeer: idle connections from a scanner (no handshake) don't keep
// the real client from connecting, and are dropped after authTimeout.
func TestScannerDoesNotBlockPeer(t *testing.T) {
	serverTLS, _ := testTLS(t)
	backbone := tcpListen(t)
	sc := config{Role: "server", Transport: "tcpmux", Address: backbone.Addr().String(), token: testSecret}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peers := &peerSlot{}
	go serveCarriers(ctx, backbone, sc, serverTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
	var idle []net.Conn
	for i := 0; i < maxPreAuthPerSource+5; i++ {
		c, err := net.Dial("tcp", backbone.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	// the extra ones are refused at once
	refused := 0
	for _, c := range idle {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				refused++
			}
		}
	}
	if refused < 5 {
		t.Fatalf("only %d connections over the per-source limit were refused", refused)
	}
	// the held ones are dropped after authTimeout
	c := idle[0]
	c.SetReadDeadline(time.Now().Add(authTimeout + 3*time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("scanner got data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("unauthenticated carrier was not dropped")
	}
	if time.Since(start) > authTimeout+2*time.Second {
		t.Fatal("dropped too late")
	}
}

// TestSlowReadersDontStallOthers: users who stop reading a download hold their stream's
// window, not the whole carrier — another connection still gets through at once.
func TestSlowReadersDontStallOthers(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	backbone, ingress, target := tcpListen(t), tcpListen(t), tcpListen(t)
	zero := make([]byte, 64<<10)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				if b[0] == 'd' { // download: send until the peer is gone
					for {
						if _, err := c.Write(zero); err != nil {
							return
						}
					}
				}
				c.Write(b)
				io.Copy(c, c)
			}()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); ingress.Close(); workers.Wait() })
	start := func(fn func()) { workers.Add(1); go func() { defer workers.Done(); fn() }() }
	sc := config{Role: "server", Transport: "wssmux", Address: backbone.Addr().String(), token: testSecret}
	cc := config{Role: "client", Transport: "wssmux", Address: sc.Address, token: testSecret,
		Routes: []route{{"stream", "tcp", target.Addr().String()}}}
	peers := &peerSlot{}
	slots := make(chan struct{}, maxFlows)
	start(func() {
		serveCarriers(ctx, backbone, sc, serverTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
	})
	start(func() { serveTCP(ingress, route{ID: "stream", Network: "tcp"}, peers, slots, sc.idle()) })
	start(func() { runClient(ctx, cc, clientTLS) })
	for until := time.Now().Add(5 * time.Second); peers.current() == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("control channel did not become ready")
		}
	}
	// 12 users start a download and never read it (12 x 8 MB would have filled the old 32 MB)
	for i := 0; i < 12; i++ {
		c, err := net.Dial("tcp", ingress.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.(*net.TCPConn).SetReadBuffer(4 << 10)
		c.Write([]byte{'d'})
	}
	time.Sleep(2 * time.Second) // their windows fill
	c, err := net.Dial("tcp", ingress.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{'e', 'x'}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ex" {
		t.Fatalf("a new connection stalled behind the slow readers: %q %v", b, err)
	}
	if peers.current() == nil {
		t.Fatal("the carrier dropped")
	}
}

// TestMemoryPerFlow holds many idle flows open through the relay (both ends in this process)
// and measures the Go memory they take: heap in use plus goroutine stacks, per flow. Idle
// flows hold no relay buffer (they are lent only while data moves) and two goroutines per end.
// xe107-de5 grew by ~210 KB per flow on the Iran end alone.
func TestMemoryPerFlow(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	const n = 2000
	for _, m := range []struct {
		tr   string
		pool int
	}{{"tcpmux", 0}, {"tcpmux", 32}, {"wssmux", 0}, {"wssmux", 32}} {
		t.Run(fmt.Sprintf("%s-pool%d", m.tr, m.pool), func(t *testing.T) {
			serverTLS, clientTLS := testTLS(t)
			backbone, ingress, target := tcpListen(t), tcpListen(t), tcpListen(t)
			go func() {
				for {
					c, err := target.Accept()
					if err != nil {
						return
					}
					go func() { // answer once, then wait (a small buffer: the target is not measured)
						defer c.Close()
						var b [1]byte
						for {
							if _, err := c.Read(b[:]); err != nil {
								return
							}
							c.Write(b[:])
						}
					}()
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			var workers sync.WaitGroup
			t.Cleanup(func() { cancel(); ingress.Close(); workers.Wait() })
			start := func(fn func()) { workers.Add(1); go func() { defer workers.Done(); fn() }() }
			sc := config{Role: "server", Transport: m.tr, Address: backbone.Addr().String(), token: testSecret}
			cc := config{Role: "client", Transport: m.tr, Address: sc.Address, token: testSecret, Pool: m.pool,
				Routes: []route{{"stream", "tcp", target.Addr().String()}}}
			peers := &peerSlot{}
			slots := make(chan struct{}, maxFlows)
			start(func() {
				serveCarriers(ctx, backbone, sc, serverTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
			})
			start(func() { serveTCP(ingress, route{ID: "stream", Network: "tcp"}, peers, slots, sc.idle()) })
			start(func() { runClient(ctx, cc, clientTLS) })
			waitCarriers(t, peers, defaultCarriers)
			if m.pool > 0 {
				waitPool(t, peers, m.pool)
			}
			before := settledMemory()
			var conns []net.Conn
			defer func() {
				for _, c := range conns {
					c.Close()
				}
			}()
			for i := 0; i < n; i++ {
				c, err := net.Dial("tcp", ingress.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, c)
				// a byte each way first, so the flow has used (and given back) its buffers
				payload := bytes.Repeat([]byte{byte(i)}, 1)
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := c.Write(payload); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(c, payload); err != nil {
					t.Fatalf("flow %d: %v", i, err)
				}
			}
			time.Sleep(time.Second) // pooled connections refill
			after := settledMemory()
			if f := os.Getenv("BHI_HEAPPROF"); f != "" {
				w, _ := os.Create(f + "-" + m.tr + fmt.Sprint(m.pool))
				pprof.Lookup("heap").WriteTo(w, 0)
				w.Close()
				var s runtime.MemStats
				runtime.ReadMemStats(&s)
				t.Logf("stack %d KB per flow, heap %d KB per flow, goroutines %d", s.StackInuse/n>>10, s.HeapInuse/n>>10, runtime.NumGoroutine())
			}
			per := (after - before) / n
			t.Logf("%s pool %d: %d KB per idle flow (both ends, heap + stacks); %d on pooled connections", m.tr, m.pool, per>>10, peers.pool.taken.Load())
			// a pooled WebSocket flow also holds two WebSocket conns and their 1 KB readers
			// (amd64 ~53 KB; ppc64le 64; it was 264 with 64 KB buffers per conn)
			limit := uint64(64)
			if m.tr == "wssmux" && m.pool > 0 {
				limit = 80
			}
			if runtime.GOOS == "linux" && per > limit<<10 {
				t.Fatalf("%d KB per idle flow, want at most %d", per>>10, limit)
			}
		})
	}
}

func settledMemory() uint64 {
	var s runtime.MemStats
	for i := 0; i < 3; i++ {
		runtime.GC()
	}
	runtime.ReadMemStats(&s)
	return s.HeapInuse + s.StackInuse
}
