package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"testing"
	"time"
)

// sourcePair starts a server and a client over transport whose route's target sends what a
// flow asks for: the flow writes an 8-byte size and the target answers that many bytes
// (a download, the users' main direction: client -> server).
func sourcePair(t testing.TB, transport string, pool int) (string, *peerSlot) {
	t.Helper()
	serverTLS, clientTLS := testTLS(t)
	backbone, ingress, target := tcpListen(t), tcpListen(t), tcpListen(t)
	chunk := make([]byte, 256<<10)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var h [8]byte
				for {
					if _, err := io.ReadFull(c, h[:]); err != nil {
						return
					}
					for left := int64(binary.BigEndian.Uint64(h[:])); left > 0; {
						n := min(left, int64(len(chunk)))
						if _, err := c.Write(chunk[:n]); err != nil {
							return
						}
						left -= n
					}
				}
			}()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); ingress.Close(); workers.Wait() })
	start := func(fn func()) { workers.Add(1); go func() { defer workers.Done(); fn() }() }
	sc := config{Role: "server", Transport: transport, Address: backbone.Addr().String(), token: testSecret}
	cc := config{Role: "client", Transport: transport, Address: sc.Address, token: testSecret, Pool: pool,
		Routes: []route{{"stream", "tcp", target.Addr().String()}}}
	var sTLS, cTLS *tls.Config = serverTLS, clientTLS
	peers := &peerSlot{}
	slots := make(chan struct{}, maxFlows)
	start(func() {
		serveCarriers(ctx, backbone, sc, sTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
	})
	start(func() { serveTCP(ingress, route{ID: "stream", Network: "tcp"}, peers, slots, sc.idle()) })
	start(func() { runClient(ctx, cc, cTLS) })
	waitCarriers(t, peers, cc.carriers())
	if pool > 0 {
		waitPool(t, peers, pool)
	}
	return ingress.Addr().String(), peers
}

// download asks the flow c for size bytes and reads them.
func download(c net.Conn, size int64, buf []byte) error {
	var h [8]byte
	binary.BigEndian.PutUint64(h[:], uint64(size))
	if _, err := c.Write(h[:]); err != nil {
		return err
	}
	_, err := io.CopyBuffer(io.Discard, io.LimitReader(c, size), buf)
	return err
}

// BenchmarkDownload: bulk bytes through the relay (both ends in this process), one flow or
// several at once; cpu-ns/MB is the process's CPU time (user + system) per MB carried.
func BenchmarkDownload(b *testing.B) {
	quietLog(b)
	const size = 4 << 20
	for _, m := range []struct {
		tr    string
		pool  int
		flows int
	}{{"tcpmux", 32, 1}, {"tcpmux", 0, 1}, {"wssmux", 32, 1}, {"wssmux", 0, 1}, {"tcpmux", 32, 16}, {"wssmux", 32, 16}} {
		b.Run(fmt.Sprintf("%s-pool%d-flows%d", m.tr, m.pool, m.flows), func(b *testing.B) {
			addr, _ := sourcePair(b, m.tr, m.pool)
			conns := make([]net.Conn, m.flows)
			for i := range conns {
				c, err := net.Dial("tcp", addr)
				if err != nil {
					b.Fatal(err)
				}
				defer c.Close()
				conns[i] = c
			}
			b.SetBytes(size * int64(m.flows))
			b.ResetTimer()
			cpu0 := processCPU()
			for i := 0; i < b.N; i++ {
				var wg sync.WaitGroup
				errs := make(chan error, len(conns))
				for _, c := range conns {
					wg.Add(1)
					go func(c net.Conn) {
						defer wg.Done()
						buf := make([]byte, 64<<10)
						c.SetDeadline(time.Now().Add(time.Minute))
						if err := download(c, size, buf); err != nil {
							errs <- err
						}
					}(c)
				}
				wg.Wait()
				close(errs)
				if err := <-errs; err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if cpu := processCPU() - cpu0; cpu > 0 {
				b.ReportMetric(float64(cpu.Nanoseconds())/float64(int64(b.N)*size*int64(m.flows)>>20), "cpu-ns/MB")
			}
		})
	}
}

// BenchmarkShortFlows: new flows that each fetch a small page (the users' web browsing),
// many at once: what a flow's setup and first bytes cost.
func BenchmarkShortFlows(b *testing.B) {
	quietLog(b)
	const size = 64 << 10
	for _, m := range []struct {
		tr   string
		pool int
	}{{"tcpmux", 32}, {"wssmux", 32}, {"tcpmux", 0}} {
		b.Run(fmt.Sprintf("%s-pool%d", m.tr, m.pool), func(b *testing.B) {
			addr, _ := sourcePair(b, m.tr, m.pool)
			b.SetBytes(size)
			b.ResetTimer()
			cpu0 := processCPU()
			b.SetParallelism(4)
			b.RunParallel(func(pb *testing.PB) {
				buf := make([]byte, 64<<10)
				for pb.Next() {
					c, err := net.Dial("tcp", addr)
					if err != nil {
						b.Error(err)
						return
					}
					c.SetDeadline(time.Now().Add(time.Minute))
					if err := download(c, size, buf); err != nil {
						b.Error(err)
					}
					c.Close()
				}
			})
			b.StopTimer()
			if cpu := processCPU() - cpu0; cpu > 0 {
				b.ReportMetric(float64(cpu.Microseconds())/float64(b.N), "cpu-us/flow")
			}
		})
	}
}

// quietLog drops the relay's log lines while b runs (they break the benchmark's output).
func quietLog(b *testing.B) {
	w := log.Writer()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(w) })
}
