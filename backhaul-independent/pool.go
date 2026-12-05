package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// The connection pool gives each new TCP flow a TCP connection of its own, opened and
// authenticated before the flow arrives (BackPack and Backhaul do the same). On a shared mux
// carrier a flow inherits that carrier's congestion state: when the carrier carried little
// lately, BBR's bandwidth estimate is low and grows ~25 % per 8 round trips, so one download
// started at 90-190 Mbit/s on England where a fresh connection (BBR startup doubles per round
// trip) got ~300. A pooled connection costs no round trip at the flow's start, unlike the
// per-flow transports' dial on demand. When the pool runs dry (a burst of new flows), flows
// take the mux carriers (or the dial on demand) as before.

const (
	// maxPool: idle pooled connections one client keeps (it stays below the server's
	// maxPreAuthPerSource together with clientDialing).
	maxPool = 32
	// poolIdle: the server closes a pooled connection unused for poolIdle/4-poolIdle (random,
	// see poolLife) and the client opens a fresh one, so no flow gets one a middlebox has
	// silently forgotten (TCP keepalive runs on them too). Only the server retires them: it is
	// the side that picks one for a flow, so it never sends a flow down one being closed. The
	// lifetimes are spread so young ones are always in stock — with one fixed lifetime the
	// connections opened together at start all aged out together (England: a flow found none
	// and rode a carrier).
	poolIdle = 120 * time.Second
	// poolClientIdle: the client gives up on a pooled connection only after this (the server
	// is gone without a word).
	poolClientIdle = 2 * poolIdle
)

var errNoPooled = errors.New("no pooled connection")

type pooled struct {
	ch    channel
	until time.Time
}

// connPool is the server's stock of the client's idle pooled connections.
type connPool struct {
	mu    sync.Mutex
	conns []pooled
	taken atomic.Int64 // flows that went out on a pooled connection (tests, logs)
}

// put keeps an authenticated pooled connection; false when the stock is full.
func (p *connPool) put(ch channel) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.conns) >= 4*maxPool {
		return false
	}
	p.conns = append(p.conns, pooled{ch, time.Now().Add(poolLife())})
	return true
}

// sweep closes the pooled connections whose life is over (the client then opens fresh ones).
func (p *connPool) sweep() {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := p.conns[:0]
	for _, c := range p.conns {
		if time.Now().Before(c.until) {
			keep = append(keep, c)
		} else {
			c.ch.Close()
		}
	}
	clear(p.conns[len(keep):])
	p.conns = keep
}

// keepFresh sweeps every few seconds until ctx ends.
func (p *connPool) keepFresh(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.sweep()
		}
	}
}

// take returns the newest pooled connection whose life is not over (nil if none); ones past
// it are closed.
func (p *connPool) take() channel {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.conns) > 0 {
		last := p.conns[len(p.conns)-1]
		p.conns = p.conns[:len(p.conns)-1]
		if time.Now().Before(last.until) {
			return last.ch
		}
		last.ch.Close()
	}
	return nil
}

// size is the stock (tests).
func (p *connPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// openPooled sends route r's header on a pooled connection; the client's verdict is read in
// front of the reply (statusConn), as on a mux stream.
func openPooled(ch channel, r route) (channel, error) {
	if err := ch.SetWriteDeadline(time.Now().Add(setupTimeout)); err != nil {
		ch.Close()
		return nil, err
	}
	if err := writeAll(ch, routeHeader(r)); err != nil {
		ch.Close()
		return nil, err
	}
	ch.SetDeadline(time.Time{})
	return &statusConn{channel: ch, route: r.ID}, nil
}

// runPool keeps c.Pool idle pooled connections open to the server until ctx ends. Each slot
// dials, authenticates, waits for a route header (at most poolIdle, then it dials a fresh
// one), and when a flow arrives hands it to serve and dials the next one at once.
func runPool(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route, launch func(func()) bool) {
	var wg sync.WaitGroup
	var warned atomic.Bool
	for i := 0; i < c.Pool; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if !poolSlot(ctx, c, tlsConfig, routes, launch) {
					if warned.CompareAndSwap(false, true) {
						log.Printf("pooled connection failed; retrying")
					}
					select {
					case <-ctx.Done():
					case <-time.After(time.Second + rand.N(time.Second)):
					}
				}
			}
		}()
	}
	wg.Wait()
}

// poolSlot runs one pooled connection to its end: true when it was used or aged out, false
// when it could not be opened.
func poolSlot(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route, launch func(func()) bool) bool {
	conn, err := dialCarrier(ctx, c, tlsConfig)
	if err != nil {
		return false
	}
	if err := authenticateClient(conn, c, rolePool, ticket{}); err != nil {
		conn.Close()
		return false
	}
	conn.SetReadDeadline(time.Now().Add(poolClientIdle))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	r, err := readRoute(conn, routes)
	if err != nil {
		stop()
		conn.Close()
		return true // aged out or dropped by the server: dial a fresh one
	}
	if !launch(func() {
		defer stop()
		defer conn.Close()
		if r.Address == "" {
			conn.SetWriteDeadline(time.Now().Add(setupTimeout))
			writeAll(conn, []byte{resultRejected})
			return
		}
		serveTarget(ctx, conn, r, c.idle())
	}) {
		stop()
		conn.Close()
	}
	return true
}

// poolLife is how long the server keeps an unused pooled connection: poolIdle/4-poolIdle.
func poolLife() time.Duration {
	return poolIdle/4 + rand.N(poolIdle-poolIdle/4)
}
