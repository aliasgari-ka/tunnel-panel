package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"math"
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
	// maxPool: the most a config may ask for as the stock kept at all times (pool).
	maxPool = 32
	// poolCeiling: the most pooled connections a client keeps while flows come fast; the
	// server keeps up to serverPoolStock of them. xe107-de5's users opened ~7,700 flows at
	// once when they moved to the relay; 32 ran dry and the rest rode the carriers.
	poolCeiling     = 1024
	serverPoolStock = poolCeiling + poolCeiling/4
	// poolLead: the pool covers this long of new flows at the rate they come (a fresh pooled
	// connection takes ~4 round trips, ~0.5 s on a 120 ms route, plus bursts).
	poolLead = 4 * time.Second
	// poolDecay: how slowly the rate estimate falls after a burst.
	poolDecay = 60 * time.Second
	poolTick  = 250 * time.Millisecond
	// poolQuickDrop: a pooled connection the server closes sooner than this was refused, not
	// retired (poolLife is at least poolIdle/4).
	poolQuickDrop = 5 * time.Second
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
	if len(p.conns) >= serverPoolStock {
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

// poolSize decides how many pooled connections the client keeps open (idle ones plus the
// ones being dialed): at least the configured stock, and when flows come fast, poolLead's
// worth of them, so a stream of new flows finds a stock instead of the busy carriers.
// rate is a fast-up, slow-down estimate of the flows per second that took one.
type poolSize struct {
	floor int
	rate  float64
	last  int64
}

// next takes the count of flows taken so far and the time since the last call and returns the
// pool size wanted now.
func (p *poolSize) next(taken int64, elapsed time.Duration) int {
	now := float64(taken-p.last) / elapsed.Seconds()
	p.last = taken
	// a rise counts at once; a fall only slowly (a time constant of ~poolDecay)
	p.rate = max(now, p.rate*math.Exp(-elapsed.Seconds()/poolDecay.Seconds()))
	want := int(math.Ceil(p.rate * poolLead.Seconds()))
	return min(max(want, p.floor), poolCeiling)
}

// runPool keeps the pooled connections open to the server until ctx ends: c.Pool at least,
// more while flows take them fast (poolSize). Each slot dials, authenticates, waits for a route
// header (the server retires an unused one after poolLife; the slot then dials a fresh one),
// and when a flow arrives hands it to serve and dials the next one at once. A slot beyond the
// wanted size ends after its connection was used or retired.
func runPool(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route, launch func(func()) bool, dialing chan struct{}) {
	var wg sync.WaitGroup
	var warned atomic.Bool
	var running, target atomic.Int64
	var taken atomic.Int64
	target.Store(int64(c.Pool))
	slot := func() {
		defer wg.Done()
		for ctx.Err() == nil {
			if n := running.Load(); n > target.Load() && running.CompareAndSwap(n, n-1) {
				return // the pool is smaller now
			}
			used, ok := poolSlot(ctx, c, tlsConfig, routes, launch, dialing)
			if used {
				taken.Add(1)
			}
			if !ok {
				if warned.CompareAndSwap(false, true) {
					log.Printf("pooled connection failed; retrying")
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Second + rand.N(time.Second)):
				}
			}
		}
		running.Add(-1)
	}
	grow := func() {
		for running.Load() < target.Load() {
			running.Add(1)
			wg.Add(1)
			go slot()
		}
	}
	grow()
	size := poolSize{floor: c.Pool}
	tick := time.NewTicker(poolTick)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case now := <-tick.C:
			want := size.next(taken.Load(), now.Sub(last))
			last = now
			if int64(want) != target.Swap(int64(want)) {
				grow()
			}
		}
	}
}

// poolSlot runs one pooled connection to its end. used: a flow took it; ok: false when it
// could not be opened or the server dropped it at once (an older server with a smaller stock,
// or its pre-auth limit): the slot then waits before it dials again.
func poolSlot(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route, launch func(func()) bool, dialing chan struct{}) (used, ok bool) {
	select {
	case dialing <- struct{}{}:
	case <-ctx.Done():
		return false, true
	}
	conn, err := dialCarrier(ctx, c, tlsConfig)
	if err == nil {
		if err = authenticateClient(conn, c, rolePool, ticket{}); err != nil {
			conn.Close()
		}
	}
	<-dialing
	if err != nil {
		return false, false
	}
	opened := time.Now()
	conn.SetReadDeadline(time.Now().Add(poolClientIdle))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	r, err := readRoute(conn, routes)
	if err != nil {
		stop()
		conn.Close()
		// aged out or dropped by the server: dial a fresh one (at once unless it was dropped
		// right away)
		return false, time.Since(opened) >= poolQuickDrop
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
	return true, true
}

// poolLife is how long the server keeps an unused pooled connection: poolIdle/4-poolIdle.
func poolLife() time.Duration {
	return poolIdle/4 + rand.N(poolIdle-poolIdle/4)
}
