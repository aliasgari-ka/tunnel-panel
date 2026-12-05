package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

type peer struct {
	ctx     context.Context
	control channel
	mux     *smux.Session
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[ticket]chan channel
	cancel  context.CancelFunc
	ready   bool // guarded by peerSlot.mu
	rtt     rttStats
}

func (p *peer) send(data []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.control.SetWriteDeadline(time.Now().Add(setupTimeout)); err != nil {
		return err
	}
	if err := writeAll(p.control, data); err != nil {
		p.control.Close()
		return err
	}
	return nil
}

// monitor pings the client every pingEvery and ends when a pong takes longer than pongWait
// (the carrier is then closed and the client dials that slot again). Each pong's round trip
// feeds the carrier's latency and jitter (rtt), which new flows use to avoid a slow carrier.
func (p *peer) monitor(slot byte) error {
	report := time.NewTicker(carrierReport)
	defer report.Stop()
	for {
		sent := time.Now()
		if err := p.send([]byte{cmdPing}); err != nil {
			return err
		}
		if err := p.control.SetReadDeadline(sent.Add(pongWait)); err != nil {
			return err
		}
		b, err := readByte(p.control)
		if err != nil {
			return err
		}
		if b != cmdPong {
			return errors.New("expected control pong")
		}
		p.rtt.add(time.Since(sent))
		select {
		case <-report.C:
			streams := 0
			if p.mux != nil {
				streams = p.mux.NumStreams()
			}
			srtt, jitter := p.rtt.get()
			log.Printf("carrier %d: rtt %v jitter %v streams %d", slot, srtt.Round(time.Millisecond), jitter.Round(time.Millisecond), streams)
		default:
		}
		select {
		case <-time.After(time.Until(sent.Add(pingEvery))):
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
}

// rttStats is a carrier's smoothed round trip and jitter (RFC 6298 / RFC 3550 style), from the
// heartbeat: zero until the first pong.
type rttStats struct {
	srtt, jitter atomic.Int64 // nanoseconds
}

func (r *rttStats) add(d time.Duration) {
	old := r.srtt.Load()
	if old == 0 {
		r.srtt.Store(int64(d))
		r.jitter.Store(int64(d) / 2)
		return
	}
	diff := int64(d) - old
	if diff < 0 {
		diff = -diff
	}
	r.jitter.Store(r.jitter.Load() + (diff-r.jitter.Load())/4)
	r.srtt.Store(old + (int64(d)-old)/8)
}

func (r *rttStats) get() (srtt, jitter time.Duration) {
	return time.Duration(r.srtt.Load()), time.Duration(r.jitter.Load())
}

func (p *peer) join(ctx context.Context, id ticket, conn channel) bool {
	p.mu.Lock()
	waiter := p.pending[id]
	if waiter != nil {
		delete(p.pending, id)
	}
	p.mu.Unlock()
	if waiter == nil {
		return false
	}
	deadline := time.NewTimer(setupTimeout)
	defer deadline.Stop()
	select {
	case waiter <- conn:
		return true
	case <-p.ctx.Done():
	case <-ctx.Done():
	case <-deadline.C:
	}
	return false
}

func (p *peer) open(r route) (channel, error) {
	var conn channel
	if p.mux != nil {
		stream, err := p.mux.OpenStream()
		if err != nil {
			return nil, err
		}
		stream.SetDeadline(time.Now().Add(setupTimeout))
		if err := writeAll(stream, routeHeader(r)); err != nil {
			stream.Close()
			return nil, err
		}
		// No wait for the client's verdict: the user's first bytes follow the route header
		// at once (one round trip less per connection) and the verdict is read in front of
		// the reply (statusConn).
		stream.SetDeadline(time.Time{})
		return &statusConn{channel: stream, route: r.ID}, nil
	} else {
		var id ticket
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
		waiter := make(chan channel)
		p.mu.Lock()
		if _, exists := p.pending[id]; exists {
			p.mu.Unlock()
			return nil, errors.New("duplicate ticket")
		}
		p.pending[id] = waiter
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			delete(p.pending, id)
			p.mu.Unlock()
		}()
		message := append([]byte{cmdOpen}, id[:]...)
		if err := p.send(append(message, routeHeader(r)...)); err != nil {
			return nil, err
		}
		deadline := time.NewTimer(setupTimeout)
		defer deadline.Stop()
		select {
		case conn = <-waiter:
		case <-p.ctx.Done():
			return nil, p.ctx.Err()
		case <-deadline.C:
			return nil, errors.New("data connection timed out")
		}
		conn.SetDeadline(time.Now().Add(setupTimeout))
	}
	b, err := readByte(conn)
	if err == nil && b != resultReady {
		err = fmt.Errorf("client rejected route %q", r.ID)
	}
	if err == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// statusConn reads the client's one-byte verdict before the first reply byte.
type statusConn struct {
	channel
	route string
	read  bool
}

func (s *statusConn) Read(p []byte) (int, error) {
	if !s.read {
		s.read = true
		b, err := readByte(s.channel)
		if err != nil {
			return 0, err
		}
		if b != resultReady {
			return 0, fmt.Errorf("client rejected route %q", s.route)
		}
	}
	return s.channel.Read(p)
}

// peerSlot holds the client's control carriers: one per carrier slot (the client numbers its
// mux carriers 0..carriers-1 in the control hello). Several carriers mean a reset carrier
// drops only its share of the flows, a single carrier's TCP window no longer caps the whole
// tunnel, and the smux loops of the carriers run on several cores.
type peerSlot struct {
	mu    sync.Mutex
	peers map[byte]*peer
	next  int
	pool  connPool // the client's idle pooled connections (pool.go)
}

// current picks a ready carrier for a new flow: the one with the fewest open streams (ties:
// round robin), nil when none is ready.
func (s *peerSlot) current() *peer {
	return s.pick(nil)
}

func (s *peerSlot) pick(skip *peer) *peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ready []*peer
	for slot := 0; slot < maxCarriers; slot++ {
		if p := s.peers[byte(slot)]; p != nil && p.ready && p != skip {
			ready = append(ready, p)
		}
	}
	return pickCarrier(ready, &s.next)
}

// pickCarrier: of the ready carriers, those whose heartbeat round trip is not far above the
// best one's (slowCarrier), and of those the one with the fewest streams (ties: round robin).
// A carrier whose round trip grew (its queue is long, or its path is shaped) takes no new
// flows until it recovers; a carrier with no measurement yet counts as fast.
func pickCarrier(ready []*peer, next *int) *peer {
	if len(ready) == 0 {
		return nil
	}
	var best time.Duration
	for _, p := range ready {
		if r, _ := p.rtt.get(); r > 0 && (best == 0 || r < best) {
			best = r
		}
	}
	fast := ready[:0:0]
	for _, p := range ready {
		if r, _ := p.rtt.get(); best == 0 || r <= 2*best+slowCarrier {
			fast = append(fast, p)
		}
	}
	*next++
	choice := fast[*next%len(fast)]
	for _, p := range fast {
		if p.mux != nil && choice.mux != nil && p.mux.NumStreams() < choice.mux.NumStreams() {
			choice = p
		}
	}
	return choice
}

// ready counts the carriers ready for flows.
func (s *peerSlot) ready() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.peers {
		if p.ready {
			n++
		}
	}
	return n
}

// joinData hands a per-flow data carrier to the peer that asked for its ticket.
func (s *peerSlot) joinData(ctx context.Context, id ticket, conn channel) bool {
	s.mu.Lock()
	var owner *peer
	for _, p := range s.peers {
		p.mu.Lock()
		if p.pending[id] != nil {
			owner = p
		}
		p.mu.Unlock()
	}
	s.mu.Unlock()
	return owner != nil && owner.join(ctx, id, conn)
}

func (s *peerSlot) handle(ctx context.Context, c config, conn channel, authenticated func()) {
	keep := false
	defer func() {
		if !keep {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	role, id, err := authenticateServer(conn, c)
	authenticated()
	if err != nil {
		return
	}
	if role == roleData {
		keep = s.joinData(ctx, id, conn)
		return
	}
	if role == rolePool {
		keep = s.pool.put(conn)
		return
	}
	// the carrier slot: id[0] of the control hello (an older client sends 0). Per-flow
	// transports have one control carrier.
	slot := id[0]
	if !c.mux() {
		slot = 0
	}
	if int(slot) >= maxCarriers {
		return
	}
	peerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := &peer{ctx: peerCtx, control: conn, pending: make(map[ticket]chan channel), cancel: cancel}
	s.mu.Lock()
	if s.peers == nil {
		s.peers = map[byte]*peer{}
	}
	// An authenticated carrier for a slot replaces the one there: the client only dials a slot
	// again after it lost that carrier, so the old one is dead (it used to block the new one
	// until its heartbeat failed, ~20 s with no tunnel).
	if old := s.peers[slot]; old != nil {
		old.cancel()
		old.control.Close()
		if old.mux != nil {
			old.mux.Close()
		}
	}
	s.peers[slot] = p
	defer func() {
		cancel()
		s.mu.Lock()
		if s.peers[slot] == p {
			delete(s.peers, slot)
		}
		s.mu.Unlock()
	}()
	if c.mux() {
		s.mu.Unlock()
		mux, err := smux.Client(conn, muxConfig(c))
		if err != nil {
			return
		}
		defer mux.Close()
		control, err := mux.OpenStream()
		if err != nil {
			return
		}
		defer control.Close()
		s.mu.Lock()
		if s.peers[slot] != p { // replaced meanwhile
			s.mu.Unlock()
			return
		}
		p.mux, p.control = mux, control
	}
	p.ready = true
	s.mu.Unlock()
	if err := p.monitor(slot); err != nil && ctx.Err() == nil {
		log.Printf("carrier %d disconnected: %v", slot, err)
	}
}

// muxConfig: window is the per-stream receive window. The default 64 KB smux window capped one
// connection at ~5 Mbit/s over a 100 ms route (England: 4.4 Mbit/s); 2 MB gave ~88 Mbit/s; a
// flow needs window >= rate x RTT (4 MB = ~320 Mbit/s at 105 ms). The session buffer is
// shared by every stream of the carrier: when the streams of users who read slowly fill it,
// smux stops reading the carrier and every user on it stalls. 256 MB takes 64 stalled
// downloads per carrier; it is only used as data waits.
func muxConfig(cfg config) *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	// on a server under 4 GB both follow its memory (lowmem.go)
	c.MaxReceiveBuffer = sessionBuffer(cfg.carriers())
	c.MaxStreamBuffer = streamBuffer(cfg.streamWindow(), c.MaxReceiveBuffer)
	// one relay chunk (32 KiB + its 2-byte header) per smux frame: at 32 KiB every chunk went
	// out as a full frame plus a 2-byte one
	c.MaxFrameSize = 65535
	return c
}

func runClient(ctx context.Context, c config, tlsConfig *tls.Config) error {
	routes := make(map[string]route, len(c.Routes))
	for _, r := range c.Routes {
		routes[r.ID] = r
	}
	// at most clientDialing pooled and per-flow connections in their handshake at once: the
	// server lets one address hold maxPreAuthPerSource unauthenticated connections (carriers,
	// at most maxCarriers, come on top)
	dialing := make(chan struct{}, clientDialing)
	if c.Pool > 0 {
		workers := make(chan struct{}, maxFlows)
		var flows sync.WaitGroup
		defer flows.Wait()
		go runPool(ctx, c, tlsConfig, routes, func(work func()) bool {
			select {
			case workers <- struct{}{}:
				flows.Add(1)
				go func() { defer flows.Done(); defer func() { <-workers }(); work() }()
				return true
			default:
				return false
			}
		}, dialing)
	}
	// one loop per carrier slot: each keeps its carrier up on its own, so a reset carrier is
	// redialed while the others carry on
	var wg sync.WaitGroup
	for slot := 0; slot < c.carriers(); slot++ {
		wg.Add(1)
		go func(slot byte) {
			defer wg.Done()
			var wait backoff
			for ctx.Err() == nil {
				start := time.Now()
				if err := clientSession(ctx, c, tlsConfig, routes, slot, dialing); err != nil && ctx.Err() == nil {
					log.Printf("carrier %d: %v", slot, err)
				}
				select {
				case <-ctx.Done():
				case <-time.After(wait.next(time.Since(start))):
				}
			}
		}(byte(slot))
	}
	wg.Wait()
	return nil
}

func clientSession(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route, slot byte, dialing chan struct{}) error {
	conn, err := dialCarrier(ctx, c, tlsConfig)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := authenticateClient(conn, c, roleControl, ticket{slot}); err != nil {
		return err
	}
	sessionCtx, cancel := context.WithCancel(ctx)
	workers := make(chan struct{}, maxFlows)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	launch := func(work func()) bool {
		select {
		case workers <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-workers }(); work() }()
			return true
		default:
			return false
		}
	}
	if !c.mux() {
		return clientControl(conn, func(id ticket, r route) {
			launch(func() {
				select {
				case dialing <- struct{}{}:
				case <-sessionCtx.Done():
					return
				}
				data, err := dialCarrier(sessionCtx, c, tlsConfig)
				if err != nil {
					<-dialing
					return
				}
				defer data.Close()
				stop := context.AfterFunc(sessionCtx, func() { data.Close() })
				defer stop()
				err = authenticateClient(data, c, roleData, id)
				<-dialing
				if err != nil {
					return
				}
				if r.Address == "" {
					data.SetWriteDeadline(time.Now().Add(setupTimeout))
					writeAll(data, []byte{resultRejected})
					return
				}
				serveTarget(sessionCtx, data, r, c.idle())
			})
		}, routes)
	}
	mux, err := smux.Server(conn, muxConfig(c))
	if err != nil {
		return err
	}
	defer mux.Close()
	mux.SetDeadline(time.Now().Add(setupTimeout))
	control, err := mux.AcceptStream()
	if err != nil {
		return err
	}
	defer control.Close()
	mux.SetDeadline(time.Time{})
	controlResult := make(chan error, 1)
	go func() { controlResult <- clientControl(control, nil, routes); mux.Close() }()
	defer func() { mux.Close(); <-controlResult }()
	for {
		data, err := mux.AcceptStream()
		if err != nil {
			return err
		}
		if !launch(func() {
			defer data.Close()
			data.SetDeadline(time.Now().Add(setupTimeout))
			r, err := readRoute(data, routes)
			if err != nil || r.Address == "" {
				writeAll(data, []byte{resultRejected})
				return
			}
			serveTarget(sessionCtx, data, r, c.idle())
		}) {
			data.Close()
		}
	}
}

func clientControl(control channel, open func(ticket, route), routes map[string]route) error {
	var pings pingWatch
	for {
		if err := control.SetReadDeadline(time.Now().Add(pings.wait())); err != nil {
			return err
		}
		cmd, err := readByte(control)
		if err != nil {
			return err
		}
		switch cmd {
		case cmdPing:
			pings.seen(time.Now())
			if err := control.SetWriteDeadline(time.Now().Add(setupTimeout)); err != nil {
				return err
			}
			if err := writeAll(control, []byte{cmdPong}); err != nil {
				return err
			}
		case cmdOpen:
			if open == nil {
				return errors.New("unexpected open command on mux control stream")
			}
			var id ticket
			if _, err := io.ReadFull(control, id[:]); err != nil {
				return err
			}
			r, err := readRoute(control, routes)
			if err != nil {
				return err
			}
			open(id, r)
		default:
			return errors.New("unknown control command")
		}
	}
}

// pingWatch: how long the client waits for the server's next ping before it gives the carrier
// up. It learns the server's rhythm from the gap between pings: twice the gap plus a margin,
// at least clientPingWait (a newer server pings every pingEvery: a dead carrier is found in
// ~8 s), at most the old heartbeat + setupTimeout (an older server pings every 10 s).
type pingWatch struct {
	last time.Time
	gap  time.Duration
}

func (w *pingWatch) seen(now time.Time) {
	if !w.last.IsZero() {
		w.gap = now.Sub(w.last)
	}
	w.last = now
}

func (w *pingWatch) wait() time.Duration {
	if w.gap == 0 {
		return heartbeat + setupTimeout
	}
	return min(heartbeat+setupTimeout, max(clientPingWait, 2*w.gap+2*time.Second))
}

// backoff spaces a carrier slot's redials: reconnectMin after a carrier that ran fine for
// reconnectHealthy, doubling up to reconnectMax while dials keep failing, each wait spread by
// ±50 % so the slots (and the pool) do not hit a recovering route at the same instant.
type backoff struct{ cur time.Duration }

// next is the wait before the next dial, given how long the last session lasted.
func (b *backoff) next(lasted time.Duration) time.Duration {
	if b.cur == 0 || lasted >= reconnectHealthy {
		b.cur = reconnectMin
	} else {
		b.cur = min(2*b.cur, reconnectMax)
	}
	return b.cur/2 + mrand.N(b.cur)
}

func serveTarget(ctx context.Context, data channel, r route, idle time.Duration) {
	data.SetDeadline(time.Now().Add(setupTimeout))
	d := net.Dialer{Timeout: setupTimeout}
	target, err := d.DialContext(ctx, r.Network, r.Address)
	if err != nil {
		writeAll(data, []byte{resultRejected})
		return
	}
	defer target.Close()
	stop := context.AfterFunc(ctx, func() { target.Close(); data.Close() })
	defer stop()
	if writeAll(data, []byte{resultReady}) != nil || data.SetDeadline(time.Time{}) != nil {
		return
	}
	if r.Network == "tcp" {
		relayTCP(target.(*net.TCPConn), data, idle)
		return
	}
	relayUDPToTarget(target.(*net.UDPConn), data)
}
