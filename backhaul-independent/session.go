package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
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

func (p *peer) monitor() error {
	timer := time.NewTicker(heartbeat)
	defer timer.Stop()
	for {
		if err := p.send([]byte{cmdPing}); err != nil {
			return err
		}
		if err := p.control.SetReadDeadline(time.Now().Add(setupTimeout)); err != nil {
			return err
		}
		b, err := readByte(p.control)
		if err != nil {
			return err
		}
		if b != cmdPong {
			return errors.New("expected control pong")
		}
		select {
		case <-timer.C:
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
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

type peerSlot struct {
	mu     sync.Mutex
	active *peer
	ready  bool
}

func (s *peerSlot) current() *peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready {
		return nil
	}
	return s.active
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
		if p := s.current(); p != nil {
			keep = p.join(ctx, id, conn)
		}
		return
	}

	peerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := &peer{ctx: peerCtx, control: conn, pending: make(map[ticket]chan channel)}
	s.mu.Lock()
	if s.active != nil {
		s.mu.Unlock()
		return
	}
	// Reserve the slot while the control stream is being established.
	s.active = p
	defer func() {
		cancel()
		s.mu.Lock()
		s.active = nil
		s.ready = false
		s.mu.Unlock()
	}()
	if c.mux() {
		s.mu.Unlock()
		mux, err := smux.Client(conn, muxConfig())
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
		p.mux, p.control = mux, control
	}
	s.ready = true
	s.mu.Unlock()
	if err := p.monitor(); err != nil && ctx.Err() == nil {
		log.Printf("client disconnected: %v", err)
	}
}

func muxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	// The default 64 KB stream window caps one connection at ~5 Mbit/s over a 100 ms route
	// (England: 4.4 Mbit/s measured). 2 MB per stream is ~160 Mbit/s per connection there.
	// The session buffer is shared by every stream: when the streams of users who read slowly
	// fill it, smux stops reading the carrier and every user stalls (32 MB = 4 such streams
	// at 8 MB). 256 MB takes 128 stalled downloads; it is only used as data waits.
	c.MaxReceiveBuffer = 256 << 20
	c.MaxStreamBuffer = 2 << 20
	c.MaxFrameSize = 32 << 10
	return c
}

func runClient(ctx context.Context, c config, tlsConfig *tls.Config) error {
	routes := make(map[string]route, len(c.Routes))
	for _, r := range c.Routes {
		routes[r.ID] = r
	}
	for ctx.Err() == nil {
		if err := clientSession(ctx, c, tlsConfig, routes); err != nil && ctx.Err() == nil {
			log.Printf("control connection: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return nil
}

func clientSession(ctx context.Context, c config, tlsConfig *tls.Config, routes map[string]route) error {
	conn, err := dialCarrier(ctx, c, tlsConfig)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := authenticateClient(conn, c, roleControl, ticket{}); err != nil {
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
		// at most clientDialing data carriers in their handshake at once: the server lets
		// one address hold maxPreAuthPerSource unauthenticated carriers
		dialing := make(chan struct{}, clientDialing)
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
	mux, err := smux.Server(conn, muxConfig())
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
	for {
		if err := control.SetReadDeadline(time.Now().Add(heartbeat + setupTimeout)); err != nil {
			return err
		}
		cmd, err := readByte(control)
		if err != nil {
			return err
		}
		switch cmd {
		case cmdPing:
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
