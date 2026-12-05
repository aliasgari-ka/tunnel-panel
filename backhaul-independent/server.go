package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"time"
)

func runServer(ctx context.Context, c config, tlsConfig *tls.Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// carriers accepted here inherit the listener's congestion control
	listener, err := (&net.ListenConfig{Control: carrierControl(c)}).Listen(ctx, "tcp", c.Address)
	if err != nil {
		return err
	}
	defer listener.Close()
	peers := &peerSlot{}
	slots := make(chan struct{}, maxFlows)
	var forward []func()
	for _, r := range c.Routes {
		if r.Network == "tcp" {
			local, err := net.Listen("tcp", r.Address)
			if err != nil {
				return fmt.Errorf("bind route %s: %w", r.ID, err)
			}
			defer local.Close()
			forward = append(forward, func() { serveTCP(local, r, peers, slots, c.idle()) })
		} else {
			address, err := net.ResolveUDPAddr("udp", r.Address)
			if err != nil {
				return fmt.Errorf("resolve route %s: %w", r.ID, err)
			}
			local, err := net.ListenUDP("udp", address)
			if err != nil {
				return fmt.Errorf("bind route %s: %w", r.ID, err)
			}
			defer local.Close()
			forward = append(forward, func() { serveUDP(ctx, local, r, peers, slots) })
		}
	}
	for _, serve := range forward {
		go serve()
	}
	go peers.pool.keepFresh(ctx)
	log.Printf("listening for relay client on %s (%s)", listener.Addr(), c.Transport)
	err = serveCarriers(ctx, listener, c, tlsConfig, func(conn channel, authed func()) { peers.handle(ctx, c, conn, authed) })
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func serveTCP(listener net.Listener, r route, peers *peerSlot, slots chan struct{}, idle time.Duration) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // EMFILE and the like: keep serving
			}
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			// a pooled connection first: it does not need a carrier, so flows keep coming
			// while every carrier is being redialed
			if pc := peers.pool.take(); pc != nil {
				// a connection of its own, opened before the flow came (pool.go)
				if data, err := openPooled(pc, r); err == nil {
					peers.pool.taken.Add(1)
					// it does not depend on any carrier: one carrier's reset must not cut it
					defer data.Close()
					relayTCP(conn.(*net.TCPConn), data, idle)
					return
				}
			}
			p := peers.current()
			if p == nil {
				return
			}
			data, err := p.open(r)
			if err != nil && p.mux != nil {
				// that carrier just went down: the flow takes another one instead of failing
				if q := peers.pick(p); q != nil {
					p = q
					data, err = q.open(r)
				}
			}
			if err != nil {
				return
			}
			defer data.Close()
			stop := context.AfterFunc(p.ctx, func() { conn.Close(); data.Close() })
			defer stop()
			relayTCP(conn.(*net.TCPConn), data, idle)
		}()
	}
}
