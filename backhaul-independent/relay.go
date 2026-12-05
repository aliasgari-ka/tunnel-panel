package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// relayTCP copies both ways until both sides finished, an error, or idle passes with no
// byte either way.
func relayTCP(local *net.TCPConn, remote channel, idle time.Duration) {
	done := make(chan error, 2)
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		t := time.NewTicker(idle / 4)
		defer t.Stop()
		for {
			select {
			case <-finished:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > idle {
					local.Close()
					remote.Close()
					return
				}
			}
		}
	}()
	go func() {
		// the frame header goes in front of the data in one buffer: no copy and no new
		// buffer per chunk (that was a 32 KB allocation per read at full speed)
		buf := make([]byte, 2+tcpChunk)
		for {
			n, err := local.Read(buf[2:])
			if n > 0 {
				touch()
				binary.BigEndian.PutUint16(buf, uint16(n))
				if writeErr := writeAll(remote, buf[:2+n]); writeErr != nil {
					done <- writeErr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = writeFrame(remote, nil)
				}
				done <- err
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, tcpChunk)
		for {
			payload, err := readFrame(remote, buf)
			if err != nil {
				done <- err
				return
			}
			if len(payload) == 0 {
				done <- local.CloseWrite()
				return
			}
			touch()
			if err := writeAll(local, payload); err != nil {
				done <- err
				return
			}
		}
	}()
	if <-done != nil {
		local.Close()
		remote.Close()
	}
	<-done
}

func relayUDPToTarget(target *net.UDPConn, remote channel) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65536)
		for {
			n, err := target.Read(buf)
			if err != nil {
				return
			}
			if n > maxDatagram {
				continue
			}
			if err := writeFrame(remote, buf[:n]); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, maxDatagram)
		for {
			data, err := readFrame(remote, buf)
			if err != nil {
				return
			}
			if _, err := target.Write(data); err != nil {
				return
			}
		}
	}()
	<-done
	target.Close()
	remote.Close()
	<-done
}

type udpFlow struct {
	packets chan []byte
}

func serveUDP(ctx context.Context, conn *net.UDPConn, r route, peers *peerSlot, slots chan struct{}) {
	flows := make(map[netip.AddrPort]*udpFlow)
	var mu sync.Mutex
	buf := make([]byte, 65536)
	for {
		n, source, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n > maxDatagram {
			continue
		}
		mu.Lock()
		f := flows[source]
		if f == nil {
			p := peers.current()
			if p == nil {
				mu.Unlock()
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				mu.Unlock()
				continue
			}
			f = &udpFlow{packets: make(chan []byte, 8)}
			flows[source] = f
			go func() {
				defer func() { <-slots }()
				defer func() { mu.Lock(); delete(flows, source); mu.Unlock() }()
				data, err := p.open(r)
				if err != nil {
					return
				}
				defer data.Close()
				stop := context.AfterFunc(p.ctx, func() { data.Close() })
				defer stop()
				relayUDPFromSource(ctx, conn, source, f.packets, data)
			}()
		}
		if len(f.packets) < cap(f.packets) {
			f.packets <- append([]byte(nil), buf[:n]...)
		}
		mu.Unlock()
	}
}

func relayUDPFromSource(ctx context.Context, conn *net.UDPConn, source netip.AddrPort, packets <-chan []byte, data channel) {
	received := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxDatagram)
		for {
			payload, err := readFrame(data, buf)
			if err != nil {
				return
			}
			if _, err := conn.WriteToUDPAddrPort(payload, source); err != nil {
				return
			}
			select {
			case received <- struct{}{}:
			default:
			}
		}
	}()
	defer func() { data.Close(); <-done }()
	timer := time.NewTimer(udpIdle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-timer.C:
			return
		case <-received:
		case packet := <-packets:
			if data.SetWriteDeadline(time.Now().Add(setupTimeout)) != nil || writeFrame(data, packet) != nil {
				return
			}
		}
		if !timer.Stop() {
			<-timer.C
		}
		timer.Reset(udpIdle)
	}
}
