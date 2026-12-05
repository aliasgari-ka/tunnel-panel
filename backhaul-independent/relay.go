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

// chunkPool lends the relay's chunk buffers: a flow holds one only while a chunk is on its way
// (read, framed, written), not while it waits for data. A busy tunnel has thousands of flows
// and most of them are idle at any moment; with two 32 KB buffers each, held for the flow's
// whole life, ~8,000 flows kept ~520 MB of buffers (and the garbage collector's headroom on
// top) on xe107-de5's Iran side.
var chunkPool = sync.Pool{New: func() any { b := make([]byte, 2+tcpChunk); return &b }}

// sendChunk: the most a relay read takes at once. Its frame (2-byte header + data) is then
// exactly 32 KiB: smux keeps a received frame in a buffer of the next power of two, so a
// 32 KiB + 2 frame took 64 KiB of memory in a stream's receive buffer while it waited for a
// slow reader. Frames up to tcpChunk are still read (an older peer sends them).
const sendChunk = tcpChunk - 2

// idleWatch closes a flow that passed no byte either way for idle. A timer instead of a
// goroutine with a ticker per flow (its stack and ticker were ~10 KB per flow).
type idleWatch struct {
	idle  time.Duration
	last  atomic.Int64
	done  atomic.Bool
	timer atomic.Pointer[time.Timer]
	close func()
}

func newIdleWatch(idle time.Duration, close func()) *idleWatch {
	w := &idleWatch{idle: idle, close: close}
	w.touch()
	w.arm(idle)
	return w
}

func (w *idleWatch) touch() { w.last.Store(time.Now().UnixNano()) }

func (w *idleWatch) arm(d time.Duration) {
	t := time.AfterFunc(d, w.fire)
	w.timer.Store(t)
	if w.done.Load() { // stopped meanwhile: do not keep the flow referenced for idle
		t.Stop()
	}
}

func (w *idleWatch) fire() {
	if w.done.Load() {
		return
	}
	if quiet := time.Since(time.Unix(0, w.last.Load())); quiet < w.idle {
		w.arm(w.idle - quiet)
		return
	}
	w.close()
}

func (w *idleWatch) stop() {
	w.done.Store(true)
	if t := w.timer.Load(); t != nil {
		t.Stop()
	}
}

// relayTCP copies both ways until both sides finished, an error, or idle passes with no
// byte either way. The calling goroutine copies one way and one more goroutine the other.
func relayTCP(local *net.TCPConn, remote channel, idle time.Duration) {
	closeBoth := func() { local.Close(); remote.Close() }
	watch := newIdleWatch(idle, closeBoth)
	defer watch.stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if relayDown(local, remote, watch) != nil {
			closeBoth()
		}
	}()
	if relayUp(local, remote, watch) != nil {
		closeBoth()
	}
	<-done
}

// relayUp sends what local sends as frames on remote, and an empty frame at local's end.
func relayUp(local *net.TCPConn, remote channel, watch *idleWatch) error {
	readable := newReadWaiter(local)
	for {
		if err := readable.wait(); err != nil {
			return err
		}
		bp := chunkPool.Get().(*[]byte)
		buf := *bp
		for {
			// the frame header goes in front of the data in one buffer: one write per chunk
			n, err := local.Read(buf[2 : 2+sendChunk])
			if n > 0 {
				watch.touch()
				binary.BigEndian.PutUint16(buf, uint16(n))
				if writeErr := writeAll(remote, buf[:2+n]); writeErr != nil {
					chunkPool.Put(bp)
					return writeErr
				}
			}
			if err != nil {
				chunkPool.Put(bp)
				if errors.Is(err, io.EOF) {
					return writeFrame(remote, nil)
				}
				return err
			}
			if n < sendChunk {
				break // drained: give the buffer back while the flow waits
			}
		}
		chunkPool.Put(bp)
	}
}

// relayDown writes the frames from remote to local, and half-closes local at the empty one.
func relayDown(local *net.TCPConn, remote channel, watch *idleWatch) error {
	var header [2]byte
	for {
		// the header is read before a buffer is taken: an idle flow waits here holding none
		if _, err := io.ReadFull(remote, header[:]); err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size == 0 {
			return local.CloseWrite()
		}
		if size > tcpChunk {
			return errors.New("frame exceeds allowed size")
		}
		bp := chunkPool.Get().(*[]byte)
		payload := (*bp)[:size]
		_, err := io.ReadFull(remote, payload)
		if err == nil {
			watch.touch()
			err = writeAll(local, payload)
		}
		chunkPool.Put(bp)
		if err != nil {
			return err
		}
	}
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
