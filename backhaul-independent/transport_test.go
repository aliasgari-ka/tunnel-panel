package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// SetDeadline(zero) must also clear a write deadline set before with SetWriteDeadline: the
// server sends a pooled connection's route header under one, then the flow runs for hours.
func TestWebChannelClearsWriteDeadline(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		ch := wrapWeb(c)
		buf := make([]byte, 16)
		n, _ := ch.Read(buf)
		got <- buf[:n]
	}))
	defer srv.Close()
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := wrapWeb(c)
	defer ch.Close()
	if err := ch.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := ch.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := ch.Write([]byte("late")); err != nil {
		t.Fatalf("write after the cleared deadline: %v", err)
	}
	select {
	case b := <-got:
		if string(b) != "late" {
			t.Fatalf("got %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing arrived")
	}
}

type countingConn struct {
	net.Conn
	writes *atomic.Int64
}

func (c countingConn) Write(p []byte) (int, error) { c.writes.Add(1); return c.Conn.Write(p) }

// A relay chunk (and the largest smux frame) goes out as one WebSocket frame, one write to the
// socket: with gorilla's default 4 KB buffer the client sent each 32 KB chunk as 8 frames.
func TestWebChunkIsOneFrame(t *testing.T) {
	got := make(chan int, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := webUpgrader().Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		ch := wrapWeb(c)
		buf := make([]byte, 128<<10)
		for {
			n, err := ch.Read(buf)
			if err != nil {
				return
			}
			got <- n
		}
	}))
	defer srv.Close()
	var writes atomic.Int64
	var d net.Dialer
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return countingConn{c, &writes}, nil
	}
	c, _, err := webDialer(dial, nil).Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := wrapWeb(c)
	defer ch.Close()
	for _, size := range []int{sendChunk + 2, 65535 + 8} {
		before := writes.Load()
		if _, err := ch.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		if n := writes.Load() - before; n != 1 {
			t.Fatalf("a %d-byte message took %d writes, want 1", size, n)
		}
		for left := size; left > 0; {
			select {
			case n := <-got:
				left -= n
			case <-time.After(3 * time.Second):
				t.Fatal("the message did not arrive")
			}
		}
	}
}

// Every pooled flow is a new TLS connection: it sends full records from its first byte, not
// Go's ~1 KB starting records (a system call each).
func TestTLSFullRecords(t *testing.T) {
	if !fullRecords {
		t.Fatal("tlsConfig keeps dynamic record sizing")
	}
}
