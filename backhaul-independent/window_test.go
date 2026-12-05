package main

import (
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// muxPair is one smux session pair over loopback TCP with the relay's settings.
func muxPair(t *testing.T) (*smux.Session, *smux.Session) {
	t.Helper()
	l := tcpListen(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-accepted
	cfg := muxConfig(config{})
	client, err := smux.Client(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	server, err := smux.Server(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// sendAhead writes to a stream until stopped and counts what went out; pace > 0 sleeps that
// long after each chunk (a sender slower than loopback, as over a real route).
func sendAhead(s *smux.Stream, sent *atomic.Int64, pace time.Duration) {
	chunk := make([]byte, sendChunk+2)
	for {
		n, err := s.Write(chunk)
		sent.Add(int64(n))
		if err != nil {
			return
		}
		if pace > 0 {
			time.Sleep(pace)
		}
	}
}

// A reader slower than the sender (a user on a slow link) keeps a small window: the sender
// cannot park the full stream window (8 MB) of data in the receiver's memory.
func TestSlowReaderKeepsSmallWindow(t *testing.T) {
	client, server := muxPair(t)
	out, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	in, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int64
	go sendAhead(out, &sent, 0)
	time.Sleep(200 * time.Millisecond)
	read := 0
	b := make([]byte, 1024)
	for i := 0; i < 20; i++ { // a trickle, far slower than the sender
		n, err := in.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		read += n
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if ahead := sent.Load() - int64(read); ahead > 1<<20 {
		t.Fatalf("%d KB waits unread for a slow reader, want under 1 MB (window %d KB)", ahead>>10, defaultWindowKB)
	}
	runtime.KeepAlive(in)
}

// A reader that keeps up gets the full window, so one flow still reaches window / round trip.
func TestFastReaderGetsFullWindow(t *testing.T) {
	client, server := muxPair(t)
	out, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	in, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int64
	go sendAhead(out, &sent, 500*time.Microsecond)
	// read as fast as data comes for a while: the window grows
	read, _ := io.CopyN(io.Discard, in, 24<<20)
	// then stop: the sender runs ahead by the grown window
	want := int64(defaultWindowKB) << 10 / 2
	for until := time.Now().Add(5 * time.Second); sent.Load()-read < want && time.Now().Before(until); {
		time.Sleep(50 * time.Millisecond)
	}
	if ahead := sent.Load() - read; ahead < want {
		t.Fatalf("the window stayed at %d KB after a fast reader, want ~%d KB", ahead>>10, defaultWindowKB)
	}
	runtime.KeepAlive(in) // smux closes a stream nobody holds (a finalizer)
}
