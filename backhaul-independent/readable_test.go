package main

import (
	"io"
	"net"
	"testing"
	"time"
)

// wait returns only once the peer sent something (or closed), and again for each new chunk.
func TestReadWaiter(t *testing.T) {
	l := tcpListen(t)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for i := 0; i < 3; i++ {
			time.Sleep(50 * time.Millisecond)
			c.Write([]byte{byte(i)})
		}
	}()
	c, err := net.DialTCP("tcp", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w := newReadWaiter(c)
	var b [1]byte
	for i := 0; i < 3; i++ {
		if err := w.wait(); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(time.Second)) // the wait must not end early
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != byte(i) {
			t.Fatalf("chunk %d: %v %d", i, err, b[0])
		}
		c.SetReadDeadline(time.Time{})
	}
	if err := w.wait(); err != nil { // end of stream: readable
		t.Fatal(err)
	}
	if _, err := c.Read(b[:]); err != io.EOF {
		t.Fatalf("after the end: %v", err)
	}
}

// A flow's wait allocates nothing (it runs once per chunk on a busy flow).
func TestReadWaiterAllocs(t *testing.T) {
	l := tcpListen(t)
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			c.Write([]byte{1})
			time.Sleep(time.Second)
		}
	}()
	c, err := net.DialTCP("tcp", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w := newReadWaiter(c)
	w.wait()
	if n := testing.AllocsPerRun(100, func() { w.wait() }); n != 0 {
		t.Fatalf("%v allocations per wait", n)
	}
}
