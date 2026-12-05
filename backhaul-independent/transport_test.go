package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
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
