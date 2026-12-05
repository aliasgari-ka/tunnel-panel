package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitCarriers(t *testing.T, peers *peerSlot, n int) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); peers.ready() != n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d carriers ready, want %d", peers.ready(), n)
		}
	}
}

func echoOnce(t *testing.T, c net.Conn, b byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	msg := bytes.Repeat([]byte{b}, 1000)
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo through the relay: %v", err)
	}
}

// Several mux carriers: flows spread over them, a carrier that resets takes only its own
// flows with it, new flows keep working meanwhile, and the client dials that slot again.
func TestCarriers(t *testing.T) {
	for _, transport := range []string{"tcpmux", "wssmux"} {
		t.Run(transport, func(t *testing.T) {
			addr, peers := relayPairN(t, transport, true, 0, 4)
			waitCarriers(t, peers, 4)
			var flows []net.Conn
			for i := 0; i < 16; i++ {
				c, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				echoOnce(t, c, byte(i))
				flows = append(flows, c)
			}
			peers.mu.Lock()
			var victim *peer
			for slot, p := range peers.peers {
				if n := p.mux.NumStreams(); n < 3 || n > 6 { // 16 flows + control over 4 carriers
					t.Errorf("carrier %d holds %d streams: flows are not spread", slot, n)
				}
				if slot == 2 {
					victim = p
				}
			}
			peers.mu.Unlock()
			lost := victim.mux.NumStreams() - 1
			victim.mux.Close() // a reset on one carrier
			alive := 0
			for i, c := range flows {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write([]byte{byte(i)}); err != nil {
					continue
				}
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err == nil && b[0] == byte(i) {
					alive++
				}
			}
			if alive != len(flows)-lost {
				t.Fatalf("%d of %d flows alive after one carrier of 4 reset, want %d", alive, len(flows), len(flows)-lost)
			}
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			echoOnce(t, c, 'n')
			waitCarriers(t, peers, 4) // slot 2 dialed again
		})
	}
}

// One carrier for per-flow transports, whatever carriers says.
func TestCarriersPerFlowTransport(t *testing.T) {
	addr, peers := relayPairN(t, "tcp", true, 0, 4)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoOnce(t, c, 'x')
	if n := peers.ready(); n != 1 {
		t.Fatalf("%d control carriers for tcp, want 1", n)
	}
}

func TestCarrierAndWindowSettings(t *testing.T) {
	if (config{Transport: "wssmux"}).carriers() != defaultCarriers || (config{Transport: "wss", Carriers: 8}).carriers() != 1 {
		t.Fatal("carrier defaults")
	}
	if muxConfig(config{}).MaxStreamBuffer != defaultWindowKB<<10 || muxConfig(config{StreamWindowKB: 8192}).MaxStreamBuffer != 8<<20 {
		t.Fatal("stream window")
	}
	t.Setenv("RELAY_TEST_SECRET", testSecret)
	base := "role = \"client\"\ntransport = \"wssmux\"\naddress = \"127.0.0.1:8443\"\ntoken_env = \"RELAY_TEST_SECRET\"\n"
	route := "[[route]]\nid = \"s\"\nnetwork = \"tcp\"\naddress = \"127.0.0.1:80\"\n"
	for extra, ok := range map[string]bool{
		"carriers = 8\nstream_window_kb = 8192\n": true, "carriers = 17\n": false, "carriers = -1\n": false,
		"stream_window_kb = 32\n": false, "stream_window_kb = 70000\n": false,
	} {
		path := filepath.Join(t.TempDir(), "c.toml")
		os.WriteFile(path, []byte(base+extra+route), 0o600)
		_, err := loadConfig(path)
		if (err == nil) != ok {
			t.Errorf("%q: error %v", strings.TrimSpace(extra), err)
		}
	}
}

// snapshot names the carriers in their slots (a test compares two of them).
func (s *peerSlot) snapshot() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := ""
	for slot := 0; slot < maxCarriers; slot++ {
		out += fmt.Sprintf("%p,", s.peers[byte(slot)])
	}
	return out
}

func TestCongestionSetting(t *testing.T) {
	if (config{}).congestion() != "bbr" || (config{Congestion: "system"}).congestion() != "" || (config{Congestion: "cubic"}).congestion() != "cubic" {
		t.Fatal("congestion defaults")
	}
	for name, ok := range map[string]bool{"": true, "bbr": true, "system": true, "cubic": true, "BBR;rm": false, "averyveryverylongname": false} {
		c := config{Role: "client", Transport: "tcpmux", Address: "127.0.0.1:1", TokenEnv: "X", token: testSecret, Congestion: name,
			Routes: []route{{"s", "tcp", "127.0.0.1:80"}}}
		if err := c.validate(); (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
}
