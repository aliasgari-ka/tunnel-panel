package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const testSecret = "test-only-shared-secret-is-at-least-32-bytes"

func TestAuthentication(t *testing.T) {
	for _, bad := range []bool{false, true} {
		c := config{Transport: "tcp", token: testSecret}
		server, client := net.Pipe()
		result := make(chan error, 1)
		clientFinished := make(chan struct{})
		go func() {
			defer server.Close()
			_, _, err := authenticateServer(server, c)
			result <- err
			if err == nil {
				<-clientFinished
			}
		}()
		cc := c
		if bad {
			cc.token += "-wrong"
		}
		err := authenticateClient(client, cc, roleControl, ticket{})
		serverErr := <-result
		client.Close()
		close(clientFinished)
		if (err != nil) != bad {
			t.Fatalf("bad key = %v: client error = %v", bad, err)
		}
		if (serverErr != nil) != bad {
			t.Fatalf("bad key = %v: server error = %v", bad, serverErr)
		}
	}
}

func TestConfiguration(t *testing.T) {
	t.Setenv("RELAY_TEST_SECRET", testSecret)
	base := `role = "client"
transport = "tcp"
address = "127.0.0.1:8443"
token_env = "RELAY_TEST_SECRET"
[[route]]
id = "service"
network = "tcp"
address = "127.0.0.1:8080"
`
	for _, test := range []struct {
		name, extra string
		invalid     bool
	}{
		{"valid", "", false},
		{"unknown key", "license = 'unknown'", true},
		{"duplicate route", "[[route]]\nid = 'service'\nnetwork = 'tcp'\naddress = '127.0.0.1:9090'\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client.toml")
			if err := os.WriteFile(path, []byte(base+test.extra), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := loadConfig(path)
			if (err != nil) != test.invalid {
				t.Fatalf("configuration error: %v", err)
			}
			if err == nil {
				cfg, err := c.tlsConfig()
				if err != nil || cfg == nil || cfg.InsecureSkipVerify {
					t.Fatalf("expected verified TLS: %v, %v", cfg, err)
				}
			}
		})
	}
}

func TestControlHeartbeat(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &peer{ctx: ctx, control: server}
	result := make(chan error, 1)
	go func() { result <- p.monitor(0) }()
	command, err := readByte(client)
	if err != nil || command != cmdPing {
		t.Fatalf("expected ping, received %d: %v", command, err)
	}
	if err := writeAll(client, []byte{cmdPong}); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-result; err != context.Canceled {
		t.Fatalf("expected heartbeat cancellation: %v", err)
	}
}

func TestEndToEnd(t *testing.T) {
	serverTLS, clientTLS := testTLS(t)
	matrix := []struct {
		mode   string
		secure bool
	}{{"tcp", false}, {"tcp", true}, {"tcpmux", false}, {"tcpmux", true}, {"ws", false}, {"wsmux", false}, {"wss", true}, {"wssmux", true}}
	for _, m := range matrix {
		name := m.mode
		if m.secure {
			name += "/tls"
		}
		t.Run(name, func(t *testing.T) {
			backbone := tcpListen(t)
			tcpIngress := tcpListen(t)
			mismatchIngress := tcpListen(t)
			udpIngress := udpListen(t)
			tcpTarget := tcpListen(t)
			udpTarget := udpListen(t)
			go echoTCP(tcpTarget)
			go echoUDP(udpTarget)
			ctx, cancel := context.WithCancel(context.Background())
			var workers sync.WaitGroup
			t.Cleanup(func() { cancel(); workers.Wait() })
			start := func(fn func()) {
				workers.Add(1)
				go func() { defer workers.Done(); fn() }()
			}
			sc := config{Role: "server", Transport: m.mode, Address: backbone.Addr().String(), token: testSecret}
			cc := config{Role: "client", Transport: m.mode, Address: sc.Address, token: testSecret, Routes: []route{
				{"stream", "tcp", tcpTarget.Addr().String()},
				{"datagram", "udp", udpTarget.LocalAddr().String()},
			}}
			var sTLS, cTLS *tls.Config
			if m.secure {
				sTLS, cTLS = serverTLS, clientTLS
			}
			peers := &peerSlot{}
			slots := make(chan struct{}, maxFlows)
			start(func() {
				serveCarriers(ctx, backbone, sc, sTLS, func(conn channel, authed func()) { peers.handle(ctx, sc, conn, authed) })
			})
			context.AfterFunc(ctx, func() { tcpIngress.Close(); mismatchIngress.Close(); udpIngress.Close() })
			start(func() { serveTCP(tcpIngress, route{ID: "stream", Network: "tcp"}, peers, slots, time.Minute) })
			start(func() { serveTCP(mismatchIngress, route{ID: "missing", Network: "tcp"}, peers, slots, time.Minute) })
			start(func() { serveUDP(ctx, udpIngress, route{ID: "datagram", Network: "udp"}, peers, slots) })
			if m.secure {
				badTLS := clientTLS.Clone()
				badTLS.ServerName = "wrong.example"
				if conn, err := dialCarrier(ctx, cc, badTLS); err == nil {
					conn.Close()
					t.Fatal("carrier accepted wrong TLS server identity")
				}
			}
			start(func() { runClient(ctx, cc, cTLS) })
			until := time.Now().Add(5 * time.Second)
			for peers.current() == nil {
				if time.Now().After(until) {
					t.Fatal("control channel did not become ready")
				}
				time.Sleep(5 * time.Millisecond)
			}
			waitCarriers(t, peers, cc.carriers())
			before := peers.snapshot()
			wrong, err := net.DialTimeout("tcp", mismatchIngress.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			wrong.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err = wrong.Read(make([]byte, 1))
			wrong.Close()
			if err == nil {
				t.Fatal("unknown route returned data")
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("unknown route was not promptly rejected")
			}
			if after := peers.snapshot(); after != before {
				t.Fatal("unknown route replaced the control connection")
			}
			for i := 1; i <= 3; i++ {
				t.Run(string(rune('A'+i-1)), func(t *testing.T) {
					t.Parallel()
					exchangeTCP(t, tcpIngress.Addr().String(), bytes.Repeat([]byte{byte(i)}, 96<<10))
					exchangeUDP(t, udpIngress.LocalAddr().(*net.UDPAddr), []byte{byte(i), 0, 255})
				})
			}
		})
	}
}

func tcpListen(t testing.TB) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func udpListen(t *testing.T) *net.UDPConn {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func echoTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			// The target intentionally waits for FIN before sending a reply.
			data, err := io.ReadAll(conn)
			if err == nil {
				writeAll(conn, data)
			}
		}()
	}
}

func echoUDP(conn *net.UDPConn) {
	buf := make([]byte, 65536)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		conn.WriteToUDPAddrPort(buf[:n], addr)
	}
}

func exchangeTCP(t *testing.T, address string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeAll(conn, payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("TCP echo got %d bytes: %v", len(reply), err)
	}
}

func exchangeUDP(t *testing.T, address *net.UDPAddr, payload []byte) {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	for _, packet := range [][]byte{payload, {}, bytes.Repeat(payload, 12000)} {
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 65536)
		n, err := conn.Read(reply)
		if err != nil || !bytes.Equal(reply[:n], packet) {
			t.Fatalf("UDP echo got %d bytes: %v", n, err)
		}
	}
}

func testTLS(t testing.TB) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &tls.Config{MinVersion: tls.VersionTLS12, DynamicRecordSizingDisabled: fullRecords, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{MinVersion: tls.VersionTLS12, DynamicRecordSizingDisabled: fullRecords, RootCAs: roots, ServerName: "127.0.0.1"}
}

// fullRecords: the test TLS configs send full records from the start, as tlsConfig does.
var fullRecords = func() bool {
	t, _ := config{Role: "client", Transport: "tcpmux", Address: "127.0.0.1:1"}.tlsConfig()
	return t.DynamicRecordSizingDisabled
}()
