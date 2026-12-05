package main

import (
	"strings"
	"testing"
)

// FRP's shared connection can be switched off (Xe107, 2026-12-05: its one carrier connection
// froze for ~30 s a dozen times a day with every user on it). The line goes to both ends —
// they don't connect when only one has it — and the pool of ready connections grows with it.
func TestFRPSeparateConnections(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "192.0.2.1"}
	fsrv := &Server{ID: "kh", IPv4: "198.51.100.2"}
	for _, tc := range []struct {
		name string
		opt  map[string]string
		mux  bool
		pool string
	}{
		{"default", map[string]string{}, true, "transport.poolCount = 32\n"},
		{"mux off", map[string]string{"mux": "false"}, false, "transport.poolCount = 256\n"},
		{"mux off, own pool", map[string]string{"mux": "false", "pool": "600"}, false, "transport.poolCount = 600\n"},
		{"mux on, own pool", map[string]string{"pool": "64"}, true, "transport.poolCount = 64\n"},
		{"pool out of range", map[string]string{"mux": "false", "pool": "99999"}, false, "transport.poolCount = 256\n"},
		{"pool not a number", map[string]string{"pool": "x"}, true, "transport.poolCount = 32\n"},
	} {
		tn := &Tunnel{ID: "t1", Name: "t", Family: "v4", Ports: "443", Index: 3,
			Options: map[string]map[string]string{"frp": tc.opt}, Secrets: map[string]string{}}
		ir, kh, err := buildPlans(methodFRP, tn, srv, fsrv, Settings{})
		if err != nil {
			t.Fatal(err)
		}
		frps := string(ir.Files[tunnelDir(tn)+"/frps.toml"].Content)
		frpc := string(kh.Files[tunnelDir(tn)+"/frpc.toml"].Content)
		const off = "transport.tcpMux = false\n"
		if got := strings.Contains(frps, off); got == tc.mux {
			t.Errorf("%s: frps.toml mux-off line present=%v:\n%s", tc.name, got, frps)
		}
		if got := strings.Contains(frpc, off); got == tc.mux {
			t.Errorf("%s: frpc.toml mux-off line present=%v:\n%s", tc.name, got, frpc)
		}
		if !strings.Contains(frpc, tc.pool) {
			t.Errorf("%s: frpc.toml lacks %q:\n%s", tc.name, tc.pool, frpc)
		}
		// a top-level key after a [[proxies]] table would belong to that proxy
		if i, j := strings.Index(frpc, off), strings.Index(frpc, "[[proxies]]"); i > j && i >= 0 {
			t.Errorf("%s: the mux line comes after the proxies:\n%s", tc.name, frpc)
		}
	}
}
