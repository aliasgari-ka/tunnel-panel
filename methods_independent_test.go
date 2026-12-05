package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"strconv"
	"strings"
	"testing"
)

func TestIndependentRelayPlans(t *testing.T) {
	m := methodByID[independentRelayID]
	tun := &Tunnel{ID: "relay-test", Name: "relay test", Family: "v4", Index: 12, Ports: "8080=80,9050-9051,40049-40051",
		Options: map[string]map[string]string{independentRelayID: {"accept_udp": "true"}}}
	iran := &Server{IPv4: "192.0.2.10"}
	foreign := &Server{IPv4: "192.0.2.11"}
	dir := tunnelDir(tun)
	ir, kh, err := buildPlans(m, tun, iran, foreign, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	srv := string(ir.Files[dir+"/independent.toml"].Content)
	cli := string(kh.Files[dir+"/independent.toml"].Content)
	if strings.Count(srv, `id = "tcp-40050"`) != 1 {
		t.Fatal("the speed-test port must appear only once even when included in a range")
	}
	for _, want := range []string{`role = "server"`, `address = "0.0.0.0:40048"`, `id = "udp-8080"`, `address = "0.0.0.0:9051"`} {
		if !strings.Contains(srv, want) {
			t.Errorf("server configuration missing %q", want)
		}
	}
	for _, want := range []string{`role = "client"`, `address = "192.0.2.10:40048"`, `id = "udp-8080"`, `address = "127.0.0.1:80"`, `address = "127.0.0.1:9051"`} {
		if !strings.Contains(cli, want) {
			t.Errorf("client configuration missing %q", want)
		}
	}
	tokenPath, keyPath, certPath := dir+"/independent.env", dir+"/independent.key", dir+"/independent.crt"
	if ir.Files[tokenPath].Mode != 0o600 || kh.Files[tokenPath].Mode != 0o600 ||
		len(ir.Files[tokenPath].Content) < 32 || !bytes.Equal(ir.Files[tokenPath].Content, kh.Files[tokenPath].Content) ||
		!strings.Contains(renderUnit(ir.Unit), "EnvironmentFile="+tokenPath) {
		t.Fatal("peers need matching secrets in private systemd environment files")
	}
	if _, exists := kh.Files[keyPath]; exists {
		t.Fatal("private key was sent to the client")
	}
	if ir.Files[keyPath].Mode != 0o600 {
		t.Fatal("private key has an unsafe file mode")
	}
	pair, err := tls.X509KeyPair(ir.Files[certPath].Content, ir.Files[keyPath].Content)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(kh.Files[certPath].Content) {
		t.Fatal("client trust anchor is not a certificate")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: iran.IPv4, Roots: roots}); err != nil {
		t.Fatal(err)
	}
	retry, _, err := buildPlans(m, tun, iran, foreign, Settings{})
	if err != nil || !bytes.Equal(retry.Files[certPath].Content, ir.Files[certPath].Content) {
		t.Fatal("reapply changed the pinned certificate")
	}
}

func TestIndependentRelayRejectsControlPortConflict(t *testing.T) {
	m := methodByID[independentRelayID]
	tun := &Tunnel{ID: "relay-conflict", Family: "v4", Index: 12, Ports: "40048"}
	_, _, err := buildPlans(m, tun, &Server{IPv4: "192.0.2.10"}, &Server{IPv4: "192.0.2.11"}, Settings{})
	if err == nil || !strings.Contains(err.Error(), "relay control listener") {
		t.Fatalf("expected a relay port conflict, got %v", err)
	}
}

// The relay is opt-in (no standby path of any tunnel until picked there), its default is
// wssmux, and its port and reverse-dial preflight are the panel's tunnel port.
func TestIndependentRelayDefaults(t *testing.T) {
	m := methodByID[independentRelayID]
	if m == nil || !m.OptIn {
		t.Fatal("the independent relay must be opt-in")
	}
	tun := &Tunnel{ID: "relay-def", Name: "d", Family: "v4", Index: 12, Ports: "8080=80"}
	if key, ok := reverseTCPPort(m, tun); key != "tunnel_port" || !ok {
		t.Fatalf("reverse preflight key %q %v", key, ok)
	}
	ir, kh, err := buildPlans(m, tun, &Server{IPv4: "192.0.2.10"}, &Server{IPv4: "192.0.2.11"}, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	dir := tunnelDir(tun)
	for _, side := range []SidePlan{ir, kh} {
		cfg := string(side.Files[dir+"/independent.toml"].Content)
		if !strings.Contains(cfg, `transport = "wssmux"`) || !strings.Contains(cfg, "idle_timeout = 600") {
			t.Errorf("default config:\n%s", cfg)
		}
		if strings.Contains(cfg, "allow_plaintext") || strings.Contains(cfg, "BACKHAUL_RELAY_TOKEN=") {
			t.Errorf("plaintext or the secret in the config:\n%s", cfg)
		}
	}
	tun.Options = map[string]map[string]string{independentRelayID: {"idle_timeout": "5"}}
	if _, _, err := buildPlans(m, tun, &Server{IPv4: "192.0.2.10"}, &Server{IPv4: "192.0.2.11"}, Settings{}); err == nil {
		t.Fatal("an idle timeout of 5 s was accepted")
	}
}

// Opt-in in hot standby: auto mode never adds it to a tunnel, but a path picked by hand
// (already among the tunnel's paths, or asked for) is kept.
func TestIndependentRelayHSOptIn(t *testing.T) {
	m := methodByID[independentRelayID]
	tn := &Tunnel{ID: "hsind", Name: "hs", Family: "v4", Index: 13, Ports: "8080", ServerID: "ir", ForeignID: "kh",
		Active: "gre", HotStandby: true, Paths: []HSPath{{Method: "gre", Family: "v4", Index: 13}}}
	a := hsTestApp(t, tn)
	if a.hsCandidate(tn, m, "v4") {
		t.Fatal("auto mode took up the opt-in relay")
	}
	tn.Paths = append(tn.Paths, HSPath{Method: independentRelayID, Family: "v4", Index: 14})
	if !a.hsCandidate(tn, m, "v4") {
		t.Fatal("a relay path picked by hand is not kept")
	}
}

// As a hot-standby path the relay's ports carry a destination host (the switcher's probe
// port, "N=127.0.0.1:P"): it must build, and forward the probe port to that host.
func TestIndependentRelayAsHotStandbyPath(t *testing.T) {
	m := methodByID[independentRelayID]
	tun := &Tunnel{ID: "2b5ab96922ab", Name: "hs", Family: "v4", Index: 2, Ports: "23122", HotStandby: true}
	pt := pathTunnel(tun, HSPath{Method: independentRelayID, Family: "v4", Index: 104})
	if !strings.Contains(pt.Ports, "=127.0.0.1:") {
		t.Fatalf("path ports %q carry no probe destination host", pt.Ports)
	}
	ir, kh, err := buildPlans(m, pt, &Server{IPv4: "192.0.2.10"}, &Server{IPv4: "192.0.2.11"}, Settings{})
	if err != nil {
		t.Fatalf("relay as a hot-standby path: %v", err)
	}
	dir := tunnelDir(pt)
	probe := strconv.Itoa(hsInternal(HSPath{Index: 104}, 19))
	if srv := string(ir.Files[dir+"/independent.toml"].Content); !strings.Contains(srv, `address = "0.0.0.0:`+probe+`"`) {
		t.Errorf("server config does not listen on the probe port %s:\n%s", probe, srv)
	}
	if cli := string(kh.Files[dir+"/independent.toml"].Content); !strings.Contains(cli, `address = "127.0.0.1:`+strconv.Itoa(hsProbePort(tun))+`"`) {
		t.Errorf("client config does not reach the probe target:\n%s", cli)
	}
}

// Carriers and the per-connection window reach both sides' configs, with sane bounds.
func TestIndependentRelayCarriersWindow(t *testing.T) {
	m := methodByID[independentRelayID]
	build := func(opts map[string]string) (string, string, error) {
		tun := &Tunnel{ID: "relay-carriers", Family: "v4", Index: 12, Ports: "8080",
			Options: map[string]map[string]string{independentRelayID: opts}}
		ir, kh, err := buildPlans(m, tun, &Server{IPv4: "192.0.2.10"}, &Server{IPv4: "192.0.2.11"}, Settings{})
		if err != nil {
			return "", "", err
		}
		dir := tunnelDir(tun)
		return string(ir.Files[dir+"/independent.toml"].Content), string(kh.Files[dir+"/independent.toml"].Content), nil
	}
	srv, cli, err := build(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, conf := range []string{srv, cli} {
		if !strings.Contains(conf, "carriers = 4\n") || !strings.Contains(conf, "stream_window_kb = 8192\n") || !strings.Contains(conf, "congestion = \"bbr\"\n") || !strings.Contains(conf, "pool = 32\n") {
			t.Errorf("defaults missing:\n%s", conf)
		}
	}
	if _, cli, _ = build(map[string]string{"carriers": "8", "stream_window": "16384"}); !strings.Contains(cli, "carriers = 8\n") || !strings.Contains(cli, "stream_window_kb = 16384\n") {
		t.Errorf("options not written:\n%s", cli)
	}
	if srv, _, _ = build(map[string]string{"congestion": "system"}); !strings.Contains(srv, "congestion = \"system\"\n") {
		t.Errorf("congestion not written:\n%s", srv)
	}
	if _, cli, _ = build(map[string]string{"pool": "0"}); !strings.Contains(cli, "pool = 0\n") {
		t.Errorf("pool 0 not written:\n%s", cli)
	}
	for _, bad := range []map[string]string{{"pool": "33"}, {"pool": "-1"}, {"congestion": "bbr;x"}, {"carriers": "0"}, {"carriers": "17"}, {"stream_window": "32"}, {"stream_window": "x"}} {
		if _, _, err := build(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
