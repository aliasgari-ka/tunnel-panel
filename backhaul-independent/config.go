package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/BurntSushi/toml"
)

type route struct {
	ID      string `toml:"id"`
	Network string `toml:"network"`
	Address string `toml:"address"`
}

type config struct {
	Role           string `toml:"role"`
	Transport      string `toml:"transport"`
	Address        string `toml:"address"`
	TokenEnv       string `toml:"token_env"`
	AllowPlaintext bool   `toml:"allow_plaintext"`
	Certificate    string `toml:"certificate"`
	PrivateKey     string `toml:"private_key"`
	CAFile         string `toml:"ca_file"`
	ServerName     string `toml:"server_name"`
	// IdleTimeout: seconds a TCP flow may pass no bytes either way before it is closed
	// (0 = defaultIdle). Users' apps keep idle connections; without a limit they pile up.
	IdleTimeout int `toml:"idle_timeout"`
	// Carriers: mux carriers the client keeps open (tcpmux/wsmux/wssmux; 0 = defaultCarriers).
	// Flows go to the carrier with the fewest streams. The server takes up to maxCarriers.
	Carriers int `toml:"carriers"`
	// StreamWindowKB: smux receive window per flow in KiB (0 = defaultWindow). One flow's speed
	// is at most window / round trip.
	StreamWindowKB int `toml:"stream_window_kb"`
	// Pool: idle connections the client keeps open for new TCP flows, one flow each, at least
	// (0 = none, at most maxPool); it grows while flows come fast. See pool.go.
	Pool int `toml:"pool"`
	// Congestion: TCP congestion control of the carriers ("" = bbr, "system" = kernel default).
	Congestion string  `toml:"congestion"`
	Routes     []route `toml:"route"`
	token      string
}

const (
	setupTimeout = 10 * time.Second
	// authTimeout bounds TLS + the HMAC handshake of an incoming carrier: a scanner holds a
	// pre-auth slot this long at most.
	authTimeout = 5 * time.Second
	// heartbeat: an older server's ping interval (the client's wait for a ping is at most
	// heartbeat + setupTimeout, see pingWatch).
	heartbeat = 10 * time.Second
	// pingEvery / pongWait: the server pings each carrier every pingEvery and gives it up when
	// a pong takes longer than pongWait (it was 10 s and 10 s: a dead carrier took up to 20 s
	// to find). clientPingWait: the least the client waits for the next ping.
	pingEvery      = 2 * time.Second
	pongWait       = 6 * time.Second
	clientPingWait = 8 * time.Second
	// carrierReport: how often the server logs each carrier's round trip, jitter and streams.
	carrierReport = 10 * time.Minute
	// slowCarrier: a carrier whose round trip is more than twice the best carrier's plus this
	// takes no new flows (pickCarrier).
	slowCarrier = 50 * time.Millisecond
	// reconnect: see backoff
	reconnectMin     = 200 * time.Millisecond
	reconnectMax     = 8 * time.Second
	reconnectHealthy = 30 * time.Second
	udpIdle          = 60 * time.Second
	defaultIdle      = 10 * time.Minute
	// maxFlows: concurrent forwarded flows (a tunnel carries every user's connections — the
	// England route held ~450 at night; 128 cut users off).
	maxFlows = 16384
	// maxPreAuth / maxPreAuthPerSource: carriers that have not authenticated yet, in all and
	// from one address. Authenticated carriers no longer count.
	maxPreAuth          = 1024
	maxPreAuthPerSource = 128
	// clientDialing: the client's pooled and per-flow connections in their handshake at once
	// (with maxCarriers below maxPreAuthPerSource, so a burst of new flows queues instead of
	// being refused). It bounds how fast the pool refills: ~96 / 0.5 s = ~190 flows a second
	// on a 120 ms route, on top of the stock.
	clientDialing = 96
	// carriers: several mux carriers (see config.Carriers)
	defaultCarriers = 4
	maxCarriers     = 16
	defaultWindowKB = 8192
)

func (c config) carriers() int {
	if !c.mux() {
		return 1
	}
	if c.Carriers > 0 {
		return c.Carriers
	}
	return defaultCarriers
}

// congestion is the carriers' congestion control, "" for the kernel default.
func (c config) congestion() string {
	switch c.Congestion {
	case "":
		return "bbr"
	case "system":
		return ""
	}
	return c.Congestion
}

var congestionName = regexp.MustCompile("^[a-z0-9_]{1,15}$")

func (c config) streamWindow() int {
	if c.StreamWindowKB > 0 {
		return c.StreamWindowKB << 10
	}
	return defaultWindowKB << 10
}

func (c config) idle() time.Duration {
	if c.IdleTimeout > 0 {
		return time.Duration(c.IdleTimeout) * time.Second
	}
	return defaultIdle
}

var routeID = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

func loadConfig(path string) (config, error) {
	var c config
	metadata, err := toml.DecodeFile(path, &c)
	if err != nil {
		return c, err
	}
	if fields := metadata.Undecoded(); len(fields) != 0 {
		return c, fmt.Errorf("unknown configuration fields: %v", fields)
	}
	for _, name := range []*string{&c.Certificate, &c.PrivateKey, &c.CAFile} {
		if *name != "" && !filepath.IsAbs(*name) {
			*name = filepath.Join(filepath.Dir(path), *name)
		}
	}
	c.token = os.Getenv(c.TokenEnv)
	return c, c.validate()
}

func (c config) mux() bool {
	return c.Transport == "tcpmux" || c.Transport == "wsmux" || c.Transport == "wssmux"
}

func (c config) web() bool {
	return c.Transport == "ws" || c.Transport == "wsmux" || c.Transport == "wss" || c.Transport == "wssmux"
}

func (c config) secureWeb() bool { return c.Transport == "wss" || c.Transport == "wssmux" }

func (c config) validate() error {
	if c.Role != "client" && c.Role != "server" {
		return errors.New("role must be client or server")
	}
	switch c.Transport {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux":
	default:
		return errors.New("unsupported transport")
	}
	if c.TokenEnv == "" || len(c.token) < 32 || len(c.token) > 1024 {
		return errors.New("token_env must name an environment variable containing a 32–1024 byte shared secret")
	}
	if err := validateAddress(c.Address, c.Role == "server"); err != nil {
		return err
	}
	if c.IdleTimeout < 0 || c.IdleTimeout > 86400 {
		return errors.New("idle_timeout must be 0-86400 seconds")
	}
	if c.Carriers < 0 || c.Carriers > maxCarriers {
		return fmt.Errorf("carriers must be 0-%d", maxCarriers)
	}
	if c.StreamWindowKB != 0 && (c.StreamWindowKB < 64 || c.StreamWindowKB > 65536) {
		return errors.New("stream_window_kb must be 64-65536")
	}
	if c.Pool < 0 || c.Pool > maxPool {
		return fmt.Errorf("pool must be 0-%d", maxPool)
	}
	if c.Congestion != "" && !congestionName.MatchString(c.Congestion) {
		return errors.New("congestion must be a kernel congestion control name (bbr, cubic) or system")
	}
	if len(c.Routes) == 0 {
		return errors.New("at least one route is required")
	}
	ids := make(map[string]bool)
	for _, r := range c.Routes {
		if !routeID.MatchString(r.ID) || ids[r.ID] {
			return fmt.Errorf("invalid or duplicate route id %q", r.ID)
		}
		ids[r.ID] = true
		if r.Network != "tcp" && r.Network != "udp" {
			return fmt.Errorf("route %q must use tcp or udp", r.ID)
		}
		if err := validateAddress(r.Address, c.Role == "server"); err != nil {
			return fmt.Errorf("route %q: %w", r.ID, err)
		}
	}
	return nil
}

func validateAddress(address string, allowWildcard bool) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if host == "" && !allowWildcard {
		return errors.New("destination host is required")
	}
	if !regexp.MustCompile("^[0-9]{1,5}$").MatchString(port) {
		return fmt.Errorf("invalid numeric port in %q", address)
	}
	p, err := net.LookupPort("tcp", port)
	if err != nil || p == 0 {
		return fmt.Errorf("invalid port in %q", address)
	}
	return nil
}

func (c config) tlsConfig() (*tls.Config, error) {
	if c.Role == "server" && (c.CAFile != "" || c.ServerName != "") {
		return nil, errors.New("ca_file and server_name are client settings")
	}
	if c.Role == "client" && (c.Certificate != "" || c.PrivateKey != "") {
		return nil, errors.New("certificate and private_key are server settings")
	}
	// full 16 KB records from the first byte: Go starts each connection with ~1 KB records
	// (for browsers' first paint), one system call each, and every pooled flow is a new
	// connection
	t := &tls.Config{MinVersion: tls.VersionTLS12, DynamicRecordSizingDisabled: true}
	if c.AllowPlaintext {
		if c.secureWeb() || c.Certificate != "" || c.PrivateKey != "" || c.CAFile != "" || c.ServerName != "" {
			return nil, errors.New("plaintext is incompatible with TLS settings")
		}
		return nil, nil
	}
	if c.web() && !c.secureWeb() {
		return nil, errors.New("use wss or wssmux for TLS with WebSocket")
	}
	if c.Role == "server" {
		pair, err := tls.LoadX509KeyPair(c.Certificate, c.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("server TLS certificate and key: %w", err)
		}
		t.Certificates = []tls.Certificate{pair}
	} else {
		// resumed sessions (TLS 1.3 tickets) skip the certificate's signature and check on
		// each of the many pooled connections the client keeps opening
		t.ClientSessionCache = tls.NewLRUClientSessionCache(64)
		t.ServerName = c.ServerName
		if t.ServerName == "" {
			t.ServerName, _, _ = net.SplitHostPort(c.Address)
		}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, err
			}
			t.RootCAs = x509.NewCertPool()
			if !t.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("ca_file contains no PEM certificates")
			}
		}
	}
	return t, nil
}
