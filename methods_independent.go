package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

const independentRelayID = "backhaul_independent"
const independentHelper = "backhaul-independent"
const independentBinary = "/opt/backhaul-independent/backhaul-independent"

func init() {
	register(&Method{
		ID: independentRelayID, Title: "Independent relay",
		Desc: "The panel's own reverse relay (source in backhaul-independent/, not the Backhaul or Premium binary): " +
			"TLS with a per-tunnel certificate and HMAC mutual authentication. Iran listens, foreign dials. " +
			"Opt-in: it becomes a path of a tunnel only when picked there.",
		Families: []string{"v4", "v6"}, Encrypt: "TLS + HMAC", Helper: independentHelper,
		OptIn: true,
		Fields: []Field{
			// wssmux: one TLS WebSocket carrier, flows as smux streams — no per-connection
			// handshake; on England it ran at BackPack speed while tcpmux (raw TLS) was shaped
			{Key: "transport", Label: "Transport", Type: "select", Default: "wssmux", Options: []string{"wssmux", "wss", "tcpmux", "tcp"},
				Help: "wssmux: one encrypted WebSocket carries every connection (no handshake per connection). wss / tcp: a new carrier per connection (~3 round trips more to open one). tcpmux: one raw TLS connection — shaped on some routes."},
			{Key: "carriers", Label: "Carriers", Type: "number", Default: "4",
				Help: "mux transports: this many encrypted connections share the users' connections (1-16). One that resets takes only its share of the connections with it, and the tunnel is not capped by one connection's window."},
			{Key: "stream_window", Label: "Window per connection (KB)", Type: "number", Default: "8192",
				Help: "mux transports: how much one connection may have in flight (64-65536). One connection's speed is at most window / round trip: 8192 KB is ~300 Mbit/s on a 105 ms route (England), 2048 KB was ~80."},
			{Key: "pool", Label: "Ready connections", Type: "number", Default: "32",
				Help: "connections the foreign server keeps open in advance, at least (0-32): each new user connection gets one of its own, so a single download starts at full speed instead of sharing a carrier whose speed estimate is low. While new connections come fast the pool grows on its own (about 4 s worth of them, up to 1024) and shrinks again slowly. 0 = no pool: every connection rides the carriers. When they run out, connections ride the carriers."},
			{Key: "congestion", Label: "Congestion control", Type: "select", Default: "bbr", Options: []string{"bbr", "cubic", "system"},
				Help: "TCP congestion control of the relay's own connections only (the server's other traffic keeps its setting). bbr keeps speed through random loss; cubic halves it at each loss; system = the server's default."},
			{Key: "tunnel_port", Label: "Tunnel port", Type: "number", Help: "blank = auto, unique per tunnel"},
			{Key: "idle_timeout", Label: "Idle timeout (s)", Type: "number", Default: "600", Help: "a connection that passes nothing either way this long is closed"},
			{Key: "accept_udp", Label: "Forward UDP too", Type: "bool", Default: "false"},
		},
		Build: independentPlans,
	})
}

func independentPlans(c *buildCtx) (ir, kh SidePlan, err error) {
	peerIP := net.ParseIP(c.D.IRPub)
	if peerIP == nil {
		return ir, kh, fmt.Errorf("independent relay requires an Iran server IP address")
	}
	transport := c.Opt("transport")
	switch transport {
	case "tcp", "tcpmux", "wss", "wssmux":
	default:
		return ir, kh, fmt.Errorf("unsupported independent relay transport")
	}
	idle := 600
	if v := strings.TrimSpace(c.Opt("idle_timeout")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 30 || n > 86400 {
			return ir, kh, fmt.Errorf("independent relay idle timeout must be 30-86400 seconds")
		}
		idle = n
	}
	carriers, err := independentNumber(c.Opt("carriers"), 4, 1, 16, "carriers")
	if err != nil {
		return ir, kh, err
	}
	window, err := independentNumber(c.Opt("stream_window"), 8192, 64, 65536, "window per connection (KB)")
	if err != nil {
		return ir, kh, err
	}
	pool, err := independentNumber(c.Opt("pool"), 32, 0, 32, "ready connections")
	if err != nil {
		return ir, kh, err
	}
	congestion := c.Opt("congestion")
	switch congestion {
	case "":
		congestion = "bbr"
	case "bbr", "cubic", "system":
	default:
		return ir, kh, fmt.Errorf("unsupported independent relay congestion control")
	}
	port := portOr(c.Opt("tunnel_port"), c.D.BasePort)
	control, err := strconv.Atoi(port)
	if err != nil || control < 1 || control > 65535 || strconv.Itoa(control) != port {
		return ir, kh, fmt.Errorf("invalid independent relay tunnel port")
	}
	// expandPortPairs, not validatePorts: a hot-standby path's ports carry a destination host
	// ("51339=127.0.0.1:49002", the switcher's probe port), which the user-entry check refuses
	// — the relay could not start as a path at all
	pairs, err := expandPortPairs(c.T.Ports, 512)
	if err != nil {
		return ir, kh, err
	}
	for _, p := range pairs {
		if p.listen == port {
			return ir, kh, fmt.Errorf("Port %d is used by the relay control listener on the Iran server; forwarding it would clash with it.", control)
		}
	}
	bind := ipAny(c.T.Family)
	var serverRoutes, clientRoutes strings.Builder
	networks := []string{"tcp"}
	if c.OptB("accept_udp") {
		networks = append(networks, "udp")
	}
	seen := make(map[string]portPair, len(pairs))
	for _, p := range pairs {
		if previous, ok := seen[p.listen]; ok {
			if previous != p {
				return ir, kh, fmt.Errorf("independent relay port %s has multiple destinations", p.listen)
			}
			continue
		}
		seen[p.listen] = p
		for _, network := range networks {
			id := network + "-" + p.listen
			fmt.Fprintf(&serverRoutes, "\n[[route]]\nid = %q\nnetwork = %q\naddress = %q\n", id, network, net.JoinHostPort(bind, p.listen))
			fmt.Fprintf(&clientRoutes, "\n[[route]]\nid = %q\nnetwork = %q\naddress = %q\n", id, network, net.JoinHostPort(p.host, p.dst))
		}
	}
	cert, key, err := independentCertificate(c.T.secret("independent-tls"), peerIP)
	if err != nil {
		return ir, kh, err
	}
	dir := tunnelDir(c.T)
	configPath, envPath := dir+"/independent.toml", dir+"/independent.env"
	token := []byte("BACKHAUL_RELAY_TOKEN=" + c.T.secret("independent-token") + "\n")
	common := fmt.Sprintf("transport = %q\ntoken_env = \"BACKHAUL_RELAY_TOKEN\"\nidle_timeout = %d\ncarriers = %d\nstream_window_kb = %d\ncongestion = %q\npool = %d\n",
		transport, idle, carriers, window, congestion, pool)
	server := fmt.Sprintf("role = \"server\"\naddress = %q\n", net.JoinHostPort(bind, port)) + common +
		"certificate = \"independent.crt\"\nprivate_key = \"independent.key\"\n" + serverRoutes.String()
	client := fmt.Sprintf("role = \"client\"\naddress = %q\n", net.JoinHostPort(c.D.IRPub, port)) + common +
		"ca_file = \"independent.crt\"\n" + clientRoutes.String()
	plan := func(side, body string) SidePlan {
		return SidePlan{
			Files: map[string]FileSpec{
				configPath:               {Content: []byte(body), Mode: 0o600},
				envPath:                  {Content: token, Mode: 0o600},
				dir + "/independent.crt": {Content: cert, Mode: 0o600},
			},
			Artifacts: []Artifact{{Name: independentHelper, Asset: independentHelper, Dest: independentBinary, Mode: 0o755}},
			Unit: Unit{Desc: "Independent relay " + side + " " + c.T.Name,
				ExecStart: independentBinary + " -config " + configPath, EnvironmentFile: envPath},
		}
	}
	ir, kh = plan("Iran", server), plan("foreign", client)
	ir.Files[dir+"/independent.key"] = FileSpec{Content: key, Mode: 0o600}
	return ir, kh, nil
}

// independentNumber reads a whole-number option in lo-hi (blank = def).
func independentNumber(v string, def, lo, hi int, what string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("independent relay %s must be %d-%d", what, lo, hi)
	}
	return n, nil
}

func independentCertificate(seed string, address net.IP) (certPEM, keyPEM []byte, err error) {
	digest := sha256.Sum256([]byte(seed))
	key := ed25519.NewKeyFromSeed(digest[:])
	// A stable trust anchor lets a retry or single-side reapply keep using the same certificate.
	serial := sha256.Sum256([]byte(address.String() + seed))
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial[:16]),
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC),
		IPAddresses:  []net.IP{address},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
