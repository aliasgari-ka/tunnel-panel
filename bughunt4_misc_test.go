package main

import (
	"strings"
	"testing"
	"time"
)

func TestBH4DNSExitNoExitCountry(t *testing.T) {
	if v := (DNSExit{DNS: []string{"United States - Cloudflare"}}).Verdict(); v != "" {
		t.Errorf("no exit country read: verdict %q, want undecided", v)
	}
}

func TestBH4MonitorBracketedIPv6(t *testing.T) {
	if a := sshAddr(&Server{SSHHost: "[2001:db8::5]", SSHPort: 2222}); a != "[2001:db8::5]:2222" {
		t.Errorf("got %q", a)
	}
}

func TestBH4IgPinProxyZero(t *testing.T) {
	for _, v := range []string{"proxy0", "proxy00", "proxy01"} {
		if igAutoVia.MatchString(v) {
			t.Errorf("%s accepted", v)
		}
	}
	for _, v := range []string{"proxy", "proxy1", "proxy12", "warp6"} {
		if !igAutoVia.MatchString(v) {
			t.Errorf("%s refused", v)
		}
	}
}

// The IG scan tests an Xray outbound through the router's test socket, never with its config as SOCKS credentials.
func TestBH4IgScanXray(t *testing.T) {
	s := igAutoScript(true, "")
	if !strings.Contains(s, `[ "$t" = xray ] && A=(-x "socks5h://127.0.0.1:$((12300+i))")`) {
		t.Errorf("xray lines not tested through the router's socket:\n%s", s)
	}
}

// A line over the scanner's limit does not leave the writer blocked.
func TestBH4StreamLinesLongLine(t *testing.T) {
	r := strings.NewReader(strings.Repeat("a", 2<<20) + "\nafter\n")
	buf := &safeBuf{}
	done := make(chan struct{})
	go func() { streamLines(r, buf, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("streamLines did not return")
	}
	if r.Len() != 0 {
		t.Errorf("%d bytes left unread", r.Len())
	}
	if !strings.Contains(buf.String(), "too long") {
		t.Errorf("no note about the long line: %q", buf.String())
	}
}
