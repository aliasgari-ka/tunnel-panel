package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// usa-kharej, 2026-12-01: every donor's own IP was placed nowhere, their users' routes worked.
func TestIgExRelayCands(t *testing.T) {
	us := &Server{ID: "us", IPv4: "10.0.0.1", Country: "US"}
	nl := &Server{ID: "nl", Name: "nl1", IPv4: "10.0.0.2", Country: "NL"}
	nlTwin := &Server{ID: "nl2", Name: "nl", IPv4: "10.0.0.2", Country: "NL"}
	tr := &Server{ID: "tr", Name: "tr", IPv4: "10.0.0.3", Country: "TR"}
	us2 := &Server{ID: "us2", Name: "us2", IPv4: "10.0.0.4", Country: "US"}
	de := &Server{ID: "de", Name: "de", IPv4: "10.0.0.5", Country: "DE"}
	infs := map[string]map[string]string{
		"nl":  {"google": "warp6"},
		"tr":  {"google": "direct"},
		"us2": {"google": "proxy2", "prelay": "2:10.0.0.1:12370"}, // its users go through us: no users' route
		// de: routes not known -> own IP only
	}
	got := igExRelayCands(us, []*Server{tr, nl, nlTwin, us2, de}, infs, "GOOGLE", false)
	var s []string
	for _, c := range got {
		s = append(s, fmt.Sprintf("%s:%d", c.D.Name, c.Port))
	}
	want := "us2:12371 nl1:12371 nl1:12370 de:12371 tr:12371 tr:12370"
	if strings.Join(s, " ") != want {
		t.Fatalf("cands:\n got %s\nwant %s", strings.Join(s, " "), want)
	}
	// a plain outbound (not a relay) on the donor still offers its users' route
	infs["us2"] = map[string]string{"google": "proxy1", "prelay": "2:10.0.0.9:12371"}
	got = igExRelayCands(us, []*Server{us2}, infs, "GOOGLE", false)
	if len(got) != 2 || got[1].Port != gemRelayPort {
		t.Fatalf("outbound donor: %+v", got)
	}
	// YouTube Music looks at the donor's YTM route
	infs["tr"] = map[string]string{"google": "direct", "ytm": "off"}
	got = igExRelayCands(us, []*Server{tr}, infs, "YTM", false)
	if len(got) != 1 {
		t.Fatalf("ytm off: %+v", got)
	}
}

func TestIgExDonorPlace(t *testing.T) {
	old := igExPlaceProbe
	defer func() { igExPlaceProbe = old }()
	pages := map[string]gemPage{
		"socks5://1.1.1.1:12370": {URL: gemURL, Input: true, SignIn: true, Text: "Gemini\nGermany\nFrom your IP address\nSign in"},
		"socks5://1.1.1.1:12371": {URL: gemURL, Input: true, SignIn: true, Text: "Gemini\nSign in"},
		"socks5://2.2.2.2:12371": {URL: gemURL, Input: true, SignIn: true, Text: "Gemini\nTehran Province, Iran\nFrom your IP address"},
		"socks5://3.3.3.3:12371": {URL: "https://gemini.google.com/app", Text: "403. That’s an error."},
	}
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		p, ok := pages[proxy]
		if !ok {
			return "", p, fmt.Errorf("no browser")
		}
		v := gemAnonVerdict(p)
		if v == "" {
			v = "refused"
		}
		return v, p, nil
	}
	a := &App{}
	ctx := context.Background()
	igExPlaceMem.Lock()
	igExPlaceMem.seen = time.Time{}
	igExPlaceMem.Unlock()
	// no place seen anywhere yet: a silent app is not a verdict
	if p, bad := a.igExDonorPlace(ctx, "1.1.1.1", 12371); bad || p != "" {
		t.Fatalf("silent, untrusted: %q %v", p, bad)
	}
	if p, bad := a.igExDonorPlace(ctx, "1.1.1.1", 12370); bad || p != "Germany" {
		t.Fatalf("placed: %q %v", p, bad)
	}
	// now places are printed: no place = nowhere = bad
	if _, bad := a.igExDonorPlace(ctx, "1.1.1.1", 12371); !bad {
		t.Fatal("silent app after a place was seen must be bad")
	}
	if p, bad := a.igExDonorPlace(ctx, "2.2.2.2", 12371); !bad || !strings.Contains(p, "Iran") {
		t.Fatalf("Iran: %q %v", p, bad)
	}
	if _, bad := a.igExDonorPlace(ctx, "3.3.3.3", 12371); !bad {
		t.Fatal("Google's 403 must be bad")
	}
	if _, bad := a.igExDonorPlace(ctx, "9.9.9.9", 12371); bad {
		t.Fatal("no browser answer must not be bad")
	}
}

func TestIgProxyNameUsersRoute(t *testing.T) {
	inf := map[string]string{"prelay": "8:10.0.0.5:12370,7:10.0.0.6:12371"}
	by := func(ip string) *Server {
		if ip == "10.0.0.5" {
			return &Server{Name: "xe107-germany"}
		}
		return nil
	}
	if got := igProxyName(inf, "proxy8", by); got != "proxy8 (internal: xe107-germany users' route)" {
		t.Fatalf("got %q", got)
	}
	if got := igProxyName(inf, "proxy7", by); got != "proxy7 (internal: 10.0.0.6 own IP)" {
		t.Fatalf("got %q", got)
	}
}
