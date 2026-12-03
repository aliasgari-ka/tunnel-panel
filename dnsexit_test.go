package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// bash.ws answers like this (2026-12-03, france: Cloudflare in France, OVH's resolvers in
// Spain, Google in the USA and Belgium)
const dnsTestFrance = `[{"ip":"51.255.47.161","country":"FR","country_name":"France","asn":"AS16276 OVH SAS","type":"ip"},` +
	`{"ip":"104.23.226.71","country":"FR","country_name":"France","asn":"AS13335 CloudFlare Inc","type":"dns"},` +
	`{"ip":"51.178.111.226","country":"ES","country_name":"Spain","asn":"AS16276 OVH SAS","type":"dns"},` +
	`{"ip":"51.178.111.227","country":"ES","country_name":"Spain","asn":"AS16276 OVH SAS","type":"dns"},` +
	`{"ip":"74.125.47.149","country":"US","country_name":"USA","asn":"AS15169 Google LLC","type":"dns"},` +
	`{"ip":"2a00:1450:400c:c0a::12a","country":"BE","country_name":"Belgium","asn":"AS15169 Google LLC","type":"dns"},` +
	`{"ip":"","country":"","country_name":"","asn":"","type":"conclusion"}]`

func TestDNSExitParse(t *testing.T) {
	d, ok := dnsExitParse([]string{"S\tIG\t200\t0.3\t", "D\t2\t" + dnsTestFrance})
	if !ok || d.Exit != "51.255.47.161" || d.ExitCC != "fr" || d.ExitCountry != "France" || len(d.Res) != 5 || !d.Old || d.Mine {
		t.Fatalf("parse = %+v %v", d, ok)
	}
	if v := d.Verdict(); v != "bad" {
		t.Fatalf("verdict = %q, want bad", v)
	}
	c := dnsExitCheck(d)
	if c.OK || !strings.Contains(c.Why, "Spain (2)") || !strings.Contains(c.Why, "USA (1)") || !strings.Contains(c.Why, "Belgium (1)") || !c.Mine {
		t.Fatalf("check = %+v", c)
	}
	if !strings.Contains(c.Loc, "and 2 more") || !strings.Contains(c.IP, "France") {
		t.Fatalf("check text = %+v", c)
	}

	// pinned: the server's own address is the one resolver
	one := `[{"ip":"152.53.86.103","country":"DE","country_name":"Germany","asn":"AS197540 netcup GmbH","type":"ip"},` +
		`{"ip":"152.53.86.103","country":"DE","country_name":"Germany","asn":"AS197540 netcup GmbH","type":"dns"},` +
		`{"ip":"152.53.86.103","country":"DE","country_name":"Germany","asn":"AS197540 netcup GmbH","type":"dns"}]`
	d, ok = dnsExitParse([]string{"D\t1\t" + one})
	if !ok || d.Verdict() != "ok" || !d.Mine || len(d.Res) != 1 || d.DNS[0] != "152.53.86.103 · Germany · AS197540 netcup GmbH" {
		t.Fatalf("pinned = %+v %v %q", d, ok, d.Verdict())
	}
	if c := dnsExitCheck(d); !c.OK || c.Warn || c.Why != "" || !c.Mine {
		t.Fatalf("check pinned = %+v", c)
	}

	// all in the right country, but more than two: what Cloudflare anycast gives
	many := `[{"ip":"1.2.3.4","country":"NL","country_name":"Netherlands","type":"ip"}`
	for _, ip := range []string{"104.22.111.85", "104.22.114.13", "172.70.45.28"} {
		many += `,{"ip":"` + ip + `","country":"NL","country_name":"Netherlands","asn":"AS13335 CloudFlare Inc","type":"dns"}`
	}
	d, _ = dnsExitParse([]string{"D\t0\t" + many + "]"})
	if d.Verdict() != "many" {
		t.Fatalf("many = %q", d.Verdict())
	}
	if c := dnsExitCheck(d); !c.OK || !c.Warn || !strings.Contains(c.Why, "3 resolvers") {
		t.Fatalf("check many = %+v", c)
	}
	// two in the exit's country is fine (a provider's pair)
	d, _ = dnsExitParse([]string{"D\t0\t" + strings.Replace(many, `,{"ip":"172.70.45.28","country":"NL","country_name":"Netherlands","asn":"AS13335 CloudFlare Inc","type":"dns"}`, "", 1) + "]"})
	if d.Verdict() != "ok" || len(d.Res) != 2 {
		t.Fatalf("two = %+v %q", d, d.Verdict())
	}
	// the owner turned the pin off
	if d, _ := dnsExitParse([]string{"D\t3\t" + many + "]"}); !d.Off || d.Mine {
		t.Fatalf("off = %+v", d)
	}

	// no reading: bash.ws gave nothing, an error page, no exit IP, no resolver
	for _, l := range []string{"D\t0\t", "D\t0\t<html>502</html>", "D\t0\t" + `[{"ip":"1.1.1.1","country":"","type":"dns"}]`,
		"D\t0\t" + `[{"ip":"1.2.3.4","country":"DE","type":"ip"}]`, "S\tIG\t200"} {
		if d, ok := dnsExitParse([]string{l}); ok {
			t.Errorf("%q gave a reading: %+v", l, d)
		}
	}
}

func TestDNSExitStep(t *testing.T) {
	st := &dnsExitState{}
	now := time.Now()
	if dnsExitStep(st, "bad", now) {
		t.Fatal("one round reported")
	}
	if !dnsExitStep(st, "many", now) {
		t.Fatal("second round in a row not reported")
	}
	if dnsExitStep(st, "bad", now.Add(24*time.Hour)) {
		t.Fatal("reported again within dnsExitAlert")
	}
	if dnsExitStep(st, "", now.Add(48*time.Hour)) || st.bad != 3 {
		t.Fatal("a round without a reading changed the count")
	}
	if dnsExitStep(st, "ok", now) || st.bad != 0 {
		t.Fatal("a clean round did not clear the count")
	}
	if dnsExitStep(st, "bad", now.Add(8*24*time.Hour)) {
		t.Fatal("reported after one round")
	}
	if !dnsExitStep(st, "bad", now.Add(8*24*time.Hour)) {
		t.Fatal("not reported again after dnsExitAlert")
	}
}

func TestDNSPinWanted(t *testing.T) {
	now := time.Now()
	bad := DNSExit{ExitCC: "de", Res: []DNSRes{{IP: "8.8.8.8", CC: "us"}}}
	ok := DNSExit{ExitCC: "de", Res: []DNSRes{{IP: "1.2.3.4", CC: "de"}}}
	admin, other := &Server{}, &Server{Owner: "arshad"}
	if !dnsPinWanted(admin, bad, &dnsExitState{}, now) {
		t.Fatal("the admin's failing server is not pinned")
	}
	if !dnsPinWanted(other, bad, &dnsExitState{}, now) {
		t.Fatal("an owner's failing server is not pinned")
	}
	if dnsPinWanted(admin, ok, &dnsExitState{}, now) {
		t.Fatal("a clean server pinned")
	}
	off := bad
	off.Off = true
	if dnsPinWanted(admin, off, &dnsExitState{}, now) {
		t.Fatal("pinned although the owner put the old DNS back")
	}
	if dnsPinWanted(admin, bad, &dnsExitState{pinTry: now.Add(-time.Hour)}, now) {
		t.Fatal("pinned again within dnsPinRetry")
	}
	if !dnsPinWanted(admin, bad, &dnsExitState{pinTry: now.Add(-dnsPinRetry)}, now) {
		t.Fatal("not tried again after dnsPinRetry")
	}
}

func TestDNSPinSkipAndPrefix(t *testing.T) {
	a := geoTestApp(t)
	_ = a.store.Update(func(s *State) error {
		s.Servers = append(s.Servers,
			&Server{ID: "i1", Role: "iran", IPv4: "81.12.35.125", SSHHost: "81.12.35.125"},
			&Server{ID: "i2", Role: "iran", IPv4: "81.12.32.14", SSHHost: "2a05::1"},
			&Server{ID: "f1", Role: "foreign", IPv4: "152.53.86.103"})
		return nil
	})
	if s := a.dnsPinSkip(); s != "81.12.32.14 81.12.35.125" {
		t.Fatalf("skip = %q", s)
	}
	if p := dnsPinPrefix(true, false, "1.2.3.4 5.6.7.8'"); p != "UNDO=1\nAUTO=0\nSKIP='1.2.3.4 5.6.7.8'\n" {
		t.Fatalf("prefix = %q", p)
	}
}

func TestDNSPinErr(t *testing.T) {
	if dnsPinErr(0, nil, nil) != nil {
		t.Fatal("rc 0 is an error")
	}
	if e := dnsPinErr(6, []string{"E: Unable to locate package unbound", ""}, nil); e == nil || !strings.Contains(e.Error(), "could not be installed (E: Unable") {
		t.Fatalf("rc 6 = %v", e)
	}
	if e := dnsPinErr(10, []string{"left alone"}, nil); e == nil || strings.Contains(e.Error(), "left alone") {
		t.Fatalf("rc 10 = %v", e)
	}
	if e := dnsPinErr(42, nil, nil); e == nil || !strings.Contains(e.Error(), "42") {
		t.Fatalf("rc 42 = %v", e)
	}
}

func TestIgParseHealthDNS(t *testing.T) {
	r := igParseHealth([]string{"S\tIG\t200\t0.2\t", "D\t0\t" + dnsTestFrance, "S\tGOOGLE\t204\t0.1\t"})
	if len(r.Svcs) != 3 || r.Svcs[2].K != "DNS" || r.Svcs[2].OK {
		t.Fatalf("svcs = %+v", r.Svcs)
	}
	if !strings.Contains(igHealthScript, "dnx >") || !strings.Contains(igHealthScript, "dnx(){") {
		t.Fatal("the health script does not run the DNS probe")
	}
}

// The scripts must at least parse in bash, and dnq must build a real DNS query.
func TestDNSScriptsBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" && os.Getenv("TP_BASH_TESTS") == "" {
		t.Skip("no bash here")
	}
	if !strings.Contains(dnsPinScript, "100.64.0.0/10 $(ip -d -o link") {
		t.Fatal("the pin does not leave tunnels' addresses alone")
	}
	for name, s := range map[string]string{"probe": dnsExitScript, "pin": dnsPinPrefix(false, true, "1.2.3.4") + dnsPinScript, "health": igHealthScript} {
		c := exec.Command(bash, "-n") // on stdin: Windows' argument quoting mangles long scripts
		c.Stdin = strings.NewReader(s)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s: bash -n: %v %s", name, err, out)
		}
	}
	// the query dnq sends, written to a file instead of a socket
	q := strings.Replace(dnsQuery, "3<>/dev/udp/$1/${3:-53}", "3>\"$1\"", 1)
	f := filepath.ToSlash(t.TempDir() + "/q")
	if out, err := exec.Command(bash, "-c", q+"dnq "+f+" 7.12345.bash.ws >/dev/null; od -An -tx1 "+f).CombinedOutput(); err != nil {
		t.Fatalf("dnq: %v %s", err, out)
	} else {
		hex := strings.Join(strings.Fields(string(out)), "")
		want := "010000010000000000000137053132333435046261736802777300" + "00010001"
		if len(hex) < 4 || hex[4:] != want {
			t.Fatalf("query = %s, want ....%s", hex, want)
		}
	}
}
