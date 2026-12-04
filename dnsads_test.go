package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDNSAdsParse(t *testing.T) {
	one := `[{"ip":"159.195.238.75","country":"US","country_name":"United States","asn":"AS197540 netcup GmbH","type":"ip"},` +
		`{"ip":"159.195.238.75","country":"US","country_name":"United States","asn":"AS197540 netcup GmbH","type":"dns"}]`
	d, ok := dnsExitParse([]string{"D\t1,208631\t" + one})
	if !ok || !d.Mine || d.Ads != 208631 || d.Verdict() != "ok" {
		t.Fatalf("pinned with ads = %+v %v", d, ok)
	}
	if c := dnsExitCheck(d); !c.Pin || c.Ads != 208631 || !c.OK {
		t.Fatalf("check = %+v", c)
	}
	// an older entry (2) is not the panel's resolver: no ad blocking offered
	d, _ = dnsExitParse([]string{"D\t2\t" + one})
	if c := dnsExitCheck(d); c.Pin || c.Ads != 0 || !c.Mine {
		t.Fatalf("old entry = %+v", c)
	}
	if e := dnsAdsErr(11, nil, nil); e == nil || !strings.Contains(e.Error(), "Resolve on this server") {
		t.Fatalf("rc 11 = %v", e)
	}
	if dnsAdsMsg(true, DNSExit{Ads: 850}) != "850 ad domains are blocked for this server's users" {
		t.Fatal(dnsAdsMsg(true, DNSExit{Ads: 850}))
	}
	// the pin's undo takes the ad list with it
	if !strings.Contains(dnsPinScript, dnsAdsConf+" "+dnsAdsMark) {
		t.Fatal("undo leaves the ad list behind")
	}
}

// the list builder: needed domains are never refused, Google's ad hosts always are
func TestDNSAdsGen(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		if py, err = exec.LookPath("python"); err != nil {
			t.Skip("no python here")
		}
	}
	f := filepath.Join(t.TempDir(), "gen.py")
	if err := os.WriteFile(f, []byte(dnsAdsGen), 0o644); err != nil {
		t.Fatal(err)
	}
	// a geosite.dat with one category: entry{code, domain{type, value}...}
	dom := func(typ byte, v string) []byte {
		b := append([]byte{0x08, typ, 0x12, byte(len(v))}, v...)
		return append([]byte{0x12, byte(len(b))}, b...)
	}
	var site []byte
	site = append(site, 0x0a, 16)
	site = append(site, "CATEGORY-ADS-ALL"...)
	for _, d := range []struct {
		t byte
		v string
	}{{2, "adnxs.com"}, {3, "ads.example.org"}, {2, "google.com"}, {2, "com"}, {0, "keyword"}, {2, "youtube.com"}, {2, "googlevideo.com"}, {3, "www.youtube.com"}, {3, "xz.fbcdn.net"}, {3, "mail-ads.google.com"}, {3, "pagead.l.google.com"}, {3, "androidtvchannels-pa.googleapis.com"}, {3, "dit.whatsapp.net"}} {
		site = append(site, dom(d.t, d.v)...)
	}
	n := len(site) // a varint: the entry is longer than 127 bytes
	geo := append([]byte{0x0a, byte(n&0x7f | 0x80), byte(n >> 7)}, site...)
	g := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(g, geo, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(py, f, g, "CATEGORY-ADS-ALL").CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	s := string(out)
	for _, want := range []string{`"doubleclick.net."`, `"adnxs.com."`, `"ads.example.org."`, `"googlesyndication.com."`, `"mail-ads.google.com."`, `"pagead.l.google.com."`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	for _, bad := range []string{`"google.com."`, `"com."`, `"youtube.com."`, `"googlevideo.com."`, `"www.youtube.com."`, "keyword", "xz.fbcdn.net", "androidtv", "whatsapp"} {
		if strings.Contains(s, bad) {
			t.Errorf("%s is refused:\n%s", bad, s)
		}
	}
	// the script's shell syntax
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" && os.Getenv("TP_BASH_TESTS") == "" {
		return
	}
	for _, v := range []string{"0", "1"} {
		c := exec.Command(bash, "-n")
		c.Stdin = strings.NewReader("ADS=" + v + "\n" + dnsQuery + dnsAdsScript)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("bash -n: %v %s", err, out)
		}
	}
}
