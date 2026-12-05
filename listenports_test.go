package main

import (
	"os"
	"strings"
	"testing"
)

func TestListenPortsScript(t *testing.T) {
	chk, fix := listenPortsScript(false), listenPortsScript(true)
	if strings.Contains(chk, "sysctl -qw") || strings.Contains(chk, "/etc/sysctl.d") {
		t.Fatal("the check must only read")
	}
	for _, w := range []string{"sysctl -qw net.ipv4.ip_local_reserved_ports", "zzz-tunnel-panel-ports.conf", "RESERVED", "/usr/local/x-ui/bin/config.json"} {
		if !strings.Contains(fix, w) {
			t.Errorf("fix script lacks %q", w)
		}
	}
	if d := os.Getenv("TP_DUMP_PORTS"); d != "" { // live check: TP_DUMP_PORTS=<dir>
		os.WriteFile(d+"/chk.sh", []byte(chk), 0o644)
		os.WriteFile(d+"/fix.sh", []byte(fix), 0o644)
	}
}

func TestOpenPortsOf(t *testing.T) {
	out := "OPENPORTS 2096 44518\nRESERVED 2096 44518\n"
	if got := openPortsOf(out, "OPENPORTS"); strings.Join(got, ",") != "2096,44518" {
		t.Fatal(got)
	}
	if got := openPortsOf("OPENPORTS\n", "OPENPORTS"); len(got) != 0 {
		t.Fatal(got)
	}
	if got := openPortsOf("nothing", "RESERVED"); got != nil {
		t.Fatal(got)
	}
}
