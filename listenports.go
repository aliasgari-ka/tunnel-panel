package main

import (
	"context"
	"fmt"
	"strings"
)

// listenPortsScript finds the ports a service of the server listens on — every TCP listener,
// and the inbounds of the x-ui Xray config even while Xray is down — that lie inside the
// ephemeral range and are not reserved. An outgoing connection may get such a port as its
// local port; when the service restarts in that moment it cannot listen, and Xray refuses to
// start at all if one inbound can't (seen live 2026-12-05, xe107-germany: an igproxy
// connection to Google held 44518, the port of a second x-ui inbound, x-ui restarted and
// Xray failed "address already in use" for an hour — every user of the node cut).
//
// It prints "OPENPORTS <ports>" (none: just "OPENPORTS"). With fix it also adds them to
// ip_local_reserved_ports (at once and in zzz-tunnel-panel-ports.conf, so they stay after a
// reboot) and prints "RESERVED <ports>". Reserving changes nothing for the connections that
// hold a port now: they go on, and the port is never handed out again.
func listenPortsScript(fix bool) string {
	s := `tp_r=$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null); tp_cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null)
tp_out=$( { ss -Hltn 2>/dev/null | awk '{print $4}'
  [ -r /usr/local/x-ui/bin/config.json ] && command -v python3 >/dev/null 2>&1 && timeout 10 python3 -c 'import json,sys
for i in json.load(open(sys.argv[1])).get("inbounds") or []: print(":%s" % i.get("port",""))' /usr/local/x-ui/bin/config.json 2>/dev/null
} | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | sort -un | awk -v r="$tp_r" -v cur="$tp_cur" '
BEGIN{split(r,q," "); lo=q[1]+0; hi=q[2]+0; if(!hi){lo=32768; hi=60999}
 n=split(cur,a,","); for(i=1;i<=n;i++){ if(a[i]=="") continue; m=split(a[i],b,"-"); s=b[1]+0; e=(m>1?b[2]:b[1])+0; for(p=s;p<=e;p++) res[p]=1 } }
{p=$1+0; if(p>=lo && p<=hi && !(p in res)){ res[p]=1; add=add" "p } }
END{ out=""; for(p=0;p<=65535;p++) if(p in res){ s=p; while((p+1) in res) p++; out=out (out==""?"":",") (s==p?s:s"-"p) }
 print "OPENPORTS" add; print "LIST " out }')
echo "$tp_out" | grep '^OPENPORTS'
`
	if fix {
		s += `tp_add=$(echo "$tp_out" | sed -n 's/^OPENPORTS//p'); tp_list=$(echo "$tp_out" | sed -n 's/^LIST //p')
if [ -n "$(echo $tp_add)" ] && [ -n "$tp_list" ] && sysctl -qw net.ipv4.ip_local_reserved_ports="$tp_list"; then
  echo "net.ipv4.ip_local_reserved_ports=$(sysctl -n net.ipv4.ip_local_reserved_ports)" > /etc/sysctl.d/zzz-tunnel-panel-ports.conf 2>/dev/null
  echo "RESERVED$tp_add"
fi
`
	}
	return s
}

// openPortsOf reads the ports listenPortsScript printed after prefix ("OPENPORTS"/"RESERVED").
func openPortsOf(out, prefix string) []string {
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), prefix); ok {
			return strings.Fields(rest)
		}
	}
	return nil
}

// listenPortsNeed is Repair's read-only check: the open listening ports on each side.
func listenPortsNeed(ctx context.Context, ir, kh Host) (irP, khP []string) {
	read := func(h Host) []string {
		if h == nil {
			return nil
		}
		out, err := h.Run(ctx, listenPortsScript(false), nil)
		if err != nil {
			return nil
		}
		return openPortsOf(out, "OPENPORTS")
	}
	return read(ir), read(kh)
}

// listenPortsFix reserves them on both sides; it returns how many ports it reserved.
func listenPortsFix(ctx context.Context, ir, kh Host) (int, error) {
	n := 0
	var errs []string
	for _, h := range []Host{ir, kh} {
		if h == nil {
			continue
		}
		out, err := h.Run(ctx, listenPortsScript(true), nil)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		n += len(openPortsOf(out, "RESERVED"))
	}
	if len(errs) > 0 {
		return n, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return n, nil
}
