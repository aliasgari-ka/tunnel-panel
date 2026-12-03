package main

import (
	"strings"
	"testing"
)

// The bp_reverse preset must change the foreign side's pool: BackPack reads only the values,
// and a pool of 8 made every new user connection wait on a busy stealth tunnel.
func TestBackpackReversePresetPool(t *testing.T) {
	cases := []struct {
		preset, tr, pool, aggressive string
	}{
		{"turbo", "stealth", "32", "true"},
		{"aggressive", "stealth", "64", "true"},
		{"balance", "stealth", "8", "false"},
		{"throughput", "tcp", "32", "true"},
		{"turbo", "wsmux", "8", "false"},
		{"aggressive", "tcpmux", "16", "true"},
	}
	for i, k := range cases {
		tn := &Tunnel{ID: "tp" + string(rune('a'+i)), Name: "us", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 3 + i,
			Options: map[string]map[string]string{"bp_reverse": {"preset": k.preset, "transport": k.tr}}}
		s, c := bpMultiConfs(t, methodBackpackReverse, tn)
		mustHave(t, k.preset+"/"+k.tr+" foreign", c, "[client]", "connection_pool = "+k.pool, "aggressive_pool = "+k.aggressive,
			`preset = "`+k.preset+`"`, "retry_interval = 3")
		if strings.Count(c, "connection_pool") != 1 || strings.Contains(s, "connection_pool") || strings.Contains(s, "aggressive_pool") {
			t.Errorf("%s/%s: pool keys belong once, on the foreign side:\n%s\n%s", k.preset, k.tr, s, c)
		}
	}
}
