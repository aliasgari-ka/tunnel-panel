package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// NL1, 2026-11-30: the users' route read DE, so the card said "healthy" whatever the music did.
// A "no" from the real music test must make it unhealthy; "err"/"none" must not.
func TestIgMusicMakesCardHonest(t *testing.T) {
	base := "ig=warp6 google=ipv6 ytm=ipv6 proxies=1 warps=5 router=active redirect=ON panel=OK gem=OK igp=OK guard=ON paused=NO igcc=DE sum=x"
	cases := []struct{ mus, want string }{
		{"", "OK"},
		{"ok", "OK"},
		{"none", "OK"},
		{"err test account logged out", "OK"},
		{"no music search empty", "IGFAIL"},
		{"no audio file http 403", "IGFAIL"},
	}
	for _, c := range cases {
		inf := igParseInfo(0, base, "x")
		if c.mus != "" {
			inf["igmus"] = c.mus
		}
		if got := igStateOf(inf, 0, ""); got != c.want {
			t.Errorf("igmus=%q: state %s, want %s", c.mus, got, c.want)
		}
	}
	// a no-music country stays IGIR whatever the test account says (its own region can give it music)
	inf := igParseInfo(0, strings.Replace(base, "igcc=DE", "igcc=IR", 1), "x")
	inf["igmus"] = "ok"
	if got := igStateOf(inf, 0, ""); got != "IGIR" {
		t.Errorf("IR + music ok: state %s, want IGIR", got)
	}
}

func TestIgProbeGoodNeedsMusic(t *testing.T) {
	p := igParseProbe([]string{"L DE", "F ", "R warp6", "M no audio file http 403"})
	if p.Music != "no audio file http 403" || p.Live != "DE" {
		t.Fatalf("parse: %+v", p)
	}
	if igProbeGood(p) {
		t.Fatal("DE + music no = good")
	}
	if w := igWhyBadP(p); !strings.Contains(w, "Instagram sees DE but the music test fails (audio file http 403)") {
		t.Fatalf("why: %s", w)
	}
	for _, m := range []string{"ok", "none", "err no answer", ""} {
		q := igProbe{Live: "DE", Music: m}
		if !igProbeGood(q) {
			t.Errorf("DE + %q not good", m)
		}
	}
	if igProbeGood(igProbe{Live: "IR", Music: "ok"}) {
		t.Error("IR + music ok = good")
	}
	if igProbeGood(igProbe{Live: "", Music: "ok"}) {
		t.Error("no answer = good")
	}
	if e := (errNoMusic{"no music search empty"}).Error(); e != "the music test fails (music search empty)" {
		t.Errorf("errNoMusic: %s", e)
	}
}

func TestIgWarpUseNote(t *testing.T) {
	if n := igWarpUseNote(map[string]string{"mode": "BALANCE", "ig": "warp6", "pool": "1/5"}); !strings.Contains(n, "BALANCE") || !strings.Contains(n, "1/5") {
		t.Errorf("balance: %q", n)
	}
	if n := igWarpUseNote(map[string]string{"mode": "FAILOVER", "ig": "warp6"}); n != "" {
		t.Errorf("failover: %q", n)
	}
	if n := igWarpUseNote(map[string]string{"mode": "BALANCE", "ig": "proxy2"}); n != "" {
		t.Errorf("IG on a proxy: %q", n)
	}
}

func TestIgAutoScriptMusicPart(t *testing.T) {
	if s := igAutoScript(false, ""); strings.Contains(s, "igmus") {
		t.Error("music test without asking")
	}
	for _, m := range []string{"due", "now"} {
		s := igAutoScript(false, m)
		if !strings.Contains(s, "MUS="+m+"\n") || !strings.Contains(s, "echo \"M ${mv:-none}\"") {
			t.Errorf("%s: music part missing", m)
		}
		if strings.Index(s, "igmus(){") > strings.Index(s, "__RC=0") {
			t.Errorf("%s: music part after the end marker", m)
		}
	}
}

// the music script itself, with a fake curl standing in for Instagram
func TestIgMusicScriptRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash script")
	}
	for _, b := range []string{"bash", "python3", "md5sum", "base64"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " missing")
		}
	}
	search := map[string]string{
		"ok":     `{"status":"ok","items":[{"track":{"audio_asset_id":"1","progressive_download_url":"https://scontent-x.cdninstagram.com/a.m4a"}}]}`,
		"empty":  `{"status":"ok","items":[]}`,
		"region": `{"status":"fail","message":"Music is not available in your region"}`,
		"logout": `{"status":"fail","message":"login_required"}`,
		"noaud":  `{"status":"ok","items":[{"track":{"audio_asset_id":"1"}}]}`,
	}
	cases := []struct{ search, audio, want string }{
		{"ok", "200 500000", "M ok"},
		{"ok", "403 0", "M no audio file http 403"},
		{"ok", "000 0", "M err audio no answer"},
		{"empty", "200 500000", "M no music search empty"},
		{"region", "200 500000", "M no music not offered on this exit"},
		{"logout", "200 500000", "M err test account not accepted"},
		{"noaud", "200 500000", "M no songs without audio"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		bin, D, R := filepath.Join(dir, "bin"), filepath.Join(dir, "etc"), filepath.Join(dir, "run")
		for _, d := range []string{bin, D, R} {
			os.MkdirAll(d, 0o755)
		}
		os.WriteFile(filepath.Join(D, "ig_session"), []byte("12345%3Aabcdef%3A1\n"), 0o600)
		os.WriteFile(filepath.Join(D, "routes"), []byte("IG=warp6\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "search.json"), []byte(search[c.search]), 0o644)
		os.WriteFile(filepath.Join(bin, "ss"), []byte("#!/bin/sh\necho 'LISTEN 0 4096 127.0.0.1:12370 0.0.0.0:*'\n"), 0o755)
		os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\n:\n"), 0o755)
		// fake curl: -o FILE for the search gets the JSON; -w for the audio prints "code size"
		curl := "#!/bin/bash\nout=; w=\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift;; -w) w=1;; esac; shift; done\n" +
			"if [ -n \"$w\" ]; then printf '%s' '" + c.audio + "'; else cat '" + filepath.Join(dir, "search.json") + "' > \"$out\"; fi\n"
		os.WriteFile(filepath.Join(bin, "curl"), []byte(curl), 0o755)
		sc := "R=" + R + " D=" + D + "\nMUS=now\n" + igMusicScript
		cmd := exec.Command("bash", "-c", sc)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s/%s: %v\n%s", c.search, c.audio, err, out)
		}
		got := strings.TrimSpace(string(out))
		if got != c.want {
			t.Errorf("%s/%s: %q, want %q", c.search, c.audio, got, c.want)
		}
		if strings.Contains(got, "abcdef") {
			t.Error("sessionid printed")
		}
		// kept per route: a "due" run within 30 min gives the same line without asking Instagram
		os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\nexit 7\n"), 0o755)
		cmd = exec.Command("bash", "-c", strings.Replace(sc, "MUS=now", "MUS=due", 1))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		if out, _ := cmd.CombinedOutput(); strings.TrimSpace(string(out)) != c.want {
			t.Errorf("%s: due run %q, want the kept %q", c.search, out, c.want)
		}
	}
}
