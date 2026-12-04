package main

// Ad blocking on a foreign server's own resolver. A server whose names are answered by itself
// (the DNS pin, dnsexit.go: unbound on 127.0.0.1, users' UDP DNS redirected to it) can refuse
// ad domains for every user at once: unbound answers NXDOMAIN for them, so an app or a page never
// reaches the ad server. The list is the agent's geosite (category-ads-all, about 200 000
// domains, ~100 MB in unbound; servers with less than 1.8 GB of RAM get category-ads, ~850)
// plus Google's own ad hosts. A zone that would cover a domain people need (google.com,
// youtube.com, googlevideo.com, instagram.com, ...) is never written.
//
// What it does not do: YouTube's in-video ads come from googlevideo.com like the video itself,
// so a resolver cannot tell them apart; they stay (2026-12-04, asked for on usa-kharej). Apps
// that resolve names over HTTPS themselves (Chrome's secure DNS) skip the server's resolver.

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	dnsAdsConf = "/etc/unbound/unbound.conf.d/tp-ads.conf"
	dnsAdsMark = "/etc/tp-dns/ads"
	dnsAdsTmo  = 200 * time.Second
)

// dnsAdsGen: dnsadsgen.py <geosite.dat|-> <category> prints unbound local-zone lines.
const dnsAdsGen = `import re, sys
EXTRA = """doubleclick.net googleadservices.com googlesyndication.com googletagservices.com adservice.google.com
ads.youtube.com imasdk.googleapis.com pubads.g.doubleclick.net securepubads.g.doubleclick.net static.doubleclick.net
2mdn.net admob.com adsense.com ads.google.com""".split()
KEEP = """google.com youtube.com googlevideo.com ytimg.com ggpht.com gstatic.com googleapis.com googleusercontent.com
gvt1.com gvt2.com google.co.uk googleblog.com android.com gmail.com blogger.com goo.gl g.co withgoogle.com
instagram.com cdninstagram.com facebook.com fbcdn.net facebook.net whatsapp.net whatsapp.com messenger.com meta.com
apple.com icloud.com mzstatic.com microsoft.com live.com windows.net office.com bing.com msn.com skype.com
amazon.com amazonaws.com cloudfront.net akamaized.net akamaihd.net akamai.net fastly.net cloudflare.com
twitter.com x.com twimg.com telegram.org t.me spotify.com scdn.co tiktok.com snapchat.com yahoo.com yandex.ru
github.com githubusercontent.com openai.com chatgpt.com anthropic.com claude.ai netflix.com nflxvideo.net
samsung.com xiaomi.com huawei.com mi.com linkedin.com reddit.com pinterest.com discord.com""".split()

def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7f) << s; s += 7
        if c < 0x80:
            return r, i

def fields(b):
    i = 0
    while i < len(b):
        k, i = varint(b, i)
        f, t = k >> 3, k & 7
        if t == 0:
            v, i = varint(b, i)
        elif t == 2:
            n, i = varint(b, i); v = b[i:i + n]; i += n
        elif t == 5:
            v = b[i:i + 4]; i += 4
        elif t == 1:
            v = b[i:i + 8]; i += 8
        else:
            return
        yield f, v

def geosite(path, cat):
    out = []
    for f, e in fields(open(path, 'rb').read()):
        if f != 1:
            continue
        code, doms = '', []
        for g, v in fields(e):
            if g == 1:
                code = v.decode('ascii', 'replace')
            elif g == 2:
                doms.append(v)
        if code.upper() != cat:
            continue
        for d in doms:
            typ, val = 0, ''
            for h, v in fields(d):
                if h == 1:
                    typ = v
                elif h == 2:
                    val = v.decode('utf8', 'replace')
            if typ in (2, 3) and val:   # domains and full names; keywords and regexes are left out
                out.append(val)
    return out

# under a needed domain only names that say they are ads: the list also has xz.fbcdn.net (Instagram),
# WhatsApp's and Android TV's own hosts, which must keep working
ADNAME = re.compile('(^|[.-])(ad|ads|ad[sv][a-z]*|pagead[0-9]*|partnerad|ogads[a-z-]*|mads|iadsdk|imasdk|msads[a-z]*)([.-]|$)')

def ok(d):
    d = d.strip().lower().rstrip('.')
    if not d or '.' not in d or not all(c.isalnum() or c in '-.' for c in d):
        return ''
    for k in KEEP:
        if d == k or k.endswith('.' + d):   # the needed domain itself, or a zone above it
            return ''
        if d.endswith('.' + k) and not ADNAME.search(d[:-len(k) - 1]):
            return ''
    return d

names = list(EXTRA)
if len(sys.argv) > 2 and sys.argv[1] != '-':
    try:
        names += geosite(sys.argv[1], sys.argv[2])
    except Exception as e:
        sys.stderr.write('geosite unreadable: %s' % e)
seen = set()
for n in names:
    d = ok(n)
    if d and d not in seen:
        seen.add(d)
        print('  local-zone: "%s." always_nxdomain' % d)
`

// dnsAdsScript: ADS=1 turns ad blocking on (the list is built again), ADS=0 off.
// rc 4 = unbound did not answer with the list (it is gone again), 7 = unbound refused it,
// 11 = the server does not answer names itself, 12 = no list could be built.
const dnsAdsScript = `#dnsads
S=/etc/tp-dns; A=` + dnsAdsConf + `; M=` + dnsAdsMark + `
PORT=$(cat $S/port 2>/dev/null); PORT=${PORT:-53}
up(){ local i; for i in $(seq 1 40); do [ "$(dnq 127.0.0.1 www.google.com $PORT)" -gt 12 ] && return 0; sleep 1; done; return 1; }
if [ "$ADS" = 0 ]; then
  rm -f $A $A.new $M; systemctl restart unbound; up || echo "unbound is slow to answer"
  echo "ads are not blocked any more"; echo __RC=0; exit 0
fi
[ -f $S/pin ] && [ -f /etc/unbound/unbound.conf.d/tp-local.conf ] || { echo __RC=11; exit 0; }
cat > $S/dnsadsgen.py <<'TPADS'
` + dnsAdsGen + `TPADS
mem=$(awk '/^MemTotal/{print int($2/1024)}' /proc/meminfo); cat=CATEGORY-ADS-ALL; [ "${mem:-0}" -lt 1800 ] && cat=CATEGORY-ADS
G=/etc/igproxy/geosite.dat; [ -s $G ] || G=-
{ echo 'server:'; timeout 150 python3 $S/dnsadsgen.py $G $cat; } > $A.new 2>/tmp/tp-ads.err
n=$(grep -c local-zone $A.new 2>/dev/null); n=${n:-0}
[ "$n" -gt 5 ] || { rm -f $A.new; tail -c 200 /tmp/tp-ads.err; echo __RC=12; exit 0; }
had=0; [ -f $A ] && had=1; mv -f $A.new $A
unbound-checkconf >/dev/null 2>&1 || { unbound-checkconf 2>&1 | tail -1; rm -f $A $M; [ $had = 1 ] && systemctl restart unbound; echo __RC=7; exit 0; }
systemctl restart unbound
up || { rm -f $A $M; systemctl restart unbound; up; echo "unbound did not answer with $n ad domains"; echo __RC=4; exit 0; }
date +%s > $M
echo "$n ad domains are refused ($cat, ${mem} MB RAM)"
echo __RC=0
`

func dnsAdsErr(rc int, lines []string, err error) error {
	switch rc {
	case 0:
		return nil
	case 11:
		return errors.New("this server does not answer names itself yet: use \"Resolve on this server\" first")
	case 12:
		return errors.New("the ad list could not be built on the server")
	}
	return dnsPinErr(rc, lines, err)
}

// dnsAdsSet turns ad blocking on or off on the server's resolver and reads the DNS line again.
func (a *App) dnsAdsSet(ctx context.Context, srv *Server, on bool) (DNSExit, error) {
	if _, err := a.dnsAdsRun(ctx, srv, on); err != nil {
		return DNSExit{}, err
	}
	d, err := a.dnsExitRead(ctx, srv)
	if err != nil {
		// the change is made; only the leak test did not answer
		return DNSExit{}, errors.New("done, but the DNS reading failed: " + err.Error())
	}
	return d, nil
}

// dnsAdsRun turns ad blocking on or off and returns how many ad domains are refused now. A server
// that does not answer names itself yet gets the resolver pin first (the same as "Resolve on this
// server"), so a new server can block ads from its first night.
func (a *App) dnsAdsRun(ctx context.Context, srv *Server, on bool) (int, error) {
	v := "0"
	if on {
		v = "1"
	}
	run := func() (int, []string, error) {
		return a.igShell(ctx, srv, "ADS="+v+"\n"+dnsQuery+dnsAdsScript, dnsAdsTmo)
	}
	rc, lines, err := run()
	if err == nil && rc == 11 && on {
		if _, e := a.dnsExitFix(ctx, srv, false); e != nil {
			return 0, errors.New("the server's own resolver could not be set up: " + e.Error())
		}
		rc, lines, err = run()
	}
	if e := dnsAdsErr(rc, lines, err); e != nil {
		return 0, e
	}
	if !on {
		return 0, nil
	}
	return dnsAdsCount(lines), nil
}

// dnsAdsCount reads "<n> ad domains are refused" from the script's output.
func dnsAdsCount(lines []string) int {
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 4 && f[1] == "ad" && f[2] == "domains" && f[3] == "are" && f[4] == "refused" {
			n, _ := strconv.Atoi(f[0])
			return n
		}
	}
	return 0
}

// dnsAdsMsg is the toast after a change.
func dnsAdsMsg(on bool, d DNSExit) string {
	if !on {
		return "Ads are not blocked on this server any more"
	}
	if d.Ads > 0 {
		return strconv.Itoa(d.Ads) + " ad domains are blocked for this server's users"
	}
	return "Ad blocking is on"
}
