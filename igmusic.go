package main

// The real Instagram music test on a server's users' route (igauto.go).
//
// Instagram's keyless country (the login page's country_code) says where Instagram places an exit,
// not whether a person's music opens there: on 2026-11-30 NL1's users' route read DE and the card
// said "healthy" while the user said music did not open. Where the server has the Instagram test
// account, the panel now also walks the music path the app walks when a person opens a song: a
// signed-in music search through the users' relay (12370), then one audio file from the CDN host
// the answer names, through the same relay.
//
// The account's own region can give it music where Iranian users get none (2026-11-19..30: music
// ok on exits Instagram places in IR), so "ok" never overrides a no-music country; only a "no"
// adds a failure. A test that cannot decide ("err …": logged out, no answer, not JSON) changes
// nothing. Results are kept per route in /run/igproxy/igauto_mus and re-run at most every 30 min
// (one test account for every server: few requests) or at once after a move (MUS=now).

// igWarpUseNote: "Use WARP n" on a BALANCE server does not move Instagram. The agent still prints
// "WARP n is active now" - NL1, 2026-11-30: the user picked WARP 4 for Instagram's music, the pool
// kept carrying Instagram on WARP 3 and WARP 4 was not even in it.
func igWarpUseNote(inf map[string]string) string {
	if inf["mode"] != "BALANCE" || !igIsWarp(inf["ig"]) {
		return ""
	}
	return "note: this server is in BALANCE mode - Instagram stays on its WARP pool (" + orDash(inf["pool"]) +
		" WARPs carry it); \"Use WARP\" picks Instagram's WARP only in FAILOVER mode. Google may have moved."
}

// igMusicScript expects R, D and MUS (due|now) and prints one line:
// "M ok" | "M no <why>" | "M err <why>" | "M none" (no test account). The sessionid never leaves the server.
const igMusicScript = `igmus(){
  [ -s "$D/ig_session" ] || { echo none; return; }
  grep -qs '^broken' "$D/ig_acc_state" && { echo "err test account logged out"; return; }
  ss -ltn 2>/dev/null | grep -q ':12370 ' || { echo "err no users' relay"; return; }
  command -v python3 >/dev/null 2>&1 || { echo "err no python3"; return; }
  local sid uid h uu aid auth ua b r u c k
  sid=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.unquote(sys.argv[1]).strip())' "$(cat "$D/ig_session")")
  uid=${sid%%:*}; [[ "$uid" =~ ^[0-9]+$ ]] || { echo "err test account invalid"; return; }
  h=$(echo -n "$sid" | md5sum | cut -c1-32); uu="${h:0:8}-${h:8:4}-${h:12:4}-${h:16:4}-${h:20:12}"; aid="android-${h:0:16}"
  auth=$(printf '{"ds_user_id":"%s","sessionid":"%s","should_use_header_over_cookies":true}' "$uid" "$sid" | base64 -w0)
  ua="Instagram 449.0.0.52.84 Android (34/14; 480dpi; 1344x2992; Google/google; Pixel 8 Pro; husky; husky; en_US; 1079242191)"
  local H=(-A "$ua" -H "Authorization: Bearer IGT:2:$auth" -H "X-IG-App-ID: 567067343352427" -H "X-IG-Device-ID: $uu"
    -H "X-IG-Android-ID: $aid" -H "X-IG-Capabilities: 3brTv10=" -H "X-IG-Connection-Type: WIFI" -H "X-IG-App-Locale: en_US"
    -H "X-IG-Device-Locale: en_US" -H "Accept-Language: en-US" -H "IG-INTENDED-USER-ID: $uid" -H "IG-U-DS-USER-ID: $uid" -H "X-IG-WWW-Claim: 0")
  b=$(mktemp)
  for k in 1 2; do
    : > "$b"
    curl -s -x socks5h://127.0.0.1:12370 -m 20 --compressed "${H[@]}" -o "$b" \
      --data-urlencode "from_typeahead=false" --data-urlencode "search_session_id=$(cat /proc/sys/kernel/random/uuid)" \
      --data-urlencode "product=story_camera_clips_v2" --data-urlencode "q=Shape of You" --data-urlencode "_uuid=$uu" \
      --data-urlencode "browse_session_id=$(cat /proc/sys/kernel/random/uuid)" https://i.instagram.com/api/v1/music/search_v2/ 2>/dev/null
    r=$(python3 -c "$IGMUS_PY" "$b" 2>/dev/null)
    case "$r" in err*) sleep 3; continue;; esac
    break
  done
  rm -f "$b"
  case "$r" in "ok "*) ;; "") echo "err search"; return;; *) echo "$r"; return;; esac
  u=${r#ok }
  for k in 1 2; do
    c=$(curl -s -x socks5h://127.0.0.1:12370 -m 20 -o /dev/null -w '%{http_code} %{size_download}' "$u" 2>/dev/null)
    [ "${c%% *}" = 200 ] && [ "${c##* }" -ge 20000 ] 2>/dev/null && { echo ok; return; }
    sleep 3
  done
  # no answer at all (a timeout through the relay) says nothing about music: undecided, not "no"
  case "${c%% *}" in 000|"") echo "err audio no answer"; return;; esac
  echo "no audio file http ${c%% *}"
}
IGMUS_PY='
import json,sys,re
raw=open(sys.argv[1],errors="replace").read()
try: d=json.loads(raw)
except Exception:
    print("err", "no answer" if not raw.strip() else "not JSON"); sys.exit()
t=json.dumps(d).lower()
if re.search(r"login_required|checkpoint_required|challenge_required|consent_required|user_has_logged_out", t):
    print("err test account not accepted"); sys.exit()
if re.search(r"not available in your (region|country)|music_unavailable|unavailable_in_region", t):
    print("no music not offered on this exit"); sys.exit()
n=[0]; u=[]
def w(x):
    if isinstance(x,dict):
        if "audio_asset_id" in x or "audio_cluster_id" in x: n[0]+=1
        for k,v in x.items():
            if k in ("progressive_download_url","fast_start_progressive_download_url") and isinstance(v,str) and v.startswith("https://"): u.append(v)
            w(v)
    elif isinstance(x,list):
        for v in x: w(v)
w(d)
if d.get("status")!="ok": print("err search status", str(d.get("status"))[:20]); sys.exit()
if n[0]==0: print("no music search empty"); sys.exit()
if not u: print("no songs without audio"); sys.exit()
print("ok", u[0])
'
mr=$(awk -F= '$1=="IG"{print $2}' "$D/routes" 2>/dev/null)
mf=$R/igauto_mus; mt=0; mo=""; mv=""
[ -s "$mf" ] && read -r mt mo mv < "$mf"
if [ "$MUS" = now ] || [ "$mo" != "${mr:--}" ] || [ $(( $(date +%s) - ${mt:-0} )) -ge 1800 ]; then
  mv=$(igmus); mkdir -p "$R"; echo "$(date +%s) ${mr:--} $mv" > "$mf"
fi
echo "M ${mv:-none}"
`
