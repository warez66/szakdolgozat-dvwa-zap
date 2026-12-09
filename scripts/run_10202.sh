#!/usr/bin/env bash
# A 10202-es szabály ellenőrzése két küszöbön (check_10202.py 1 2 3), friss ZAP-pal, a run_rounds.sh-val
# azonos indítóparanccsal; a végén a ZAP leáll és a DB visszaáll. Egyszerre csak egy lépés fut.
# Használat: setsid nohup scripts/run_10202.sh >/dev/null 2>&1 &
set -u
BASE="$(cd "$(dirname "$0")/.." && pwd)"
KEY=$(tr -d '[:space:]' < "$BASE/zap-api-key.txt")
LOG="$BASE/reports/runs/rounds.log"
export DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
zap_up() { curl -s -m 3 --noproxy '*' "http://127.0.0.1:8090/JSON/core/view/version/?apikey=$KEY" | grep -q version; }
java_zap_running() { for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && return 0; done; return 1; }

log "=== 10202-ELLENŐRZÉS indul ==="
java_zap_running && { log "  HIBA: már fut egy ZAP, a 10202-ellenőrzés kimarad"; exit 1; }
setsid nohup nice -n 5 /usr/local/bin/zap.sh -dir "$BASE/zap-profile" -host 127.0.0.1 -port 8090 \
  -config api.key="$KEY" -config database.newsessionprompt=false \
  -config autoupdate.checkOnStart=false -config autoupdate.checkAddonUpdates=false \
  -config autoupdate.installAddonUpdates=false -config autoupdate.installScannerRules=false \
  -config autoupdate.downloadNewRelease=false \
  -newsession "$BASE/reports/zap-session/check10202-start-$(date -u +%Y%m%dT%H%M%SZ)" \
  > "$BASE/reports/runs/zap-startup-check10202.log" 2>&1 < /dev/null &
ok=0; for i in $(seq 1 120); do zap_up && { ok=1; break; }; sleep 2; done
if [ $ok -ne 1 ]; then
  log "  HIBA: a ZAP nem indult el (lásd zap-startup-check10202.log)"
  for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && kill "$p"; done
  exit 1
fi
python3 -I "$BASE/scripts/check_10202.py" 1 2 3 >> "$BASE/reports/runs/check-10202.console.log" 2>&1 \
  && log "  10202-ellenőrzés kész" || log "  HIBA: a 10202-ellenőrzés hibával állt le (lásd check-10202.console.log)"
curl -s --noproxy '*' "http://127.0.0.1:8090/JSON/core/action/shutdown/?apikey=$KEY" >/dev/null
for i in $(seq 1 60); do java_zap_running || break; sleep 2; done
"$BASE/scripts/db.sh" restore >/dev/null 2>&1 && log "  DB visszaállítva az alapállapotra"
log "10202-ELLENŐRZÉS KÉSZ"
