#!/usr/bin/env bash
# Blind SQLi szkriptelt visszajátszás 3 körben (2026-11-27, a hallgató kérése; lásd MODSZERTAN.md).
# Friss ZAP a run_rounds.sh-val azonos indítóparanccsal -> manual_blind.py --run 1/2/3 -> ZAP le -> DB vissza.
# Használat: setsid nohup scripts/run_blind.sh >/dev/null 2>&1 &
set -u
BASE="$(cd "$(dirname "$0")/.." && pwd)"
KEY=$(tr -d '[:space:]' < "$BASE/zap-api-key.txt")
LOG="$BASE/reports/runs/rounds.log"
export DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
zap_up() { curl -s -m 3 --noproxy '*' "http://127.0.0.1:8090/JSON/core/view/version/?apikey=$KEY" | grep -q version; }
java_zap_running() { for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && return 0; done; return 1; }

log "=== BLIND SQLi VISSZAJÁTSZÁS (3 kör) indul ==="
java_zap_running && { log "  HIBA: már fut egy ZAP"; exit 1; }
setsid nohup nice -n 5 /usr/local/bin/zap.sh -dir "$BASE/zap-profile" -host 127.0.0.1 -port 8090 \
  -config api.key="$KEY" -config database.newsessionprompt=false \
  -config autoupdate.checkOnStart=false -config autoupdate.checkAddonUpdates=false \
  -config autoupdate.installAddonUpdates=false -config autoupdate.installScannerRules=false \
  -config autoupdate.downloadNewRelease=false \
  -newsession "$BASE/reports/zap-session/blind-start-$(date -u +%Y%m%dT%H%M%SZ)" \
  > "$BASE/reports/runs/zap-startup-blind.log" 2>&1 < /dev/null &
ok=0; for i in $(seq 1 120); do zap_up && { ok=1; break; }; sleep 2; done
if [ $ok -ne 1 ]; then
  log "  HIBA: a ZAP nem indult el"
  for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && kill "$p"; done
  exit 1
fi
for N in 1 2 3; do
  python3 -I "$BASE/scripts/manual_blind.py" --run "$N" low medium high >> "$BASE/reports/runs/manual-blind-run$N.log" 2>&1 \
    && log "  Blind SQLi visszajátszás kész: $N. kör" || log "  HIBA: Blind SQLi visszajátszás, $N. kör (lásd manual-blind-run$N.log)"
  sleep 10
done
curl -s --noproxy '*' "http://127.0.0.1:8090/JSON/core/action/shutdown/?apikey=$KEY" >/dev/null
for i in $(seq 1 60); do java_zap_running || break; sleep 2; done
"$BASE/scripts/db.sh" restore >/dev/null 2>&1 && log "  DB visszaállítva az alapállapotra"
log "BLIND SQLi VISSZAJÁTSZÁS KÉSZ"
