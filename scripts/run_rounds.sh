#!/usr/bin/env bash
# Ismételt mérési körök: körönként friss ZAP-indítás (GUI, magkorlát nélkül, nice) -> ZAP Low/Medium/High
# -> szkriptelt kézi visszajátszás (fő négy modul) -> ZAP leállítása -> szünet.
# Egyszerre mindig csak egy lépés fut. Használat: scripts/run_rounds.sh 1 2 3
# Környezeti változók:
#   LEVELS="low medium high"   a ZAP-szintek (pl. LEVELS=medium egyetlen szint megismétléséhez)
#   SKIP_MANUAL=1              a szkriptelt visszajátszás kihagyása
LEVELS=${LEVELS:-low medium high}
SKIP_MANUAL=${SKIP_MANUAL:-0}
set -u
BASE="$(cd "$(dirname "$0")/.." && pwd)"
KEY=$(tr -d '[:space:]' < "$BASE/zap-api-key.txt")
LOG="$BASE/reports/runs/rounds.log"
mkdir -p "$BASE/reports/runs"
export DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
zap_up() { curl -s -m 3 --noproxy '*' "http://127.0.0.1:8090/JSON/core/view/version/?apikey=$KEY" | grep -q version; }
java_zap_running() { for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && return 0; done; return 1; }

for N in "$@"; do
  log "=== $N. KÖR indul ==="
  if java_zap_running; then
    log "  futó ZAP leállítása"; curl -s --noproxy '*' "http://127.0.0.1:8090/JSON/core/action/shutdown/?apikey=$KEY" >/dev/null
    for i in $(seq 1 60); do java_zap_running || break; sleep 2; done
  fi
  "$BASE/scripts/phase.sh" start "run$N:zap:startup"
  setsid nohup nice -n 5 /usr/local/bin/zap.sh -dir "$BASE/zap-profile" -host 127.0.0.1 -port 8090 \
    -config api.key="$KEY" -config database.newsessionprompt=false \
    -config autoupdate.checkOnStart=false -config autoupdate.checkAddonUpdates=false \
    -config autoupdate.installAddonUpdates=false -config autoupdate.installScannerRules=false \
    -config autoupdate.downloadNewRelease=false \
    -newsession "$BASE/reports/zap-session/dvwa-run$N-start-$(date -u +%Y%m%dT%H%M%SZ)" \
    > "$BASE/reports/runs/zap-startup-run$N.log" 2>&1 < /dev/null &
  echo $! > "$BASE/zap-launch-pid.txt"
  ok=0; for i in $(seq 1 120); do zap_up && { ok=1; break; }; sleep 2; done
  "$BASE/scripts/phase.sh" end "run$N:zap:startup"
  if [ $ok -ne 1 ]; then
    log "  HIBA: a ZAP nem indult el (lásd zap-startup-run$N.log) – a beragadt ZAP leállítva, a vezérlő megáll"
    kill "$(cat "$BASE/zap-launch-pid.txt")" 2>/dev/null
    for p in $(pgrep -x java); do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q 'zap-2.17.0.jar' && kill "$p"; done
    exit 1
  fi
  log "  ZAP fut ($(grep -c 'Installing new addon' "$BASE/reports/runs/zap-startup-run$N.log") add-on telepítés)"
  W=$(xdotool search --name 'ZAP 2.17.0' 2>/dev/null | head -1)
  [ -n "$W" ] && xdotool windowactivate "$W" windowmove "$W" 0 0 windowsize "$W" 100% 100% 2>/dev/null

  python3 -I "$BASE/scripts/zap_level.py" --run "$N" $LEVELS >> "$BASE/reports/runs/zap-run$N.log" 2>&1 \
    && log "  ZAP-szintek kész" || log "  HIBA: a ZAP-futás hibával állt le (lásd zap-run$N.log)"
  sleep 30
  if [ "$SKIP_MANUAL" != "1" ]; then
    python3 -I "$BASE/scripts/manual_tests.py" --run "$N" --main-only low medium high >> "$BASE/reports/runs/manual-run$N.log" 2>&1 \
      && log "  kézi visszajátszás kész" || log "  HIBA: a visszajátszás hibával állt le (lásd manual-run$N.log)"
  fi

  log "  ZAP leállítása"
  curl -s --noproxy '*' "http://127.0.0.1:8090/JSON/core/action/shutdown/?apikey=$KEY" >/dev/null
  for i in $(seq 1 60); do java_zap_running || break; sleep 2; done
  log "=== $N. KÖR kész ==="
  sleep 60
done
log "MINDEN KÖR KÉSZ"
