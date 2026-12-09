#!/usr/bin/env bash
# A security-süti miatt szennyezett run2 Medium futás megismétlése változatlan beállítással
# (2026-11-27, a hallgató döntése; lásd reports/MODSZERTAN.md). Egyszerre csak egy lépés fut.
#   1) run2 Medium   2) DB-visszaállítás   3) süti-ellenőrzés
# Használat: setsid nohup scripts/run_ujrafuttatas_szennyezett.sh >/dev/null 2>&1 &
set -u
BASE="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$BASE/reports/runs/rounds.log"
export DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }

log "=== ÚJRAFUTTATÁS (security-süti szennyeződés): run2 Medium ==="
LEVELS=medium SKIP_MANUAL=1 "$BASE/scripts/run_rounds.sh" 2
"$BASE/scripts/db.sh" restore >/dev/null 2>&1 && log "  DB visszaállítva az alapállapotra"
OUT="$BASE/reports/runs/security-suti-ellenorzes-ujrafuttatas.txt"
"$BASE/scripts/check_security_cookie.sh" run2-medium > "$OUT" 2>&1 \
  && log "  süti-ellenőrzés: az újrafuttatás tiszta (lásd $OUT)" \
  || log "  süti-ellenőrzés: SZENNYEZETT vagy hiányzó futás (lásd $OUT)"
log "ÚJRAFUTTATÁS KÉSZ"
