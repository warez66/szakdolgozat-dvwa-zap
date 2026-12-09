#!/usr/bin/env bash
# Érvényességi ellenőrzés (2026-11-27): a ZAP-munkamenetben hány kérés ment ki `security=low` sütivel.
# Ok: néhány kérés `security` süti nélkül ment ki; ilyenkor a DVWA (dvwaPage.inc.php) `low`-ra állítja,
# és a ZAP egy ideig ezzel a sütivel küldi a kéréseket.
# Egy nem-Low szint-futás akkor érvényes, ha a célmodulokra (sqli, sqli_blind, xss_r, xss_s, csrf)
# 0 kérés ment `security=low` sütivel; a nem vizsgált modulokra menő ilyen kérések az érvényességet nem
# érintik. Számolás: a munkamenet-fájl szövegében minden `Cookie:` kezdetű sort az előtte álló legutolsó
# `GET/POST http…` kérés-sorhoz rendel (oszlopok: számolt Cookie-sorok, ebből security=low, ebből
# célmodulon). Lásd reports/SZAMITASOK.md.
# Használat: scripts/check_security_cookie.sh run1-medium run2-medium ...   (a munkamenet neve "dvwa-" nélkül)
# Kimenet: soronként egy munkamenet; kilépési kód 1, ha bármelyik szennyezett.
set -u
DIR=${SESSION_DIR:-$(cd "$(dirname "$0")/.." && pwd)/reports/zap-session}
bad=0
for s in "$@"; do
  f="$DIR/dvwa-$s.session.data"
  [ -f "$f" ] || { echo "$s: nincs munkamenet ($f)"; bad=1; continue; }
  line=$(strings -n 6 "$f" | awk -v s="$s" '
    /^(GET|POST) http/ {req=$2}
    /^Cookie:/ {n++; if ($0 ~ /security=low/) {l++; if (req ~ /\/vulnerabilities\/(sqli|sqli_blind|xss_r|xss_s|csrf)\//) t++}}
    END {printf "%-17s kérés-süti összesen %6d | security=low %5d | ebből célmodulon %5d | %s\n", s, n, l, t, (t > 0 ? "SZENNYEZETT" : "tiszta")}')
  echo "$line"
  case "$line" in *SZENNYEZETT*) bad=1;; esac
done
exit $bad
