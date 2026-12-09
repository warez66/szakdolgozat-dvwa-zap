#!/usr/bin/env bash
# DVWA adatbázis segédszkript: pillanatkép, visszaállítás a 2026-11-20-as alapállapotra, sorszámok.
# Használat: scripts/db.sh snapshot <címke> | restore | counts | uploads-clean
set -euo pipefail
BASE="$(cd "$(dirname "$0")/.." && pwd)"
DB_ARGS=(-h127.0.0.1 -udvwa -pp@ssw0rd)   # DVWA alapértelmezett, csak lokális lab-hitelesítő
UPLOADS=/var/www/html/DVWA/hackable/uploads

counts() {
  mysql "${DB_ARGS[@]}" dvwa -N -e "select 'users',count(*) from users union all select 'guestbook',count(*) from guestbook;"
}

case "${1:-}" in
  snapshot)
    label=${2:?címke kell}
    out="$BASE/backups/${label}-$(date -u +%Y%m%dT%H%M%SZ).sql"
    mysqldump "${DB_ARGS[@]}" --single-transaction --no-tablespaces dvwa > "$out"
    chmod 600 "$out"
    sha256sum "$out" >> "$BASE/backups/SHA256SUMS"
    echo "snapshot: $out ($(wc -c < "$out") bájt)"
    ;;
  restore)
    (cd "$BASE" && sha256sum -c --quiet <(grep " backups/original-dvwa.sql$" backups/SHA256SUMS))
    mysql "${DB_ARGS[@]}" dvwa < "$BASE/backups/original-dvwa.sql"
    echo "restore OK (original-dvwa.sql)"
    counts
    ;;
  counts)
    counts
    ;;
  uploads-clean)
    # A feltöltött fájlok a www-data tulajdonában vannak; sudo nélkül nem törölhetők.
    # Ezért leltárt készítünk (név, méret, sha256), törlés a futás végén sudo-val:
    #   sudo find /var/www/html/DVWA/hackable/uploads -mindepth 1 ! -name dvwa_email.png -delete
    label=${2:-uploads}
    out="$BASE/reports/uploads-manifest-${label}-$(date -u +%Y%m%dT%H%M%SZ).tsv"
    n=0
    while IFS= read -r -d '' f; do
      [[ $(basename "$f") == dvwa_email.png ]] && continue
      printf '%s\t%s\t%s\n' "$(stat -c %s "$f")" "$(sha256sum < "$f" | cut -c1-64)" "$(basename "$f")" >> "$out"
      n=$((n+1))
    done < <(find "$UPLOADS" -mindepth 1 -maxdepth 1 -type f -print0)
    if (( n > 0 )); then
      if sudo -n true 2>/dev/null; then
        sudo -n find "$UPLOADS" -mindepth 1 ! -name dvwa_email.png -delete
        echo "uploads: $n fájl leltárba véve és törölve ($out)"
      else
        echo "uploads: $n extra fájl maradt (sudo kell a törléshez), leltár: $out"
      fi
    else
      echo "uploads: tiszta"
    fi
    ;;
  *)
    echo "használat: $0 snapshot <címke> | restore | counts | uploads-clean" >&2; exit 2;;
esac
