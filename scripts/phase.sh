#!/usr/bin/env bash
# Szakaszjelölő: időbélyeggel naplózza a futás szakaszait, hogy az erőforrás-CSV-vel össze lehessen vetni.
# Használat: scripts/phase.sh start|end <szakasz neve>
echo "$(date -u +%Y-%m-%dT%H:%M:%S+00:00),${1:?start|end},${2:?szakasz}" >> "$(cd "$(dirname "$0")/.." && pwd)/reports/phases.csv"
