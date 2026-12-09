#!/usr/bin/env python3
"""A csomag reprodukálhatósági ellenőrzése.

1. Ideiglenes másolatban újrafuttatja a számító szkripteket, így a tárolt adat nem íródik felül:
   precision_matrix.py, emberi_ido.py, statisztika.py, gt_atvetel.py (--proba), diagramok.py.
2. Az újra előállított kimeneteket bájtra összeveti a tárolt fájlokkal.
3. A reports/dolgozat_szamai.csv minden sorát (a dolgozat számai) összeveti az újraszámolt értékkel.
4. --uj-meres MAPPA: egy új mérési kört (MAPPA/level-{low,medium,high}/ a run_rounds.sh kimenetével)
   összevet a három rögzített körrel: felismerések esetenként, kérésszám, futásidő, riasztásszám.

Használat:
  python3 scripts/ellenoriz.py               # összegzés fejezetenként
  python3 scripts/ellenoriz.py --reszletes   # minden szám külön sorban
  python3 scripts/ellenoriz.py --uj-meres reports/runs/run4
Kilépési kód: 0, ha minden egyezik.
"""
import csv
import filecmp
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import OrderedDict

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
R = f"{BASE}/reports"
STORED = ["tables-runs/precision-B-matrix.csv", "runs/emberi-ido/burp-meres.json", "runs/emberi-ido/klm-modell.json",
          "tables-runs/statisztika.csv", "tables-runs/statisztika.md"]
FIGURES = ["abrak/9-abra-recall-szintenkent.png", "abrak/10-abra-ido-szintenkent.png"]
GT_COLS = ("modul", "tipus", "szint", "GT", "sulyossag", "valoszinuseg", "hatas")


def run(tmp, script, *args):
    p = subprocess.run([sys.executable, "-I", f"{tmp}/scripts/{script}", *args], capture_output=True, text=True)
    if p.returncode:
        print(f"HIBA: {script} nem futott le:\n{p.stdout}\n{p.stderr}")
    return p.returncode == 0


def read_csv(path, enc="utf-8"):
    return list(csv.DictReader(open(path, encoding=enc), delimiter=";"))


def recompute():
    ok = True
    tmp = tempfile.mkdtemp(prefix="ellenoriz-")
    try:
        shutil.copytree(f"{BASE}/scripts", f"{tmp}/scripts", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(R, f"{tmp}/reports")
        print("1. Újraszámolás ideiglenes másolatban")
        for s in ("precision_matrix.py", "emberi_ido.py", "statisztika.py"):
            ok &= run(tmp, s)
            print(f"   {s:<22} lefutott")
        ok &= run(tmp, "gt_atvetel.py", "--xlsx", f"{tmp}/reports/precision/GT_ellenorzes_VEGLEGES.xlsx",
                  "--proba", f"{tmp}/gt_proba.csv")
        print(f"   {'gt_atvetel.py':<22} lefutott (próba-kimenet)")
        try:
            import matplotlib  # noqa: F401
            fig = run(tmp, "diagramok.py")
            print(f"   {'diagramok.py':<22} {'lefutott' if fig else 'NEM futott le'}")
        except ImportError:
            fig = None
            print(f"   {'diagramok.py':<22} kihagyva (nincs matplotlib)")

        print("\n2. A tárolt kimenetek és az újra előállítottak")
        for rel in STORED:
            same = filecmp.cmp(f"{R}/{rel}", f"{tmp}/reports/{rel}", shallow=False)
            ok &= same
            print(f"   {'EGYEZIK' if same else 'ELTÉR  '}  reports/{rel}")
        new = {tuple(r[c] for c in GT_COLS) for r in read_csv(f"{tmp}/gt_proba.csv")}
        old = {tuple(r[c] for c in GT_COLS) for r in read_csv(f"{R}/precision/gt_modul_tipus.csv")}
        ok &= new == old
        print(f"   {'EGYEZIK' if new == old else 'ELTÉR  '}  reports/precision/gt_modul_tipus.csv "
              f"(a GT-döntések a munkafüzetből; {len(old)} eset)")
        if fig:
            for rel in FIGURES:
                same = filecmp.cmp(f"{R}/{rel}", f"{tmp}/reports/{rel}", shallow=False)
                print(f"   {'EGYEZIK' if same else 'elkészült'}  reports/{rel}"
                      + ("" if same else " (a képfájl bájtra eltér, pl. más matplotlib-verzió; a számok a statisztika.csv-ben)"))
        print("   nem ismételhető: runs/security-suti-ellenorzes.txt (a bemenete, a ZAP-munkamenet, "
              "a mérete miatt nincs a csomagban; lásd SZAMITASOK.md)")

        print("\n3. A dolgozat számai (reports/dolgozat_szamai.csv) és az újraszámolt értékek")
        got = {r["kulcs"]: r["érték"] for r in read_csv(f"{tmp}/reports/tables-runs/statisztika.csv")}
        rows = read_csv(f"{R}/dolgozat_szamai.csv")
        by = OrderedDict()
        bad = []
        for r in rows:
            same = got.get(r["kulcs"]) == r["dolgozat"]
            by.setdefault(r["fejezet"], [0, 0])[0 if same else 1] += 1
            if not same:
                bad.append(r)
            if "--reszletes" in sys.argv:
                print(f"   {'EGYEZIK' if same else 'ELTÉR  '}  {r['fejezet']:<22} {r['kulcs']:<34} "
                      f"dolgozat: {r['dolgozat']:<26} újraszámolva: {got.get(r['kulcs'], '–')}")
        if "--reszletes" not in sys.argv:
            for fej, (g, b) in by.items():
                print(f"   {fej:<24} {g:>3} egyezik" + (f", {b} ELTÉR" if b else ""))
        for r in bad:
            print(f"   ELTÉR: {r['fejezet']} {r['kulcs']}: dolgozat {r['dolgozat']!r}, újraszámolva {got.get(r['kulcs'])!r}")
        ok &= not bad
        print(f"\n   Összesen {len(rows)} szám, ebből {len(rows) - len(bad)} egyezik.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return ok


def new_round(folder):
    sys.path.insert(0, f"{BASE}/scripts")
    import statisztika as S
    print(f"Új mérési kör összevetése: {folder}")
    ok = True
    for lv in S.LEVELS:
        d = os.path.join(folder, f"level-{lv}")
        if not os.path.exists(f"{d}/summary.json"):
            print(f"  {S.LVL[lv]}: nincs summary.json, kihagyva")
            continue
        new = {"summary": json.load(open(f"{d}/summary.json")), "alerts": json.load(open(f"{d}/alerts-raw.json"))}
        same = os.path.realpath(folder)
        old = [S.level_data(r, lv) for r in S.runs()
               if os.path.realpath(f"{S.R}/runs/run{r}") != same]   # a vizsgált kör nem lehet a saját viszonyítási alapja
        old = [o for o in old if o["summary"]]
        for label, f in (("aktív szkennelés kérés", lambda x: x["summary"]["ascan_requests"]),
                         ("aktív szkennelés mp", lambda x: x["summary"]["durations_s"]["ascan"]),
                         ("riasztás", lambda x: len(x["alerts"]))):
            vals = [f(o) for o in old]
            print(f"  {S.LVL[lv]:<7} {label:<24} új: {f(new):>7}   rögzített körök: {min(vals)}–{max(vals)}")
        for name, path, kind in S.CASES:
            def verdict(x):
                ids = {a["pluginId"] for a in x["alerts"] if path in a["url"]}
                hit = bool(ids & {"SQLi": S.SQLI, "XSS-R": S.XSS_REFLECTED, "XSS-S": S.XSS_STORED, "CSRF": S.CSRF}[kind])
                half = kind == "XSS-S" and bool(ids & S.XSS_REFLECTED)
                return "TP" if hit else ("részleges" if half else "FN")
            seen = [verdict(o) for o in old]
            v = verdict(new)
            same = v in seen
            ok &= same
            print(f"  {S.LVL[lv]:<7} {name:<22} új: {v:<10} rögzített körök: {', '.join(seen)}"
                  + ("" if same else "   <- a rögzített körökben nem fordult elő"))
    return ok


def main():
    if "--uj-meres" in sys.argv:
        ok = new_round(sys.argv[sys.argv.index("--uj-meres") + 1])
    else:
        ok = recompute()
        print("\nEREDMÉNY: " + ("minden szám és kimenet egyezik." if ok else "VAN ELTÉRÉS (lásd fent)."))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
