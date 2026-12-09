#!/usr/bin/env python3
"""A hallgató besorolásainak átvétele: reports/precision/GT_ellenorzes_VEGLEGES.xlsx -> reports/precision/gt_modul_tipus.csv.

Az 'Ellenorzes' lap döntési oszlopai alapján (OWASP Risk Rating, MATRIX):
  DÖNTÉSED = Elfogadom (vagy I / igen) -> a javasolt valószínűség, hatás és súlyosság kerül be
  DÖNTÉSED = Módosítom + valószínűség + hatás (Alacsony/Közepes/Magas) -> a súlyosság a mátrixból, GT = Y
  DÖNTÉSED = Nem sérülékeny -> GT = N
  üres -> a cella '?' marad, így kimarad a Precisionből; hiányos vagy ismeretlen érték -> nem kerül be (listázva)
A 15 vizsgált pontnál (Prioritás 0) a GT a mérésből rögzített Y: csak a súlyosság kerül be, a „Nem sérülékeny”
ellentmondásként listázódik. Csak '?' cellát vagy egy korábbi átvétel által írt cellát ír felül.
A 'sulyossag', 'valoszinuseg' és 'hatas' oszlop a munkafüzet besorolását őrzi; a dolgozat számításai a GT oszlopot használják.
Az eredeti CSV-t felülírás előtt a reports/archive/ alá menti (archiválás, nem törlés).

Használat:
  python3 -I scripts/gt_atvetel.py                                 # átvétel a GT_ellenorzes_VEGLEGES.xlsx-ből
  python3 -I scripts/gt_atvetel.py --xlsx X.xlsx --proba KI.csv    # próba: semmit nem ír a projektbe
Utána: precision_matrix.py (lásd MODSZERTAN.md).
"""
import csv
import os
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone

from openpyxl import load_workbook

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
MARK_I = "ELFOGADOTT JAVASLAT"
MARK_N = "HALLGATÓI DÖNTÉS"
FOK = ("Alacsony", "Közepes", "Magas")
# OWASP Risk Rating – Overall Risk Severity: MATRIX[hatás][valószínűség]
MATRIX = {"Magas": {"Alacsony": "Közepes", "Közepes": "Magas", "Magas": "Kritikus"},
          "Közepes": {"Alacsony": "Alacsony", "Közepes": "Közepes", "Magas": "Magas"},
          "Alacsony": {"Alacsony": "Elhanyagolható", "Közepes": "Alacsony", "Magas": "Közepes"}}
FIELDS = ["modul", "tipus", "szint", "GT", "indoklas", "sulyossag", "valoszinuseg", "hatas"]


def norm(v, allowed):
    s = str(v or "").strip()
    if not s:
        return ""
    if "Elfogadom" in allowed and s.lower() in ("elfogadom", "i", "igen"):
        return "Elfogadom"
    for k in allowed:
        if s.lower() == k.lower():
            return k
    return "?" + s


def main():
    args = sys.argv[1:]
    xlsx = args[args.index("--xlsx") + 1] if "--xlsx" in args else f"{BASE}/reports/precision/GT_ellenorzes_VEGLEGES.xlsx"
    proba = args[args.index("--proba") + 1] if "--proba" in args else None
    gt_path = f"{BASE}/reports/precision/gt_modul_tipus.csv"

    ws = load_workbook(xlsx, data_only=True)["Ellenorzes"]
    hdr = [c.value for c in ws[1]]
    col = {name: hdr.index(next(h for h in hdr if h and str(h).startswith(name)))
           for name in ("Prioritás", "Modul", "Típus", "Szint", "Javasolt valószínűség", "Javasolt hatás",
                        "Javasolt súlyosság", "Leírás", "Forrás", "DÖNTÉSED", "Ha módosítod: valószínűség",
                        "Ha módosítod: hatás", "Megjegyzésed")}

    rows = list(csv.DictReader(open(gt_path, encoding="utf-8"), delimiter=";"))
    for r in rows:
        for f in FIELDS[5:]:
            r[f] = r.get(f) or ""
    idx = {(r["modul"], r["tipus"], r["szint"]): r for r in rows}
    stat, problems = Counter(), []
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    for x in ws.iter_rows(min_row=2, values_only=True):
        if not x[col["Modul"]]:
            continue
        key = (f"/vulnerabilities/{x[col['Modul']]}/", x[col["Típus"]], str(x[col["Szint"]]).lower())
        name = f"{x[col['Modul']]} {key[1]} {x[col['Szint']]}"
        r = idx.get(key)
        if r is None:
            problems.append(f"{name}: nincs ilyen sor a GT-fájlban")
            continue
        dec = norm(x[col["DÖNTÉSED"]], ("Elfogadom", "Módosítom", "Nem sérülékeny"))
        mv = norm(x[col["Ha módosítod: valószínűség"]], FOK)
        mh = norm(x[col["Ha módosítod: hatás"]], FOK)
        prop, note = x[col["Javasolt súlyosság"]], (x[col["Megjegyzésed"]] or "").strip()
        pv, ph = x[col["Javasolt valószínűség"]] or "", x[col["Javasolt hatás"]] or ""
        why = f"{x[col['Leírás']]} [{x[col['Forrás']]}]"
        if not dec:
            stat["nincs döntés (marad, ami volt)"] += 1
            continue
        if dec.startswith("?") or mv.startswith("?") or mh.startswith("?"):
            problems.append(f"{name}: ismeretlen érték ({x[col['DÖNTÉSED']]!r}, {x[col['Ha módosítod: valószínűség']]!r},"
                            f" {x[col['Ha módosítod: hatás']]!r}) – nem vettem át")
            continue
        if dec == "Elfogadom":
            sev, v, h = prop, pv, ph
        elif dec == "Nem sérülékeny":
            sev, v, h = "Nem sérülékeny", "", ""
        else:
            if not (mv and mh):
                problems.append(f"{name}: 'Módosítom', de hiányzik a valószínűség vagy a hatás – nem vettem át")
                continue
            sev, v, h = MATRIX[mh][mv], mv, mh
        template = str(x[col["Prioritás"]]).startswith("0")
        if template:
            if sev == "Nem sérülékeny":
                problems.append(f"{name}: vizsgált pont, a mérés szerint sérülékeny – a 'Nem sérülékeny' "
                                "ellentmond a mérésnek, nem vettem át (írd meg, mire gondoltál)")
                continue
            r["sulyossag"], r["valoszinuseg"], r["hatas"] = sev, v, h
            stat[f"vizsgált pont súlyossága: {sev}" + (" (módosítva)" if (v, h) != (pv, ph) else "")] += 1
            continue
        if r["GT"] != "?" and not r["indoklas"].startswith((MARK_I, MARK_N)):
            problems.append(f"{name}: a GT-fájlban már van nem átvételből származó érték ({r['GT']}) – nem írom felül")
            continue
        r["GT"] = "N" if sev == "Nem sérülékeny" else "Y"
        r["sulyossag"], r["valoszinuseg"], r["hatas"] = sev, v, h
        if dec == "Elfogadom":
            r["indoklas"] = f"{MARK_I} ({stamp}, {sev}): {why}" + (f" | Megjegyzés: {note}" if note else "")
            stat[f"elfogadva: {sev}"] += 1
        else:
            r["indoklas"] = (f"{MARK_N} ({stamp}; javaslat: {prop} [{pv}×{ph}], döntés: {sev} [{v}×{h}]): "
                             + (note or "megjegyzés nélkül") + f" | Az eredeti javaslat leírása: {why}")
            stat[f"módosítva: {prop} -> {sev}"] += 1  # akkor is, ha a fokozat azonos, de v/h más

    out = proba or gt_path
    if not proba:
        os.makedirs(f"{BASE}/reports/archive", exist_ok=True)
        arch = f"{BASE}/reports/archive/gt_modul_tipus-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-atvetel-elott.csv"
        shutil.copy2(gt_path, arch)
        print("eredeti archiválva:", arch)
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, delimiter=";")
        w.writeheader()
        w.writerows(rows)

    print("átvétel:", dict(stat))
    print("GT-fájl most:", dict(Counter((r["szint"], r["GT"]) for r in rows)))
    print("súlyosság:", dict(Counter(r["sulyossag"] for r in rows if r["sulyossag"])))
    if problems:
        print(f"NEM átvett sorok ({len(problems)}):")
        for p in problems:
            print("  -", p)
    print("kiírva:", out)


if __name__ == "__main__":
    main()
