#!/usr/bin/env python3
"""A V. táblázat (teljes DVWA, 153 eset) cellaértékei a ZAP-riasztásokból.

Bővített igazságmátrix: DVWA-modul × hibatípus (SQLi, XSS, CSRF) × szint (Low, Medium, High).
A viszonyítási alap: reports/precision/gt_modul_tipus.csv (GT = Y: sérülékeny, N: nem sérülékeny).
Egy cella akkor jelzett, ha a ZAP legalább két körben (többségi szabály) adott a modul útvonalán
a hibatípushoz tartozó riasztást (CLASSES). Az egyezés típusszintű: XSS-nél az altípust nem nézi.
GT = Y és jelzett: TP; Y és nem jelzett: FN; N és jelzett: FP; N és nem jelzett: TN.

Használat: python3 -I scripts/precision_matrix.py   ->  reports/tables-runs/precision-B-matrix.csv
"""
import csv
import glob
import json
import os
import re

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
LEVELS = ("low", "medium", "high")
# A hibatípushoz tartozó ZAP-szabályok. A mérés riasztásai közül ténylegesen a 40018 (SQLi),
# a 40012 és 40014 (XSS) és a 10202 (CSRF) fordul elő; a többi azonosító nem jelzett.
CLASSES = {"SQLi": {"40018", "40019", "40020", "40021", "40022", "40024", "40027"},
           "XSS": {"40012", "40014", "40016", "40017", "40026"},
           "CSRF": {"10202", "20012"}}
# A ZAP-kontextusból kizárt modulok (zap_level.py EXCLUDE); a 153 esetben nem szerepelnek.
OUT_OF_SCOPE = ("/vulnerabilities/captcha/", "/vulnerabilities/brute/")


def load(path, default=None):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return default


def runs():
    return sorted(int(m.group(1)) for d in glob.glob(f"{BASE}/reports/runs/run*")
                  if (m := re.search(r"/run(\d+)$", d)))


def zap_level(run, lv):
    d = f"{BASE}/reports/runs/run{run}/level-{lv}"
    return {"summary": load(f"{d}/summary.json"), "alerts": load(f"{d}/alerts-raw.json", [])}


def detected(alerts, path, cls):
    return any(a["pluginId"] in CLASSES[cls] and path in a["url"] for a in alerts)


def metrics(tp, fp, fn, tn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    return p, r, fpr, (r - fpr) if r is not None and fpr is not None else None


def fmt(x):
    return "" if x is None else f"{x:.2f}"


def write(name, cols, rows):
    os.makedirs(f"{BASE}/reports/tables-runs", exist_ok=True)
    with open(f"{BASE}/reports/tables-runs/{name}.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(cols)
        w.writerows(rows)


def method_b():
    gt_path = f"{BASE}/reports/precision/gt_modul_tipus.csv"
    if not os.path.exists(gt_path):
        return None
    gt = [r for r in csv.DictReader(open(gt_path, encoding="utf-8"), delimiter=";")
          if r["GT"] in ("Y", "N") and not r["modul"].startswith(OUT_OF_SCOPE)]
    rows = []
    for lv in LEVELS:
        for cls in ("SQLi", "XSS", "CSRF"):
            tp = fp = fn = tn = 0
            cells = [g for g in gt if g["szint"] == lv and g["tipus"] == cls]
            for g in cells:
                det = [detected(z["alerts"], g["modul"], cls) for r in runs()
                       if (z := zap_level(r, lv))["summary"]]
                if not det:
                    continue
                d = sum(det) >= 2 if len(det) >= 2 else det[0]
                if g["GT"] == "Y":
                    tp, fn = tp + d, fn + (not d)
                else:
                    fp, tn = fp + d, tn + (not d)
            if tp + fp + fn + tn:
                p, r, fpr, j = metrics(tp, fp, fn, tn)
                rows.append([lv, cls, tp, fp, fn, tn, fmt(p), fmt(r), fmt(fpr), fmt(j)])
    write("precision-B-matrix", ["Szint", "Típus", "TP", "FP", "FN", "TN", "Precision", "Recall", "FPR", "Youden J"], rows)
    return rows


if __name__ == "__main__":
    print("V. táblázat cellái:", method_b() or "nincs reports/precision/gt_modul_tipus.csv")
