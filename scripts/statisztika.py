#!/usr/bin/env python3
"""A dolgozat számai a nyers mérési adatokból, a dolgozatban leírt szabályokkal.

Ami a dolgozatban szerepel, és itt számolódik (a szabályokat a reports/SZAMITASOK.md írja le):
  4.1  az aktív szkennelés kérésszáma és ideje, a riasztások száma        <- summary.json, alerts-raw.json
  4.2  a 10202-es riasztás példányai szintenként                          <- alerts-raw.json
  III. táblázat  a 15 eset a többségi szabállyal                           <- alerts-raw.json, results.json
  IV. táblázat   pontosság, recall (szigorú, engedékeny, Wilson 95% CI), F1, együttes találati arány
  4.4  Fisher-próbák (pontos, kétoldali) és McNemar-próbák (pontos binomiális)
  V. táblázat    a teljes DVWA (153 eset) összesítései, F1, FPR, véletlenhez mért előny (J)
                                                                          <- tables-runs/precision-B-matrix.csv
  4.5.2  a 40019-es szabály futásideje                                    <- ascan-progress.json
  4.5.3  a 10202-es szabály két küszöbön; a 19 FP forrása; a 30 FN csoportjai
                                                                          <- check-10202.json, precision/fn_okok.csv
  5.3  a 22 határeset és a két besorolási forgatókönyv                    <- precision/GT_ellenorzes_VEGLEGES.xlsx
  VI. táblázat, 4.4, 4.5.4, 5.2, 6.  a szakértő, a saját teszt és a becsült idő; a ZAP gépideje
                                                                          <- yt-ellenorzes.json, burp-meres.json,
                                                                             klm-modell.json, summary.json
  3.5  a Burp-napló kérésszáma; 3.8 a security-süti ellenőrzése           <- burp-history-*.xml, runs/security-suti-ellenorzes.txt
  M1   a vizsgálati profil kereső-listája                                 <- scan-policy-scanners.json

Kimenet: reports/tables-runs/statisztika.csv (kulcs;érték;leírás) és statisztika.md
Használat: python3 -I scripts/statisztika.py
"""
import csv
import glob
import json
import math
import os
import re
import statistics as st
import xml.etree.ElementTree as ET
from decimal import ROUND_HALF_UP, Decimal

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
R = f"{BASE}/reports"
LEVELS = ("low", "medium", "high")
LVL = {"low": "Low", "medium": "Medium", "high": "High"}
# A fő vizsgálat öt modulja: (név a táblázatban, útvonal, hibatípus)
CASES = [("SQL Injection", "/vulnerabilities/sqli/", "SQLi"),
         ("Blind SQL Injection", "/vulnerabilities/sqli_blind/", "SQLi"),
         ("XSS (Reflected)", "/vulnerabilities/xss_r/", "XSS-R"),
         ("XSS (Stored)", "/vulnerabilities/xss_s/", "XSS-S"),
         ("CSRF", "/vulnerabilities/csrf/", "CSRF")]
# A dolgozat 3.6 szabálya: ezek a ZAP-riasztások számítanak találatnak
SQLI = {"40018", "40019", "40020", "40021", "40022", "40027"}
XSS_REFLECTED = {"40012"}
XSS_STORED = {"40014", "40016", "40017"}
CSRF = {"10202"}
REPLAY_MODULE = {"SQL Injection": "SQL Injection", "Blind SQL Injection": "SQL Injection (Blind)",
                 "XSS (Reflected)": "XSS (Reflected)", "XSS (Stored)": "XSS (Stored)", "CSRF": "CSRF"}
OUT = {}      # kulcs -> (érték, leírás)
MD = []       # a statisztika.md sorai


# ------------------------------------------------------------------ formázás (a dolgozat írásmódja)
def rnd(x, d=0):
    q = Decimal(1).scaleb(-d)
    return Decimal(str(x)).quantize(q, rounding=ROUND_HALF_UP)


def hu(x, d=2):
    """Szám a dolgozat írásmódjával: tizedesvessző, ezres tagolás szóközzel."""
    v = rnd(x, d)
    s = f"{v:,.{d}f}" if d else f"{int(v):,}"
    return s.replace(",", " ").replace(".", ",")


def pval(p):
    return hu(p, 3) if p < 0.01 else hu(p, 2)


def put(key, value, desc):
    OUT[key] = (value, desc)


def load(path, default=None):
    try:
        return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return default


def runs():
    return sorted(int(m.group(1)) for d in glob.glob(f"{R}/runs/run*")
                  if (m := re.search(r"/run(\d+)$", d)))


def level_data(run, lv):
    d = f"{R}/runs/run{run}/level-{lv}"
    return {"summary": load(f"{d}/summary.json"), "alerts": load(f"{d}/alerts-raw.json", []),
            "progress": load(f"{d}/ascan-progress.json"), "policy": load(f"{d}/scan-policy-scanners.json", [])}


# ------------------------------------------------------------------ statisztikai segédek
def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return None, None
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return c - h, c + h


def fisher_two_sided(a, b, c, d):
    """Fisher-féle pontos próba, kétoldali: a megfigyeltnél nem valószínűbb táblák összege."""
    r1, r2, c1, n = a + b, c + d, a + c, a + b + c + d

    def prob(x):
        return math.comb(r1, x) * math.comb(r2, c1 - x) / math.comb(n, c1)
    p0 = prob(a)
    lo, hi = max(0, c1 - r2), min(r1, c1)
    return min(1.0, sum(prob(x) for x in range(lo, hi + 1) if prob(x) <= p0 * (1 + 1e-9)))


def mcnemar_exact(b, c):
    """McNemar-próba pontos (binomiális) változata, kétoldali."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def f1(p, r):
    return 2 * p * r / (p + r) if p and r else 0.0


# ------------------------------------------------------------------ 4.1, 4.2, 4.5.2, M1
def zap_runs():
    data = {(r, lv): level_data(r, lv) for r in runs() for lv in LEVELS}
    data = {k: v for k, v in data.items() if v["summary"]}
    req = {lv: st.mean(v["summary"]["ascan_requests"] for (r, l2), v in data.items() if l2 == lv) for lv in LEVELS}
    dur = {lv: st.mean(v["summary"]["durations_s"]["ascan"] for (r, l2), v in data.items() if l2 == lv) for lv in LEVELS}
    alerts = [len(v["alerts"]) for v in data.values()]
    put("4.1_keres", f"{hu(min(req.values()), 0)}–{hu(max(req.values()), 0)}",
        "aktív szkennelés kérésszáma, a szintenkénti átlagok legkisebbike és legnagyobbika (summary.json ascan_requests)")
    for lv in LEVELS:
        put(f"4.1_ido_{lv}", hu(dur[lv], 0), f"aktív szkennelés ideje, {LVL[lv]}, a körök átlaga, mp (summary.json durations_s.ascan)")
    put("4.1_riasztas", f"{min(alerts)}–{max(alerts)}", "riasztások száma szintenként és körönként (alerts-raw.json elemszáma)")
    n10202 = {}
    for lv in LEVELS:
        cnt = sorted({sum(a["pluginId"] == "10202" for a in v["alerts"]) for (r, l2), v in data.items() if l2 == lv})
        n10202[lv] = cnt
        put(f"4.2_10202_{lv}", "–".join(map(str, cnt)), f"a 10202-es riasztás példányai, {LVL[lv]} (minden körben)")
    t40019 = {}
    for lv in ("medium", "high"):
        ts = []
        for (r, l2), v in data.items():
            if l2 != lv or not v["progress"]:
                continue
            for p in v["progress"]["scanProgress"][1]["HostProcess"]:
                if p["Plugin"][1] == "40019":
                    ts.append(int(p["Plugin"][4]) / 1000)
        t40019[lv] = st.mean(ts)
    put("4.5.2_40019_medium", hu(t40019["medium"], 0), "a 40019-es szabály futásideje Medium szinten, a körök átlaga, mp (ascan-progress.json)")
    put("4.5.2_40019_high", hu(t40019["high"], 1), "a 40019-es szabály futásideje High szinten, a körök átlaga, mp (ascan-progress.json)")
    pol = {(len(v["policy"]), tuple(sorted(x["id"] for x in v["policy"] if str(x.get("enabled")).lower() != "true")))
           for v in data.values()}
    (npol, off), = pol
    put("M1_keresok", str(npol), "a vizsgálati profil keresőinek száma (scan-policy-scanners.json, minden futásban azonos)")
    put("M1_kikapcsolt", ", ".join(off), "a kikapcsolt kereső(k) azonosítója")
    put("M1_szal", str({v["summary"]["ascan_threads_per_host"] for v in data.values()}.pop()),
        "aktív szkennelés szál/host (summary.json)")
    # ZAP gépidő: spider + AJAX spider + aktív szkennelés
    wall = {lv: [sum(v["summary"]["durations_s"].values()) for (r, l2), v in data.items() if l2 == lv] for lv in LEVELS}
    exact = {lv: st.mean(wall[lv]) for lv in LEVELS}
    # a 10. ábra értéke: körönként percre váltva és a Python round() függvényével 0,1 percre kerekítve
    # (5,25 -> 5,2), majd a körök átlaga visszaváltva másodpercre
    fig = {lv: float(rnd(st.mean(round(w / 60, 1) for w in wall[lv]) * 60, 0)) for lv in LEVELS}
    for lv in LEVELS:
        put(f"zap_gepido_{lv}", hu(exact[lv], 1), f"ZAP gépidő, {LVL[lv]}, a körök átlaga, mp (spider + AJAX spider + aktív szkennelés)")
        put(f"abra10_zap_{lv}", hu(fig[lv], 0), f"a 10. ábra ZAP-értéke, {LVL[lv]}: körönként 0,1 percre kerekítve, átlagolva, mp")
    put("4.4_zap_perc", f"{hu(min(exact.values()) / 60, 1)}–{hu(max(exact.values()) / 60, 1)}",
        "a ZAP egy szintet ennyi perc alatt nézett át (pontos átlagokból)")
    put("7.1_zap_perc", f"{hu(min(exact.values()) / 60, 0)}–{hu(max(exact.values()) / 60, 0)}", "ugyanez egész percre")
    put("5.2_zap_osszes_perc", hu(sum(exact.values()) / 60, 0), "a három szint ZAP-gépideje összesen, perc")
    MD.append("## 4.1, 4.2, 4.5.2 és M1 – a ZAP-futások\n")
    MD.append("| Szint | Kérés (átlag) | Aktív szkennelés (mp) | Gépidő (mp, pontos) | 10. ábra (mp) | 10202 példány | 40019 (mp) |")
    MD.append("|---|---|---|---|---|---|---|")
    for lv in LEVELS:
        MD.append(f"| {LVL[lv]} | {hu(req[lv], 0)} | {hu(dur[lv], 0)} | {hu(exact[lv], 1)} | {hu(fig[lv], 0)} | "
                  f"{'–'.join(map(str, n10202[lv]))} | {OUT['4.5.2_40019_' + lv][0] if lv in t40019 else '–'} |")
    MD.append(f"\nRiasztások szintenként és körönként: {min(alerts)}–{max(alerts)}. Vizsgálati profil: {npol} kereső, "
              f"kikapcsolva: {', '.join(off)}.\n")
    return exact


# ------------------------------------------------------------------ III., IV. táblázat és próbák
def main_study():
    rr = runs()
    rows, res = [], {}
    for name, path, kind in CASES:
        for lv in LEVELS:
            tp = part = 0
            for r in rr:
                al = [a for a in level_data(r, lv)["alerts"] if path in a["url"]]
                ids = {a["pluginId"] for a in al}
                if kind == "SQLi":
                    hit, half = bool(ids & SQLI), False
                elif kind == "XSS-R":
                    hit, half = bool(ids & XSS_REFLECTED), False
                elif kind == "XSS-S":
                    hit, half = bool(ids & XSS_STORED), bool(ids & XSS_REFLECTED)
                else:
                    hit, half = bool(ids & CSRF), False
                tp += hit
                part += (half and not hit)
            n = len(rr)
            if tp * 2 > n:
                verdict = "TP"
            elif (tp + part) * 2 > n:
                verdict = "részleges"
            else:
                verdict = "FN"
            if tp and part:
                txt = f"részleges ({part}/{n}), TP ({tp}/{n})"
            elif verdict == "részleges":
                txt = f"részleges ({part}/{n})"
            else:
                txt = f"{verdict} ({tp}/{n})"
            # szkriptes ismétlés: siker a körök többségében
            ok = 0
            for r in rr:
                f = f"{R}/runs/run{r}/{'manual-blind' if kind == 'SQLi' and 'Blind' in name else 'manual'}/results.json"
                ok += any(x["level"] == lv and x["module"] == REPLAY_MODULE[name] and x["success"] for x in load(f, []))
            res[(name, lv)] = (verdict, ok * 2 > n)
            rows.append((name, lv, txt, f"{ok}/{n}"))
            put(f"III_{name}_{lv}", txt, f"III. táblázat: {name}, {LVL[lv]}")
    MD.append("## III. táblázat – a ZAP eredménye a 15 esetben (3 kör, többségi szabály)\n")
    MD.append("| Modul | Low | Medium | High | Szkriptes ismétlés (L/M/H) |")
    MD.append("|---|---|---|---|---|")
    for name, _, _ in CASES:
        cells = [t for (n_, lv, t, _) in rows if n_ == name]
        rep = ", ".join(o for (n_, lv, _, o) in rows if n_ == name)
        MD.append(f"| {name} | " + " | ".join(cells) + f" | {rep} |")

    def stats(keys):
        strict = sum(res[k][0] == "TP" for k in keys)
        lenient = sum(res[k][0] in ("TP", "részleges") for k in keys)
        manual = sum(res[k][1] for k in keys)
        both = sum(res[k][0] == "TP" or res[k][1] for k in keys)
        n = len(keys)
        prec = 1.0 if strict else None   # a 15 eset mind tényleges hiba, így FP nincs
        lo, hi = wilson(strict, n)
        return dict(n=n, strict=strict, lenient=lenient, manual=manual, both=both, prec=prec,
                    r=strict / n, rl=lenient / n, lo=lo, hi=hi, f1=f1(prec or 0, strict / n))
    MD.append("\n## IV. táblázat – a fő vizsgálat mérőszámai\n")
    MD.append("| Szint | ZAP pontosság | Recall szigorú (95% CI) | Recall engedékeny | F1 (szigorú) | Manuális | Együttes |")
    MD.append("|---|---|---|---|---|---|---|")
    groups = [(LVL[lv], [(n, lv) for n, _, _ in CASES]) for lv in LEVELS] + [("Összesen", list(res))]
    for label, keys in groups:
        s = stats(keys)
        key = label.lower() if label != "Összesen" else "ossz"
        put(f"IV_pontossag_{key}", hu(s["prec"]), f"IV. táblázat: ZAP pontosság, {label}")
        put(f"IV_recall_{key}", hu(s["r"]), f"IV. táblázat: ZAP recall szigorúan, {label} ({s['strict']}/{s['n']})")
        put(f"IV_ci_{key}", f"{hu(s['lo'])}–{hu(s['hi'])}", f"IV. táblázat: Wilson 95% CI, {label}")
        put(f"IV_recall_eng_{key}", hu(s["rl"]), f"IV. táblázat: ZAP recall engedékenyen, {label} ({s['lenient']}/{s['n']})")
        put(f"IV_f1_{key}", hu(s["f1"]), f"IV. táblázat: F1 (szigorú), {label}")
        put(f"IV_manualis_{key}", hu(s["manual"] / s["n"]), f"IV. táblázat: manuális igazolás, {label}")
        put(f"IV_egyuttes_{key}", hu(s["both"] / s["n"]), f"IV. táblázat: együttes találati arány, {label}")
        MD.append(f"| {label} | {hu(s['prec'])} | {hu(s['r'])} ({hu(s['lo'])}–{hu(s['hi'])}) | {hu(s['rl'])} | "
                  f"{hu(s['f1'])} | {hu(s['manual'] / s['n'])} | {hu(s['both'] / s['n'])} |")
    tot = stats(list(res))
    put("ZAP_talalt_15", f"{tot['strict']}/15", "a ZAP által (szigorúan) megtalált esetek száma a 15-ből")

    # Próbák
    xs = [(n, lv) for n, _, k in CASES if k != "CSRF" for lv in LEVELS]
    cs = [("CSRF", lv) for lv in LEVELS]
    k_s = sum(res[k][0] == "TP" for k in xs)
    k_l = sum(res[k][0] in ("TP", "részleges") for k in xs)
    k_c = sum(res[k][0] == "TP" for k in cs)
    h1s = fisher_two_sided(k_s, len(xs) - k_s, k_c, len(cs) - k_c)
    h1l = fisher_two_sided(k_l, len(xs) - k_l, k_c, len(cs) - k_c)
    med = sum(res[(n, "medium")][0] == "TP" for n, _, _ in CASES)
    high = sum(res[(n, "high")][0] == "TP" for n, _, _ in CASES)
    h2 = fisher_two_sided(med, 5 - med, high, 5 - high)
    sq = [n for n, _, k in CASES if k == "SQLi"]
    lm = sum(res[(n, lv)][0] == "TP" for n in sq for lv in ("low", "medium"))
    hh = sum(res[(n, "high")][0] == "TP" for n in sq)
    h4 = fisher_two_sided(lm, 2 * len(sq) - lm, hh, len(sq) - hh)

    def mc(keys):
        b = sum(res[k][1] and res[k][0] != "TP" for k in keys)
        c = sum(res[k][0] == "TP" and not res[k][1] for k in keys)
        return mcnemar_exact(b, c), b
    mca, ba = mc(list(res))
    put("H1_xss_sqli", f"{k_s}/{len(xs)}", "H1: XSS és SQLi, szigorúan talált esetek")
    put("H1_xss_sqli_eng", f"{k_l}/{len(xs)}", "H1: XSS és SQLi, engedékenyen")
    put("H1_csrf", f"{k_c}/{len(cs)}", "H1: CSRF")
    put("p_H1_szigoru", pval(h1s), f"Fisher, kétoldali: {k_s}/{len(xs)} vs {k_c}/{len(cs)}")
    put("p_H1_engedekeny", pval(h1l), f"Fisher, kétoldali: {k_l}/{len(xs)} vs {k_c}/{len(cs)}")
    put("p_H2", pval(h2), f"Fisher, kétoldali: Medium {med}/5 vs High {high}/5")
    put("p_H4", pval(h4), f"Fisher, kétoldali: SQLi-modulok Low+Medium {lm}/{2 * len(sq)} vs High {hh}/{len(sq)}")
    put("p_McNemar_15", pval(mca), f"McNemar, pontos binomiális: {ba} eset csak a manuális vizsgálattal")
    put("ZAP_kihagyott", str(ba), "a ZAP által kihagyott, manuálisan igazolt esetek száma")
    MD.append("\n## 4.4 – próbák\n")
    MD.append(f"- H1, Fisher (kétoldali): XSS+SQLi {k_s}/{len(xs)} vs CSRF {k_c}/{len(cs)} → p = {pval(h1s)}; "
              f"engedékenyen {k_l}/{len(xs)} → p = {pval(h1l)}")
    MD.append(f"- H2, Fisher: Medium {med}/5 vs High {high}/5 → p = {pval(h2)}")
    MD.append(f"- H4, Fisher: SQLi-modulok Low+Medium {lm}/{2 * len(sq)} vs High {hh}/{len(sq)} → p = {pval(h4)}")
    MD.append(f"- H3, McNemar (pontos): a 15 esetben {ba} eset csak manuálisan → p = {pval(mca)}")
    for lv in LEVELS:
        p, b = mc([(n, lv) for n, _, _ in CASES])
        put(f"p_McNemar_{lv}", pval(p), f"McNemar, {LVL[lv]}: {b} eset csak manuálisan")
        MD.append(f"  - {LVL[lv]}: {b} eset → p = {pval(p)}")
    return res


# ------------------------------------------------------------------ V. táblázat
def full_dvwa():
    cells = list(csv.DictReader(open(f"{R}/tables-runs/precision-B-matrix.csv", encoding="utf-8-sig"), delimiter=";"))
    MD.append("\n## V. táblázat – a ZAP a teljes DVWA-n (153 eset, többségi szabály, típusszintű egyeztetés)\n")
    MD.append("| Sor | TP | FP | FN | TN | Pontosság | Recall | F1 | FPR | J |")
    MD.append("|---|---|---|---|---|---|---|---|---|---|")
    groups = [(t, [c for c in cells if c["Típus"] == t]) for t in ("SQLi", "XSS", "CSRF")] + \
             [(LVL[lv], [c for c in cells if c["Szint"] == lv]) for lv in LEVELS] + [("Összesen", cells)]
    for label, cs in groups:
        tp, fp, fn, tn = (sum(int(c[k]) for c in cs) for k in ("TP", "FP", "FN", "TN"))
        p = tp / (tp + fp) if tp + fp else None
        r = tp / (tp + fn)
        fpr = fp / (fp + tn)
        key = {"Összesen": "ossz"}.get(label, label.lower())
        put(f"V_{key}_cellak", f"{tp}/{fp}/{fn}/{tn}", f"V. táblázat: {label}, TP/FP/FN/TN")
        put(f"V_{key}_pontossag", hu(p) if p is not None else "–", f"V. táblázat: {label}, pontosság")
        put(f"V_{key}_recall", hu(r), f"V. táblázat: {label}, recall")
        put(f"V_{key}_f1", hu(f1(p or 0, r)), f"V. táblázat: {label}, F1")
        put(f"V_{key}_fpr", hu(fpr), f"V. táblázat: {label}, FPR")
        put(f"J_{key}", hu(r - fpr), f"véletlenhez mért előny (Youden J), {label}")
        MD.append(f"| {label} | {tp} | {fp} | {fn} | {tn} | {hu(p) if p is not None else '–'} | {hu(r)} | "
                  f"{hu(f1(p or 0, r))} | {hu(fpr)} | {hu(r - fpr)} |")


# ------------------------------------------------------------------ 4.5.3 és 5.3 (viszonyítási alap)
def ground_truth():
    from openpyxl import load_workbook
    ws = load_workbook(f"{R}/precision/GT_ellenorzes_VEGLEGES.xlsx", data_only=True)["Ellenorzes"]
    hdr = [c.value for c in ws[1]]
    rows = [dict(zip(hdr, [c.value for c in r])) for r in ws.iter_rows(min_row=2) if r[1].value]
    cls = "Osztály a végleges GT szerint"
    gt = list(csv.DictReader(open(f"{R}/precision/gt_modul_tipus.csv", encoding="utf-8"), delimiter=";"))
    put("GT_esetek", str(len(gt)), "a teljes DVWA esetei (17 modul × 3 hibatípus × 3 szint)")
    put("GT_Y", str(sum(g["GT"] == "Y" for g in gt)), "sérülékeny esetek (GT = Y)")
    put("GT_N", str(sum(g["GT"] == "N" for g in gt)), "nem sérülékeny esetek (GT = N)")
    put("GT_elfogadott", str(sum(r["DÖNTÉSED"] == "Elfogadom" for r in rows)), "a munkafüzetben elfogadott javaslatok")
    put("GT_modositott", str(sum(r["DÖNTÉSED"] == "Módosítom" for r in rows)), "a munkafüzetben módosított javaslatok")
    # 22 határeset és a két forgatókönyv
    base = {k: sum(r[cls] == k for r in rows) for k in ("TP", "FP", "FN", "TN")}
    bd = [r for r in rows if str(r.get("Javasolt döntés indoka") or "").startswith("Határeset")]
    b = {k: sum(r[cls] == k for r in bd) for k in ("TP", "FP", "FN", "TN")}
    allv = dict(TP=base["TP"] + b["FP"], FP=base["FP"] - b["FP"], FN=base["FN"] + b["TN"], TN=base["TN"] - b["TN"])
    none = dict(TP=base["TP"] - b["TP"], FP=base["FP"] + b["TP"], FN=base["FN"] - b["FN"], TN=base["TN"] + b["FN"])

    def pr(x):
        return x["TP"] / (x["TP"] + x["FP"]), x["TP"] / (x["TP"] + x["FN"])
    pa, ra = pr(allv)
    pn, rn = pr(none)
    put("5.3_hatareset", str(len(bd)), f"határesetek (a „Javasolt döntés indoka” Határeset-tel kezdődik): "
        f"FP {b['FP']}, TN {b['TN']}, FN {b['FN']}")
    put("5.3_pontossag", f"{hu(min(pa, pn))}–{hu(max(pa, pn))}", f"pontosság, ha mind sérülékeny ({hu(pa)}) vagy egyik sem ({hu(pn)})")
    put("5.3_recall", f"{hu(min(ra, rn))}–{hu(max(ra, rn))}", f"recall, ha mind sérülékeny ({hu(ra)}) vagy egyik sem ({hu(rn)})")
    # 19 FP forrása és a 30 FN csoportjai
    fp = [r for r in rows if r[cls] == "FP"]
    put("4.5.3_FP", str(len(fp)), "téves riasztások a teljes DVWA-n")
    put("4.5.3_FP_csrf", str(sum(r["Típus"] == "CSRF" for r in fp)), "ebből CSRF-típusú (a 10202-es szabály jelzése)")
    fn_rows = {(r["Modul"], r["Típus"], r["Szint"].lower()) for r in rows if r[cls] == "FN"}
    okok = list(csv.DictReader(open(f"{R}/precision/fn_okok.csv", encoding="utf-8"), delimiter=";"))
    keys = {(o["modul"].replace("/vulnerabilities/", "").strip("/"), o["tipus"], o["szint"]) for o in okok}
    if keys != fn_rows:
        raise SystemExit(f"az fn_okok.csv nem egyezik a munkafüzet FN-celláival: {sorted(keys ^ fn_rows)}")
    put("4.5.3_FN", str(len(okok)), "kihagyások (FN) a teljes DVWA-n")
    for grp in ("beállítás", "máshol jelent meg", "mérlegelést igényelt", "szokatlan bemenet"):
        put(f"4.5.3_FN_{grp}", str(sum(o["csoport"] == grp for o in okok)), f"FN-csoport: {grp} (precision/fn_okok.csv)")
    MD.append("\n## 4.5.3 és 5.3 – viszonyítási alap\n")
    MD.append(f"- {len(gt)} eset: Y {OUT['GT_Y'][0]}, N {OUT['GT_N'][0]}; a munkafüzetben {OUT['GT_elfogadott'][0]} elfogadott, "
              f"{OUT['GT_modositott'][0]} módosított javaslat")
    MD.append(f"- {len(fp)} téves riasztás, ebből {OUT['4.5.3_FP_csrf'][0]} CSRF-típusú (10202)")
    MD.append(f"- {len(okok)} kihagyás: " + ", ".join(f"{g} {OUT['4.5.3_FN_' + g][0]}" for g in
              ("beállítás", "máshol jelent meg", "mérlegelést igényelt", "szokatlan bemenet")))
    MD.append(f"- {len(bd)} határeset (FP {b['FP']}, TN {b['TN']}, FN {b['FN']}): ha mind sérülékeny, "
              f"TP/FP/FN/TN = {allv['TP']}/{allv['FP']}/{allv['FN']}/{allv['TN']} (pontosság {hu(pa)}, recall {hu(ra)}); "
              f"ha egyik sem, {none['TP']}/{none['FP']}/{none['FN']}/{none['TN']} (pontosság {hu(pn)}, recall {hu(rn)})")
    # a 10202-es szabály két küszöbön
    chk = load(f"{R}/runs/check-10202.json", [])
    MD.append("\n## 4.5.3 – a 10202-es szabály két küszöbön (check-10202.json)\n")
    MD.append("| Szint | DEFAULT | LOW | user_token az űrlapban |")
    MD.append("|---|---|---|---|")
    for lv in LEVELS:
        cnt = {t: (sum(x["alerted"] for x in chk if x["level"] == lv and x["threshold"] == t),
                   sum(1 for x in chk if x["level"] == lv and x["threshold"] == t)) for t in ("DEFAULT", "LOW")}
        tok = {x["form_has_user_token"] for x in chk if x["level"] == lv}
        for t in ("DEFAULT", "LOW"):
            put(f"4.5.3_10202_{t}_{lv}", f"{cnt[t][0]}/{cnt[t][1]}", f"a 10202-es szabály jelzett, küszöb {t}, {LVL[lv]}")
        MD.append(f"| {LVL[lv]} | {cnt['DEFAULT'][0]}/{cnt['DEFAULT'][1]} | {cnt['LOW'][0]}/{cnt['LOW'][1]} | "
                  f"{'igen' if True in tok else 'nem'} |")


# ------------------------------------------------------------------ VI. táblázat és időarányok
def times(zap_exact):
    yt = load(f"{R}/bizonyitek/yt-referencia/yt-ellenorzes.json")
    point = {"SQL Injection": "SQL Injection", "Blind SQL Injection": "SQL Injection (Blind)",
             "XSS (Reflected)": "Reflektált XSS", "XSS (Stored)": "Tárolt XSS", "CSRF": "CSRF"}
    chap = {"low": "Low", "medium": "Med", "high": "High"}
    exp = {}
    for v in yt["videok"].values():
        for name, p in point.items():
            if v["pont"] == p:
                for lv in LEVELS:
                    exp[(name, lv)] = v["fejezetek"][chap[lv]]["hossz_mp"]
    burp = {(x["modul"], x["szint"]): x for x in load(f"{R}/runs/emberi-ido/burp-meres.json", [])}
    klm = {(x["modul"], x["szint"]): x["klm_s"] for x in load(f"{R}/runs/emberi-ido/klm-modell.json")["burp"]}
    bmod = {"SQL Injection": "SQL Injection", "Blind SQL Injection": "SQL Injection (Blind)",
            "XSS (Reflected)": "XSS (Reflected)", "XSS (Stored)": "XSS (Stored)", "CSRF": "CSRF"}
    MD.append("\n## VI. táblázat – a manuális kihasználás ideje (mp)\n")
    MD.append("| Modul | Szint | Szakértő | Saját teszt | Becsült idő (KLM) |")
    MD.append("|---|---|---|---|---|")
    own_lo = own_hi = exp7 = 0
    for name, _, _ in CASES:
        for lv in LEVELS:
            b = burp.get((bmod[name], lv), {})
            ex = b.get("aktiv_kizarolagos_s")
            own = "–" if not ex else (f"{ex['5p']:.0f}" if ex["5p"] == ex["10p"] else f"{ex['5p']:.0f}–{ex['10p']:.0f}")
            if ex:
                own_lo += ex["5p"]
                own_hi += ex["10p"]
                exp7 += exp[(name, lv)]
            k = klm[(bmod[name], lv)]
            put(f"VI_{name}_{lv}", f"{exp[(name, lv)]} | {own} | {hu(k, 1)}", f"VI. táblázat: {name}, {LVL[lv]} (szakértő | saját | becsült)")
            MD.append(f"| {name} | {LVL[lv]} | {exp[(name, lv)]} | {own} | {hu(k, 1)} |")
    sums = {lv: sum(exp[(n, lv)] for n, _, _ in CASES) for lv in LEVELS}
    ksum = {lv: sum(float(hu(klm[(bmod[n], lv)], 1).replace(",", ".")) for n, _, _ in CASES) for lv in LEVELS}
    put("VI_szakerto_osszesen", " / ".join(str(sums[lv]) for lv in LEVELS), "VI. táblázat: a szakértő ideje szintenként összesen, mp")
    put("abra10_klm", " / ".join(hu(ksum[lv], 1) for lv in LEVELS), "a 10. ábra becsült ideje szintenként (a VI. táblázat értékeinek összege), mp")
    MD.append(f"| Összesen (L / M / H) | | {' / '.join(str(sums[lv]) for lv in LEVELS)} | | |")
    # 4.5.4
    put("4.5.4_szakerto_perc", f"{hu(min(sums.values()) / 60, 0)}–{hu(max(sums.values()) / 60, 0)}", "a szakértő ideje szintenként, perc")
    put("4.5.4_sajat_perc", f"{hu(own_lo / 60, 0)}–{hu(own_hi / 60, 0)}", "a saját teszt ideje a hét mért esetben, perc (5 és 10 perces szünethatár)")
    put("4.5.4_arany", f"{hu(own_lo / exp7, 1)}–{hu(own_hi / exp7, 1)}", "a saját teszt ideje a szakértőéhez képest ugyanabban a hét esetben")
    sq = burp[("SQL Injection", "medium")]["aktiv_kizarolagos_s"]
    cs = burp[("CSRF", "medium")]["aktiv_kizarolagos_s"]
    put("4.5.4_sqli_medium_perc", f"{hu(sq['5p'] / 60, 0)}–{hu(sq['10p'] / 60, 0)}", "SQLi Medium saját teszt, perc")
    put("4.5.4_csrf_medium_perc", f"{hu(cs['5p'] / 60, 0)}–{hu(cs['10p'] / 60, 0)}", "CSRF Medium saját teszt, perc")
    put("4.5.4_probalkozas", f"{burp[('SQL Injection', 'medium')]['probalkozas_db']} / {burp[('CSRF', 'medium')]['probalkozas_db']}",
        "próbálkozások száma: SQLi Medium / CSRF Medium (burp-meres.json probalkozas_db)")
    # szkriptes ismétlés ideje körönként (a 12 eset, Blind SQLi nélkül)
    spans = []
    for r in runs():
        ts = re.findall(r"^(\S+Z) ", open(f"{R}/runs/run{r}/manual/run.log", encoding="utf-8").read(), re.M)
        if ts:
            t0, t1 = (datetime_utc(ts[0]), datetime_utc(ts[-1]))
            spans.append((t1 - t0).total_seconds())
    put("4.5.4_ismetles_perc", hu(st.mean(spans) / 60, 0), f"a szkriptes ismétlés egy köre (12 eset), perc ({', '.join(hu(s, 0) for s in spans)} mp)")
    # 4.4: a ZAP-kör emberi kezelése (KLM)
    z = load(f"{R}/runs/emberi-ido/klm-modell.json")["zap"]
    once = sum(x["klm_s"] for x in z if not x["szintenkent"])
    per = sum(x["klm_s"] for x in z if x["szintenkent"])
    put("4.4_klm_kor_perc", hu((once + 3 * per) / 60, 1), f"egy kör (három szint) ZAP-kezelése a KLM szerint, perc ({hu(once + 3 * per, 1)} mp)")
    # 5.2 és 6.
    total_exp = sum(sums.values())
    put("5.2_szakerto_perc", hu(total_exp / 60, 0), "a szakértő ideje a 15 esetre, perc")
    put("5.2_zap_ora", hu(7 / (sum(zap_exact.values()) / 3600), 0), "a ZAP óránként megtalált hibái (7 találat / gépidő)")
    put("5.2_szakerto_ora", hu(15 / (total_exp / 3600), 0), "a szakértő óránként kihasznált hibái (15 eset / idő)")
    return exp


def kihagyott_szakertoi_ido(res, exp):
    missed = [k for k, (v, man) in res.items() if v != "TP"]
    s = sum(exp[k] for k in missed)
    put("6_kihagyott_perc", hu(s / 60, 0), f"a ZAP által kihagyott {len(missed)} eset szakértői ideje, perc ({s} mp)")


def datetime_utc(s):
    import datetime
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


# ------------------------------------------------------------------ 3.5 és 3.8
def evidence():
    root = ET.parse(f"{R}/bizonyitek/burp-history-20261122.xml").getroot()
    put("3.5_burp_keres", str(len(root.findall("item"))), "a Burp-napló kéréseinek száma")
    put("3.2_burp_verzio", root.get("burpVersion"), "a Burp Suite verziója a napló fejlécéből")
    line = next((x for x in open(f"{R}/runs/security-suti-ellenorzes.txt", encoding="utf-8")
                 if "SZENNYEZETT" in x), "")
    m = re.search(r"célmodulon\s+(\d+)", line)
    put("3.8_szennyezett", m.group(1) if m else "–", "a kizárt Medium futás célmodulokra menő security=low kérései (check_security_cookie.sh)")


def main():
    os.makedirs(f"{R}/tables-runs", exist_ok=True)
    zap_exact = zap_runs()
    res = main_study()
    full_dvwa()
    ground_truth()
    exp = times(zap_exact)
    kihagyott_szakertoi_ido(res, exp)
    evidence()
    with open(f"{R}/tables-runs/statisztika.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter=";", lineterminator="\n")
        w.writerow(["kulcs", "érték", "leírás"])
        for k, (v, d) in OUT.items():
            w.writerow([k, v, d])
    head = ["# A dolgozat számai a nyers mérési adatokból", "",
            "Készítette: `scripts/statisztika.py`. A számolási szabályokat a `reports/SZAMITASOK.md` írja le.", ""]
    open(f"{R}/tables-runs/statisztika.md", "w", encoding="utf-8").write("\n".join(head + MD) + "\n")
    print(f"kész: {len(OUT)} érték -> reports/tables-runs/statisztika.csv, statisztika.md")


if __name__ == "__main__":
    main()
