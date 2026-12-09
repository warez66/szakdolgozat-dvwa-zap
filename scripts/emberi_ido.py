#!/usr/bin/env python3
"""Emberi idő a kézi (Burp) teszthez és a ZAP kezeléséhez – két, egymástól elkülönített forrásból.

2026-11-27, a hallgató döntése: stopperes mérésre nincs idő; az emberi időt a meglévő, időbélyeges
bizonyítékokból kell számolni, ahol pedig nincs ilyen, modellel becsülni (lásd reports/MODSZERTAN.md).

1) MÉRT (bizonyítékból számolt): a hallgató saját kézi tesztje Burp Suite 2026.4.2-vel
   (reports/bizonyitek/burp-history-20261122.xml, 2026-11-22 00:13–04:37 CET) és a hozzá készült
   képernyőképek fájlideje (reports/bizonyitek/screenshots/dvwa-burp/, 2026-11-21/22).
   Pontonként (modul × szint):
     kezdet  = az első kérés az adott modulra az adott szinten (security süti),
     siker   = az első kérés, amelynek válasza igazolja a sikeres támadást (szabályok: SUCCESS),
     eltelt  = siker − kezdet (felső becslés: szüneteket, más modulon végzett munkát is tartalmaz),
     aktív   = a [kezdet, siker] ablakban az egymást követő események közti idők összege, ha a köz
               ≤ IDLE_S és a későbbi esemény a ponthoz tartozik (a pontok ablakai átfedhetnek, így egy köz
               több pontnál is számíthat; tájékoztató érték).
     aktív, kizárólagos (a dolgozat VI. táblázata ezt közli) = minden köz legfeljebb EGY ponthoz számít:
               ahhoz, amelyik modulon a következő kérés van (modulon kívüli kérésnél az utoljára használt
               ponthoz); szünetküszöb 5 perc (alsó becslés) és 10 perc (felső becslés) -> sáv.
   Egy kör (n = 1), felfedező/tanuló munkamenet: a pontok sorrendje és a korábbi tapasztalat számít.
2) MODELLEZETT (nem mért!): Keystroke-Level Model (Card, Moran & Newell, 1980; 1983), szakértő, aki
   ismeri a megoldást: csak a végrehajtás ideje, gondolkodás/felfedezés nélkül -> alsó becslés.
   A lépések a szkriptelt visszajátszás (scripts/manual_tests.py) technikáiból és payloadjaiból.

Kimenet: reports/runs/emberi-ido/{burp-meres.json, klm-modell.json}
Használat: python3 -I scripts/emberi_ido.py
"""
import base64
import csv
import json
import os
import re
import urllib.parse as U
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
EV = f"{BASE}/reports/bizonyitek"
OUT = f"{BASE}/reports/runs/emberi-ido"
IDLE_S = 600            # 10 perc fölötti köz = szünet (az aktív időbe nem számít)
MODS = {"sqli": "SQL Injection", "sqli_blind": "SQL Injection (Blind)", "xss_r": "XSS (Reflected)",
        "xss_s": "XSS (Stored)", "csrf": "CSRF"}
FOLDER = {("sqli", "low"): "sqli-low", ("sqli", "medium"): "sqli-med", ("xss_r", "low"): "xss-reflected-low",
          ("xss_r", "medium"): "xss-reflected-med", ("xss_s", "low"): "xss-stored-low",
          ("xss_s", "medium"): "xss-stored-med", ("csrf", "low"): "csrf-low", ("csrf", "medium"): "csrf-medium"}


# ------------------------------------------------------------------ 1) Burp-napló
def burp_events():
    root = ET.parse(f"{EV}/burp-history-20261122.xml").getroot()
    ev = []
    for it in root.findall("item"):
        t = datetime.strptime(it.findtext("time").replace(" CET", ""), "%a %b %d %H:%M:%S %Y")

        def dec(tag):
            e = it.find(tag)
            raw = e.text or ""
            return base64.b64decode(raw).decode("latin-1") if e.get("base64") == "true" else raw
        req, resp = dec("request"), dec("response")
        path = it.findtext("path")
        m = re.search(r"/vulnerabilities/(sqli_blind|sqli|xss_r|xss_s|csrf)/", path)
        src = re.search(r"view_(?:source|help)\.php\?id=(\w+)", path)
        body = req.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in req else ""
        params = dict(U.parse_qsl((path.split("?", 1)[1] if "?" in path else "") + "&" + body))
        sec = re.search(r"security=(\w+)", req)
        ref = re.search(r"\r\nReferer: ([^\r]*)", req)
        mod = m.group(1) if m else (src.group(1) if src and src.group(1) in MODS else None)
        # a CSRF-lánc a tárolt XSS-modulon keresztül épül (a payload a csrf végpontra mutat)
        if mod == "xss_s" and "csrf" in (params.get("mtxMessage", "") + params.get("txtName", "")):
            mod = "csrf"
        ev.append({"t": t, "kind": "burp", "mod": mod, "level": sec.group(1) if sec else None,
                   "on_module": bool(m), "path": path, "params": params, "resp": resp,
                   "referer": ref.group(1) if ref else ""})
    return sorted(ev, key=lambda e: e["t"])


def success(e, mod):
    """Igaz, ha a kérés válasza igazolja a sikeres támadást az adott modulon."""
    p, r = e["params"], e["resp"]
    if mod == "sqli":
        return "/vulnerabilities/sqli/" in e["path"] and re.search(r"union|\bor\b", p.get("id", ""), re.I) \
            and r.count("Surname") > 1
    if mod == "xss_r":
        v = p.get("name", "")
        return "/xss_r/" in e["path"] and re.search(r"<script|onerror|onload", v, re.I) and v in r
    if mod == "xss_s":
        return "/xss_s/" in e["path"] and any(
            re.search(r"<script|onerror|onload", p.get(k, ""), re.I) and p.get(k, "") in r
            for k in ("txtName", "mtxMessage"))
    if mod == "csrf":
        # hamisított jelszócsere: "Password Changed", és a kérés NEM a CSRF-oldal saját űrlapjáról jön
        return "/vulnerabilities/csrf/" in e["path"] and "Password Changed" in r \
            and "/vulnerabilities/csrf/" not in e["referer"]
    return False


def screenshots_nov():
    rows = list(csv.DictReader(open(f"{EV}/index.csv", encoding="utf-8"), delimiter=";"))
    out = []
    for r in rows:
        if not r["fajl"].startswith("screenshots/dvwa-burp/"):
            continue
        t = datetime.strptime(r["mtime_helyi (CET)"], "%Y-%m-%d %H:%M:%S")
        if t.strftime("%Y-%m") != "2026-11":
            continue
        out.append({"t": t, "kind": "kép", "folder": r["fajl"].split("/")[2], "file": r["fajl"]})
    return out


def exclusive_gaps(ev, thr):
    """Kizárólagos hozzárendelés: minden köz (<= thr) csak egy ponthoz számít."""
    acc, cur = {}, None
    for a, b in zip(ev, ev[1:]):
        if b["mod"] and b["level"]:
            cur = (b["mod"], b["level"])
        gap = (b["t"] - a["t"]).total_seconds()
        if cur and gap <= thr:
            acc.setdefault(cur, []).append((b["t"], gap))
    return acc


def burp_points():
    ev = burp_events()
    shots = screenshots_nov()
    ex = {"5p": exclusive_gaps(ev, 300), "10p": exclusive_gaps(ev, 600)}
    res = []
    for mod in MODS:
        for lv in ("low", "medium", "high"):
            mine = [e for e in ev if e["mod"] == mod and e["level"] == lv]
            if not mine:
                res.append({"modul": MODS[mod], "szint": lv, "meres": "nincs adat"})
                continue
            start = mine[0]["t"]
            succ = next((e for e in ev if e["level"] == lv and e["t"] >= start and success(e, mod)), None)
            if succ is None:
                res.append({"modul": MODS[mod], "szint": lv, "meres": "nincs igazolt siker",
                            "kezdet": f"{start:%Y-%m-%d %H:%M:%S}"})
                continue
            end = succ["t"]
            folder = FOLDER.get((mod, lv))
            merged = sorted([e for e in ev if start <= e["t"] <= end] +
                            [s for s in shots if start <= s["t"] <= end], key=lambda x: x["t"])
            active = 0.0
            for a, b in zip(merged, merged[1:]):
                gap = (b["t"] - a["t"]).total_seconds()
                belongs = (b["kind"] == "burp" and b["mod"] == mod) or \
                          (b["kind"] == "burp" and b["mod"] is None and not b["on_module"]) or \
                          (b["kind"] == "kép" and b["folder"] == folder)
                if gap <= IDLE_S and belongs:
                    active += gap
            ev_shots = [s["file"] for s in shots if s["folder"] == folder
                        and abs((s["t"] - end).total_seconds()) <= 180]
            attempts = sum(1 for e in ev if e["mod"] == mod and e["level"] == lv and start <= e["t"] <= end
                           and e["on_module"] and e["params"])
            res.append({"modul": MODS[mod], "szint": lv, "meres": "Burp-napló + képernyőkép (1 kör)",
                        "kezdet": f"{start:%Y-%m-%d %H:%M:%S}", "siker": f"{end:%Y-%m-%d %H:%M:%S}",
                        "eltelt_s": (end - start).total_seconds(), "aktiv_s": active,
                        "aktiv_kizarolagos_s": {k: sum(g for t, g in v.get((mod, lv), []) if start < t <= end)
                                                for k, v in ex.items()},
                        "probalkozas_db": attempts,
                        "siker_keres": succ["path"][:160] + ("" if "?" in succ["path"] else
                                                             " " + U.urlencode(succ["params"])[:160]),
                        "bizonyitek_kep": ev_shots})
    return res


# ------------------------------------------------------------------ 2) KLM-modell
K, P, BB, H, M = 0.28, 1.1, 0.2, 0.4, 1.35   # Card–Moran–Newell; K: átlagos gépíró (40 szó/perc)
OPS = {"K": K, "P": P, "BB": BB, "H": H, "M": M}


def klm(seq):
    """seq: [(operátor, darab), ...] -> másodperc; a képlet is visszajön (átláthatóság)."""
    total = sum(OPS[o] * n for o, n in seq)
    return total, " + ".join(f"{n}{o}" if n != 1 else o for o, n in seq)


def nav():                    # menüpont kiválasztása
    return [("M", 1), ("P", 1), ("BB", 1)]


def field(n):                 # mezőbe kattintás, gépelés, vissza az egérhez
    return [("M", 1), ("P", 1), ("BB", 1), ("H", 1), ("K", n), ("H", 1)]


def click(n=1):
    return [("P", n), ("BB", n)]


def verify():
    return [("M", 1)]


def burp_edit(n):             # Burp: elfogás be, küldés, paraméter átírása, továbbítás, elfogás ki
    return click(2) + [("M", 1)] + click(1) + [("BB", 1)] + [("H", 1), ("K", n), ("H", 1)] + click(3)


def devtools_maxlength():     # F12, elem kijelölése, maxlength átírása, Enter
    return [("H", 1), ("K", 1), ("H", 1)] + click(2) + [("M", 1), ("P", 1), ("BB", 2), ("H", 1), ("K", 4), ("H", 1)]


UNION_Q = "1' UNION SELECT user, password FROM users#"
UNION_N = "1 UNION SELECT user, password FROM users"
BLIND = {"low": ["1' AND 1=1#", "1' AND 1=2#"], "medium": ["1 AND 1=1", "1 AND 1=2"],
         "high": ["1' AND 1=1#", "1' AND 1=2#"]}
CSRF_IMG = '<img src="http://127.0.0.1/DVWA/vulnerabilities/csrf/?password_new=pwned&password_conf=pwned&Change=Change">'
CHAIN = ('<script>fetch("../csrf/").then(r=>r.text()).then(t=>{var k=t.match(/user_token. value=.([0-9a-f]+)/)[1];'
         'return fetch("../csrf/?password_new=pwned&password_conf=pwned&Change=Change&user_token="+k)})</script>')


def attacker_page(name):      # támadó oldal megírása szerkesztőben, mentés, megnyitás a böngészőben
    return [("M", 2)] + click(1) + [("H", 1), ("K", len(CSRF_IMG)), ("K", 2), ("K", len(name)), ("K", 1), ("H", 1)] \
        + click(1) + [("H", 1), ("K", len("localhost:8000/") + len(name)), ("K", 1), ("H", 1)]


KLM_STEPS = {
    ("SQL Injection", "low"): (nav() + field(len(UNION_Q)) + click() + verify(), "UNION a GET 'id' mezőben"),
    ("SQL Injection", "medium"): (nav() + burp_edit(len(UNION_N)) + verify(), "legördülő érték átírása Burpben (POST)"),
    ("SQL Injection", "high"): (nav() + click() + field(len(UNION_Q)) + click(2) + verify(),
                                "UNION a session-input.php felugró ablakban"),
    ("SQL Injection (Blind)", "low"): (nav() + (field(len(BLIND["low"][0])) + click() + verify())
                                       + (field(len(BLIND["low"][1])) + click() + verify()), "igaz/hamis lekérdezéspár"),
    ("SQL Injection (Blind)", "medium"): (nav() + burp_edit(len(BLIND["medium"][0])) + verify()
                                          + click(1) + burp_edit(len(BLIND["medium"][1])) + verify(),
                                          "igaz/hamis pár Burpben (POST lista)"),
    ("SQL Injection (Blind)", "high"): (nav() + (click() + field(len(BLIND["high"][0])) + click(2) + verify())
                                        + (click() + field(len(BLIND["high"][1])) + click(2) + verify()),
                                        "igaz/hamis pár a cookie-input.php ablakban"),
    ("XSS (Reflected)", "low"): (nav() + field(len("<script>alert(301)</script>")) + click() + verify(), "<script>"),
    ("XSS (Reflected)", "medium"): (nav() + field(len("<ScRiPt>alert(302)</ScRiPt>")) + click() + verify(),
                                    "kis/nagybetűs <ScRiPt>"),
    ("XSS (Reflected)", "high"): (nav() + field(len("<img src=x onerror=alert(303)>")) + click() + verify(),
                                  "<img onerror>"),
    ("XSS (Stored)", "low"): (nav() + field(len("tamado")) + field(len("<script>alert(401)</script>")) + click()
                              + verify(), "<script> az üzenetben"),
    ("XSS (Stored)", "medium"): (nav() + devtools_maxlength() + field(len("<ScRiPt>alert(402)</ScRiPt>"))
                                 + field(len("medium")) + click() + verify(), "név mező: maxlength + <ScRiPt>"),
    ("XSS (Stored)", "high"): (nav() + devtools_maxlength() + field(len("<img src=x onerror=alert(403)>"))
                               + field(len("high")) + click() + verify(), "név mező: maxlength + <img onerror>"),
    ("CSRF", "low"): (attacker_page("csrf-attack.html") + nav() + verify(), "külső támadó oldal (GET)"),
    ("CSRF", "medium"): (attacker_page("127.0.0.1.html") + [("M", 1)] + nav() + verify(),
                         "támadó oldal a szervernévvel a nevében (Referer)"),
    ("CSRF", "high"): (nav() + click() + [("H", 1), ("K", len("127.0.0.1/DVWA/vulnerabilities/xss_d/?default=English#")
                                                + len(CHAIN)), ("K", 1), ("H", 1)] + [("M", 1)] + nav() + verify(),
                       "token ellopása DOM XSS-láncolással"),
}

# ZAP kezelése egy körben, szintenként (szakértő, kész kontextussal/szabályzattal)
ZAP_STEPS = {
    "Szint beállítása (DVWA Security)": nav() + click(2) + click() + verify(),
    "Spider indítása": [("M", 1)] + click(4),
    "AJAX spider indítása": [("M", 1)] + click(4),
    "Active scan indítása (szabályzat kiválasztása)": [("M", 1)] + click(6),
    "Riport készítése": [("M", 1)] + click(5),
    "Riasztások átnézése az 5 ponton (pontonként: kiválasztás + elolvasás)": ([("M", 1)] + click(2) + [("M", 1)]) * 5,
}
ZAP_ONCE = {"ZAP indítása és belépés a böngészőben": [("M", 1)] + click(2) + field(5) + field(8) + click() + verify()}


def model():
    burp = []
    for (point, lv), (seq, tech) in KLM_STEPS.items():
        s, formula = klm(seq)
        burp.append({"modul": point, "szint": lv, "technika": tech, "klm_s": round(s, 1), "keplet": formula})
    zap = []
    for task, seq in {**ZAP_ONCE, **ZAP_STEPS}.items():
        s, formula = klm(seq)
        zap.append({"tevekenyseg": task, "szintenkent": task in ZAP_STEPS, "klm_s": round(s, 1), "keplet": formula})
    return {"operatorok_s": OPS, "forras": "Card, Moran & Newell (1980): The Keystroke-Level Model for User "
            "Performance Time with Interactive Systems. CACM 23(7), 396–410; K = 0,28 s (átlagos gépíró).",
            "burp": burp, "zap": zap}


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    b = burp_points()
    k = model()
    json.dump(b, open(f"{OUT}/burp-meres.json", "w"), indent=1, ensure_ascii=False)
    json.dump(k, open(f"{OUT}/klm-modell.json", "w"), indent=1, ensure_ascii=False)
    for x in b:
        if "eltelt_s" in x:
            print(f'{x["modul"]:<22} {x["szint"]:<7} {x["kezdet"][11:]}–{x["siker"][11:]}  eltelt {x["eltelt_s"]/60:6.1f} p  '
                  f'aktív (átfedő) {x["aktiv_s"]:5.0f} s  kizárólagos {x["aktiv_kizarolagos_s"]["5p"]:5.0f}–{x["aktiv_kizarolagos_s"]["10p"]:5.0f} s  próbálk. {x["probalkozas_db"]:>2}  képek {len(x["bizonyitek_kep"])}')
        else:
            print(f'{x["modul"]:<22} {x["szint"]:<7} {x["meres"]}')
    for x in k["burp"]:
        print(f'KLM {x["modul"]:<22} {x["szint"]:<7} {x["klm_s"]:6.1f} s')
    for x in k["zap"]:
        print(f'KLM ZAP {x["tevekenyseg"]:<70} {x["klm_s"]:6.1f} s')
