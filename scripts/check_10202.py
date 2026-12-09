#!/usr/bin/env python3
"""A 10202-es passzív szabály („Absence of Anti-CSRF Tokens”) ellenőrzése két küszöbön.

A CSRF-pontot a 10202-es szabállyal két érzékenységi küszöbön vizsgálja (dolgozat 4.5.3).
Szintenként (Low, Medium, High): DB-visszaállítás -> látható belépés és szintválasztás
(ugyanaz, mint a ZAP-futásban) -> a CSRF-oldal lekérése a ZAP-on át DEFAULT (=MEDIUM), majd LOW
küszöbön -> jelzett-e a 10202 a CSRF-űrlapon. A szabály küszöbe a végén visszaáll DEFAULT-ra.

Használat: check_10202.py <kör> [<kör> ...]     (a ZAP-nak futnia kell)
"""
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zap_level as Z  # noqa: E402

CSRF_URL = f"{Z.TARGET}/vulnerabilities/csrf/"
OUT = f"{Z.BASE_DIR}/reports/runs/check-10202.json"


def count_10202():
    alerts = Z.api("core", "view", "alerts", baseurl=CSRF_URL, start="0", count="1000")["alerts"]
    return [a for a in alerts if a["pluginId"] == "10202" and a["url"].split("?")[0] == CSRF_URL]


def main():
    runs = [int(a) for a in sys.argv[1:]] or [1]
    results = json.load(open(OUT)) if os.path.exists(OUT) else []
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    log = Z.Log(f"{Z.BASE_DIR}/reports/runs/check-10202.log")
    proxy = urllib.request.build_opener(urllib.request.ProxyHandler({"http": Z.ZAP}))
    try:
        for run in runs:
            for level in ("low", "medium", "high"):
                log(f"=== 10202-ellenőrzés: {run}. kör, {level} ===")
                subprocess.run([f"{Z.BASE_DIR}/scripts/db.sh", "restore"], check=True, capture_output=True)
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                Z.api("core", "action", "newSession",
                      name=f"{Z.BASE_DIR}/reports/zap-session/check10202-run{run}-{level}-{stamp}", overwrite="true")
                session = Z.visible_login(level, log)
                Z.setup_context(log, session)
                Z.set_level_rule(level, log)
                Z.verify(level, log)
                for thr in ("DEFAULT", "LOW"):
                    Z.api("core", "action", "deleteAllAlerts")
                    Z.api("pscan", "action", "setScannerAlertThreshold", id="10202", alertThreshold=thr)
                    with proxy.open(CSRF_URL, timeout=60) as r:
                        body = r.read().decode(errors="ignore")
                    has_token = "user_token" in body
                    time.sleep(1)
                    Z.wait_pscan(log)
                    hits = count_10202()
                    results.append({"run": run, "level": level, "threshold": thr, "alerted": bool(hits),
                                    "instances": len(hits), "form_has_user_token": has_token,
                                    "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")})
                    json.dump(results, open(OUT, "w"), indent=1, ensure_ascii=False)
                    log(f"  küszöb {thr}: 10202 jelzett={bool(hits)} ({len(hits)} példány), "
                        f"user_token az űrlapban={has_token}")
    finally:
        Z.api("pscan", "action", "setScannerAlertThreshold", id="10202", alertThreshold="DEFAULT")
        for r in Z.api("replacer", "view", "rules")["rules"]:
            if r["description"].startswith(("DVWA security=", "DVWA csrf-guard")):
                Z.api("replacer", "action", "removeRule", description=r["description"])
        log("10202-ellenőrzés kész, a küszöb visszaállítva DEFAULT-ra")


if __name__ == "__main__":
    main()
