#!/usr/bin/env python3
"""A Blind SQLi szkriptelt kézi visszajátszása (a manual_tests.py t_sqli_blind tesztje, változatlanul).

A fő körök visszajátszása (--main-only) csak a négy fő modult futtatta, ezért a Blind SQLi külön fut. Ez az indító ugyanazt a tesztet futtatja
Low/Medium/High szinten, de KÜLÖN mappába (reports/runs/runN/manual-blind), külön ZAP-munkamenetbe
(dvwa-runN-manual-blind) és külön fázisnévvel (runN:<szint>:manual-blind), így a meglévő kézi adatokat nem
írja felül. Szintenként: DB-visszaállítás -> látható belépés -> szint -> teszt -> DB-pillanatkép.

Használat (futó ZAP mellett): python3 -I scripts/manual_blind.py --run N [low medium high]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import manual_tests as M  # noqa: E402


def main():
    args = sys.argv[1:]
    i = args.index("--run")
    run = int(args[i + 1])
    del args[i:i + 2]
    levels = [a for a in args if not a.startswith("--")] or ["low", "medium", "high"]
    M.RUN = run
    M.OUT = f"{M.BASE}/reports/runs/run{run}/manual-blind"
    M.SHOTS = f"{M.OUT}/screenshots"
    os.makedirs(M.SHOTS, exist_ok=True)
    M.LOGF = open(f"{M.OUT}/run.log", "a")
    if os.path.exists(f"{M.OUT}/results.json"):
        raise SystemExit(f"már van eredmény: {M.OUT}/results.json – archiváld, mielőtt újrafuttatod")

    M.zap("core", "action", "newSession", name=f"{M.BASE}/reports/zap-session/dvwa-run{run}-manual-blind",
          overwrite="false")
    M.zap("forcedUser", "action", "setForcedUserModeEnabled", boolean="false")
    for r in M.zap("replacer", "view", "rules")["rules"]:
        if r["description"].startswith("DVWA "):
            M.zap("replacer", "action", "removeRule", description=r["description"])

    ff = M.Firefox(log_path=f"{M.BASE}/reports/geckodriver.log")
    try:
        for level in levels:
            M.log(f"=== BLIND SQLi VISSZAJÁTSZÁS: {level.upper()} ({run}. kör) ===")
            M.log("  " + M.sh(f"{M.BASE}/scripts/db.sh", "restore").replace("\n", " ").strip())
            M.phase("start", f"run{run}:{level}:manual-blind")
            M.login(ff, "admin", "password")
            M.set_level(ff, level)
            module, tech, pay, fn = M.t_sqli_blind(ff, level)
            M.run_test(ff, "kiegészítő", level, module, tech, pay, fn)
            M.phase("end", f"run{run}:{level}:manual-blind")
            M.sh(f"{M.BASE}/scripts/db.sh", "snapshot", f"after-manual-blind-run{run}-{level}")
    finally:
        ff.quit()
    M.log("BLIND SQLi VISSZAJÁTSZÁS KÉSZ")


if __name__ == "__main__":
    main()
