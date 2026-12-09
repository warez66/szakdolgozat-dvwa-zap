#!/usr/bin/env python3
"""DVWA automatikus ZAP-futás szintenként, a futó ZAP GUI API-ján keresztül.

Szintenként: DB-visszaállítás -> új ZAP munkamenet -> LÁTHATÓ belépés egy ZAP-on
keresztül futó Firefoxban (login.php űrlap kitöltése, majd security.php-n a szint
kiválasztása) -> a ZAP ezt a bejelentkezett HTTP-munkamenetet használja
(Manual Authentication + forced user) -> ellenőrzés -> spider -> AJAX spider
(látható Firefox) -> active scan -> riportok -> DB pillanatkép.

Megjegyzés: a ZAP saját böngészős hitelesítése (browserBasedAuthentication) itt nem
használható, mert az indításkor auto-frissült selenium 15.62 add-on WebDriver BiDi
`webExtension.install` parancsot küld, amit a Firefox ESR 128 nem ismer.

A szkenner beállításait (DVWA-thesis vizsgálati profil, 8 szál/host, 1 host/szkennelés) a szkript
az API-n állítja be; a többi beállítás a ZAP alapértéke.

Használat: zap_level.py low [medium high ...]
"""
import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wd import Firefox  # noqa: E402  (saját, függőség nélküli WebDriver kliens)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # a csomag gyökere
ZAP = "http://127.0.0.1:8090"
KEY = open(f"{BASE_DIR}/zap-api-key.txt").read().strip()
TARGET = "http://127.0.0.1/DVWA"
CTX = "DVWA"
LEVELS = ("low", "medium", "high")

# A második minta csak a ZAP HTTP Sessions site-nevére illeszkedik ("http://127.0.0.1:80"),
# így a Manual Authentication megtalálja a munkamenetet; valódi kérés URL-re nem illik.
INCLUDE = [r"http://127\.0\.0\.1/DVWA.*", r"http://127\.0\.0\.1:80"]
# Indoklás: ezek kijelentkeztetnek, DB-t resetelnek, szintet váltanak, vagy az admin
# jelszavát írják át -> a hitelesített szkennelés elromlana.
# FONTOS: a ZAP a kontextus-mintákat a lekérdezés (?...) LEVÁGÁSA után illeszti, ezért a
# CSRF-űrlap beküldését (csrf/?...&Change=...) nem lehet kontextus-kizárással tiltani.
# Erre a CSRF_GUARD Replacer-szabály szolgál (lent); a CSRF oldal így a hatókörben marad.
EXCLUDE = [
    r"http://127\.0\.0\.1/DVWA/(logout|setup|security|login)\.php.*",
    r"http://127\.0\.0\.1/DVWA/vulnerabilities/csrf/test_credentials\.php.*",
    r"http://127\.0\.0\.1/DVWA/vulnerabilities/captcha\b.*",
    # 2026-11-27, a hallgató döntése (8 GB / 8 vCPU gép): a Brute Force modul kizárva. Medium szinten
    # minden rossz belépés 2 mp-et alszik a PHP munkamenet-zár alatt, ami a hitelesített szkenner
    # minden kérését feltartja; az 5 vizsgált modult nem érinti. Lásd reports/MODSZERTAN.md.
    r"http://127\.0\.0\.1/DVWA/vulnerabilities/brute\b.*",
]
# CSRF-őr: csak az automatikus eszközök (2=active scan, 3=spider, 10=AJAX spider) kéréseiben
# a csrf oldalon a `Change=` paramétert átnevezi -> a DVWA nem hajt végre jelszócserét
# (mindhárom szint az isset/array_key_exists('Change') feltétellel indul). A látható kézi
# böngészőre (proxy, initiator 1) nem vonatkozik.
CSRF_GUARD = {
    "description": "DVWA csrf-guard (scan nem cserelhet jelszot)",
    "enabled": "true", "matchType": "REQ_HEADER_STR", "matchRegex": "true",
    "matchString": r"(/DVWA/vulnerabilities/csrf/[^ ]*?[?&])Change=",
    "replacement": "$1ZapGuardNoChange=", "initiators": "2,3,10",
}
STEP = 1.2                # csak bemutatási késleltetés a látható belépés lépései között (mp)
SITE = "127.0.0.1:80"
LOGGED_OUT = r"Location: [./]*login\.php"

# GUI-módban a policy-név nélküli active scan egy olyan alapkészletet kap, amelyben 29 szabály
# (köztük minden XSS) OFF. A 2026-11-20-i előkészítéskor rögzített állapot (53/53 bekapcsolva)
# a fájlban tárolt "Default Policy"-nak felel meg, ezért kifejezetten azt használjuk.
BASE_POLICY = "Default Policy"
# A DOM XSS szabály (40026) szálanként egy Firefoxot indít (8 szál/host); a gyengébb gépen ez
# kétszer lefagyasztotta a VM-et (dolgozat 3.8). Ezért ez az egy szabály ki van kapcsolva; minden
# más a "Default Policy"-val egyezik.
SCAN_POLICY = "DVWA-thesis"
POLICY_DISABLED = ["40026"]
# Szálszám: a ZAP alapértéke, 8 szál/host (8 GB / 8 vCPU gép). Lásd MODSZERTAN.md.
ASCAN_THREADS_PER_HOST = "8"   # ZAP-alapérték
ASCAN_HOSTS_PER_SCAN = "1"
MIN_FREE_MIB = 1200            # nehezebb lépés előtt legalább ennyi szabad memória kell
LEVEL_PAUSE_S = 30             # szünet szintek között
AJAX_MAX_MIN = 4          # AJAX spider felső korlát percben (látható böngésző)
POLL = 10

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(_comp, _typ, _op, _fmt="JSON", _timeout=900, **params):
    params["apikey"] = KEY
    url = f"{ZAP}/{_fmt}/{_comp}/{_typ}/{_op}/?" + urllib.parse.urlencode(params)
    try:
        with _opener.open(url, timeout=_timeout) as r:
            data = r.read()
    except urllib.error.HTTPError as e:
        shown = {k: v for k, v in params.items() if k != "apikey"}
        raise RuntimeError(f"ZAP API hiba {_comp}/{_typ}/{_op} {shown}: "
                           f"{e.code} {e.read()[:300]!r}") from None
    return json.loads(data) if _fmt == "JSON" else data


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Log:
    def __init__(self, path):
        self.fh = open(path, "a")

    def __call__(self, msg):
        line = f"{now()} {msg}"
        print(line, flush=True)
        self.fh.write(line + "\n")
        self.fh.flush()


def phase(event, name):
    subprocess.run([f"{BASE_DIR}/scripts/phase.sh", event, name], check=True)


def free_mib():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    return 0


def wait_mem(log, what):
    """Csak akkor lépünk tovább, ha van elég szabad memória (max. 10 perc várakozás)."""
    waited = 0
    while (f := free_mib()) < MIN_FREE_MIB:
        if waited == 0:
            log(f"  memóriaőr: {f} MiB szabad < {MIN_FREE_MIB}, várok ({what})")
        time.sleep(10)
        waited += 10
        if waited >= 600:
            raise SystemExit(f"Tartósan kevés a szabad memória ({f} MiB), leállok: {what}")
    if waited:
        log(f"  memóriaőr: {free_mib()} MiB szabad, folytatom ({what})")


def wait_pscan(log):
    while True:
        left = int(api("pscan", "view", "recordsToScan")["recordsToScan"])
        if left == 0:
            return
        log(f"  passzív szkenner sor: {left}")
        time.sleep(POLL)


def admin_pw_ok(log, where):
    h = subprocess.run(["mysql", "-h127.0.0.1", "-udvwa", "-pp@ssw0rd", "dvwa", "-N", "-e",
                        "select password from users where user='admin'"],
                       capture_output=True, text=True).stdout.strip()
    ok = h == "5f4dcc3b5aa765d61d8327deb882cf99"   # md5('password')
    log(f"  admin jelszó változatlan ({where}): {ok}")
    return ok


def alert_times(alerts, t_ascan):
    """Pluginonként az első észlelés ideje (mp az active scan kezdetétől; negatív = spider/passzív)."""
    first = {}
    for n, a in enumerate(alerts):
        if n and n % 50 == 0:
            time.sleep(0.5)
        try:
            ts = int(api("core", "view", "message", id=a["messageId"])["message"]["timestamp"]) / 1000
        except Exception:
            continue
        key = (a["pluginId"], a["alert"], a["url"].split("?")[0], a["param"])
        if key not in first or ts < first[key]:
            first[key] = ts
    return [{"pluginId": k[0], "alert": k[1], "url": k[2], "param": k[3],
             "t_from_ascan_start_s": round(v - t_ascan, 1)} for k, v in sorted(first.items(), key=lambda x: x[1])]


def visible_login(level, log):
    """Látható Firefox a ZAP proxyn át: login.php kitöltése, majd szint beállítása."""
    ff = Firefox(log_path=f"{BASE_DIR}/reports/geckodriver.log")
    try:
        ff.get(f"{TARGET}/login.php"); time.sleep(STEP)
        # A site csak az első kérés után létezik a ZAP HTTP Sessions-ben
        have = [t.lower() for t in api("httpSessions", "view", "sessionTokens", site=SITE).get("session_tokens", [])]
        for tok in ("PHPSESSID", "security"):
            if tok.lower() not in have:
                api("httpSessions", "action", "addSessionToken", site=SITE, sessionToken=tok)
        ff.type("input[name=username]", "admin"); time.sleep(STEP)
        ff.type("input[name=password]", "password"); time.sleep(STEP)
        ff.click("input[name=Login]"); time.sleep(STEP)
        if "logout.php" not in ff.source:
            raise SystemExit("A látható belépés nem sikerült.")
        log("  látható belépés kész (login.php, admin)")
        ff.get(f"{TARGET}/security.php"); time.sleep(STEP)
        ff.js("var s=document.querySelector('select[name=security]'); s.value=arguments[0];"
              "s.dispatchEvent(new Event('change'));", level)
        time.sleep(STEP)
        ff.click("input[name=seclev_submit]"); time.sleep(STEP)
        ff.get(f"{TARGET}/index.php"); time.sleep(STEP)
        ck = ff.cookies()
        if ck.get("security") != level:
            raise SystemExit(f"A szint beállítása nem sikerült: {ck.get('security')}")
        log(f"  szint beállítva a böngészőben: security={level}")
    finally:
        ff.quit()   # kijelentkezés NÉLKÜL: a szerveroldali munkamenet érvényes marad
    # A ZAP HTTP Sessions listájából kikeressük a böngésző munkamenetét
    # Formátum: {"sessions":[{"session":[név, {TOKEN: {"value": ...}}, db]}]}
    # Azt a munkamenetet választjuk, ahol a PHPSESSID ÉS a security érték is a böngésző
    # valódi Set-Cookie-jából jön (utólag beírt token domain nélkül nem kerülne a kérésekbe).
    match = []
    for item in api("httpSessions", "view", "sessions", site=SITE)["sessions"]:
        name, tokens = item["session"][0], item["session"][1]
        vals = {k.lower(): (v.get("value") if isinstance(v, dict) else v) for k, v in tokens.items()}
        doms = {k.lower(): (v.get("domain") if isinstance(v, dict) else None) for k, v in tokens.items()}
        if vals.get("phpsessid") == ck["PHPSESSID"] and vals.get("security") == level \
                and doms.get("security"):
            match.append(name)
    if match:
        log(f"  ZAP HTTP munkamenet: {match[-1]} (jelöltek: {match})")
        return match[-1]
    raise SystemExit("A böngésző munkamenete nem található a ZAP HTTP Sessions listájában.")


def ensure_policy(log):
    """DVWA-thesis policy = Default Policy másolata, a POLICY_DISABLED szabályok nélkül."""
    if SCAN_POLICY not in api("ascan", "view", "scanPolicyNames")["scanPolicyNames"]:
        api("ascan", "action", "addScanPolicy", scanPolicyName=SCAN_POLICY,
            alertThreshold="MEDIUM", attackStrength="MEDIUM")
    base = {x["id"]: x for x in api("ascan", "view", "scanners", scanPolicyName=BASE_POLICY)["scanners"]}
    for sid, b in base.items():
        if sid in POLICY_DISABLED:
            continue
        api("ascan", "action", "setScannerAlertThreshold", id=sid, alertThreshold=b["alertThreshold"],
            scanPolicyName=SCAN_POLICY)
        api("ascan", "action", "setScannerAttackStrength", id=sid, attackStrength=b["attackStrength"],
            scanPolicyName=SCAN_POLICY)
        (api("ascan", "action", "enableScanners", ids=sid, scanPolicyName=SCAN_POLICY)
         if b["enabled"] == "true" else
         api("ascan", "action", "disableScanners", ids=sid, scanPolicyName=SCAN_POLICY))
    api("ascan", "action", "disableScanners", ids=",".join(POLICY_DISABLED), scanPolicyName=SCAN_POLICY)
    now = {x["id"]: x for x in api("ascan", "view", "scanners", scanPolicyName=SCAN_POLICY)["scanners"]}
    diff = sorted(i for i in base if (base[i]["enabled"], base[i]["alertThreshold"], base[i]["attackStrength"])
                  != (now[i]["enabled"], now[i]["alertThreshold"], now[i]["attackStrength"]))
    log(f"  policy {SCAN_POLICY}: eltérés a {BASE_POLICY}-tól csak itt: {diff}")
    if diff != sorted(POLICY_DISABLED):
        raise SystemExit("A DVWA-thesis policy nem a várt módon tér el, leállok.")


def setup_context(log, session_name):
    ctx_id = api("context", "action", "newContext", contextName=CTX)["contextId"]
    for rx in INCLUDE:
        api("context", "action", "includeInContext", contextName=CTX, regex=rx)
    for rx in EXCLUDE:
        api("context", "action", "excludeFromContext", contextName=CTX, regex=rx)
    if "user_token" not in api("acsrf", "view", "optionTokensNames")["optionTokensNames"]:
        api("acsrf", "action", "addOptionToken", String="user_token")
    api("authentication", "action", "setAuthenticationMethod", contextId=ctx_id,
        authMethodName="manualAuthentication", authMethodConfigParams="")
    api("authentication", "action", "setLoggedOutIndicator", contextId=ctx_id,
        loggedOutIndicatorRegex=LOGGED_OUT)
    api("sessionManagement", "action", "setSessionManagementMethod", contextId=ctx_id,
        methodName="cookieBasedSessionManagement")
    user_id = api("users", "action", "newUser", contextId=ctx_id, name="admin")["userId"]
    api("users", "action", "setAuthenticationCredentials", contextId=ctx_id, userId=user_id,
        authCredentialsConfigParams=urllib.parse.urlencode({"sessionName": session_name}))
    api("users", "action", "setUserEnabled", contextId=ctx_id, userId=user_id, enabled="true")
    api("forcedUser", "action", "setForcedUser", contextId=ctx_id, userId=user_id)
    api("forcedUser", "action", "setForcedUserModeEnabled", boolean="true")
    log(f"  kontextus={CTX} id={ctx_id}, user admin id={user_id} ({session_name}), "
        "Manual Authentication, forced user BE")
    return ctx_id, user_id


def set_level_rule(level, log):
    for r in api("replacer", "view", "rules")["rules"]:
        if r["description"].startswith(("DVWA security=", "DVWA csrf-guard")):
            api("replacer", "action", "removeRule", description=r["description"])
    api("replacer", "action", "addRule", **CSRF_GUARD)
    if level != "low":   # a DVWA alapértelmezett szintje low; azt írjuk át
        api("replacer", "action", "addRule", description=f"DVWA security={level}",
            enabled="true", matchType="REQ_HEADER_STR", matchRegex="false",
            matchString="security=low", replacement=f"security={level}", initiators="")
    log(f"  Replacer: security={level} + CSRF-őr (initiator 2,3,10)")


def verify(level, log):
    """Hitelesített kérés a ZAP-on keresztül (forced user) + szint ellenőrzése."""
    proxy = urllib.request.build_opener(urllib.request.ProxyHandler({"http": ZAP}))
    with proxy.open(f"{TARGET}/index.php", timeout=180) as r:
        body = r.read().decode(errors="ignore")
        final = r.geturl()
    ok_auth = "Welcome to Damn Vulnerable" in body and "login.php" not in final
    ok_level = f"Security Level:</em> {level}" in body
    msgs = api("core", "view", "messages", baseurl=f"{TARGET}/index.php")["messages"]
    ck = re.findall(r"(?im)^Cookie: (.*)$", msgs[-1]["requestHeader"]) if msgs else []
    names = sorted({c.split("=")[0].strip() for c in "; ".join(ck).split(";") if "=" in c})
    log(f"  ellenőrzés: hitelesítve={ok_auth}, szint={level} -> {ok_level}, sütik: {names}")
    if not (ok_auth and ok_level):
        raise SystemExit(f"Hitelesítés/szint ellenőrzés sikertelen ({level}), leállok.")


def mem_total_mib():
    for line in open("/proc/meminfo"):
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) // 1024
    return 0


def run_level(level, check_only=False, run=None):
    # Ismételt mérésnél (--run N) minden kör külön mappába és külön fázisnevekkel kerül.
    tag = f"run{run}:" if run else ""
    out = (f"{BASE_DIR}/reports/runs/run{run}/level-{level}" if run
           else f"{BASE_DIR}/reports/level-{level}")
    os.makedirs(out, exist_ok=True)
    log = Log(f"{out}/run.log")
    log(f"=== {level.upper()} szint indul {('(' + str(run) + '. kör)') if run else ''} ===")

    subprocess.run([f"{BASE_DIR}/scripts/db.sh", "uploads-clean", f"before-{tag.replace(':', '-')}{level}"],
                   check=True)
    r = subprocess.run([f"{BASE_DIR}/scripts/db.sh", "restore"], check=True,
                       capture_output=True, text=True)
    log("  DB visszaállítva: " + r.stdout.replace("\n", " ").strip())

    sess = f"{BASE_DIR}/reports/zap-session/dvwa-{('run' + str(run) + '-') if run else ''}{level}"
    api("core", "action", "newSession", name=sess, overwrite="true")
    api("stats", "action", "clearStats")   # a ZAP-statisztikák szintenként tiszta lappal indulnak
    log(f"  új ZAP munkamenet: {sess}")
    api("ascan", "action", "setOptionThreadPerHost", Integer=ASCAN_THREADS_PER_HOST)
    api("ascan", "action", "setOptionHostPerScan", Integer=ASCAN_HOSTS_PER_SCAN)
    log(f"  terheléskorlát: active scan {ASCAN_THREADS_PER_HOST} szál/host, memóriaőr {MIN_FREE_MIB} MiB")
    wait_mem(log, "belépés")
    session_name = visible_login(level, log)
    ctx_id, user_id = setup_context(log, session_name)
    set_level_rule(level, log)
    verify(level, log)
    if check_only:
        log("  (--check: csak beállítás + ellenőrzés, szkennelés nélkül)")
        return

    wait_mem(log, "spider")
    t0 = time.time()
    phase("start", f"{tag}{level}:spider")
    sid = api("spider", "action", "scanAsUser", contextId=ctx_id, userId=user_id,
              url=f"{TARGET}/", recurse="true", subtreeOnly="true")["scanAsUser"]
    while (p := int(api("spider", "view", "status", scanId=sid)["status"])) < 100:
        log(f"  spider {p}%")
        time.sleep(POLL)
    spider_urls = api("spider", "view", "results", scanId=sid)["results"]
    n_urls = len(spider_urls)
    json.dump(sorted(spider_urls), open(f"{out}/spider-urls.json", "w"), indent=1)
    phase("end", f"{tag}{level}:spider")
    log(f"  spider kész: {n_urls} URL, {time.time()-t0:.0f} s")

    wait_mem(log, "AJAX spider")
    t1 = time.time()
    phase("start", f"{tag}{level}:ajaxspider")
    api("ajaxSpider", "action", "setOptionBrowserId", String="firefox")
    api("ajaxSpider", "action", "setOptionNumberOfBrowsers", Integer="1")
    api("ajaxSpider", "action", "setOptionMaxDuration", Integer=str(AJAX_MAX_MIN))
    api("ajaxSpider", "action", "scanAsUser", contextName=CTX, userName="admin",
        url=f"{TARGET}/", subtreeOnly="true")
    time.sleep(3)
    while api("ajaxSpider", "view", "status")["status"] == "running":
        log(f"  AJAX spider fut, eddig {api('ajaxSpider', 'view', 'numberOfResults')['numberOfResults']} találat")
        time.sleep(POLL)
    n_ajax = api("ajaxSpider", "view", "numberOfResults")["numberOfResults"]
    try:
        ajax_items = api("ajaxSpider", "view", "results", start="0", count="100000")["results"]
        ajax_urls = sorted({it["requestHeader"].split(" ")[0] + " " + it["requestHeader"].split(" ")[1]
                            for it in ajax_items if it.get("requestHeader")})
        json.dump(ajax_urls, open(f"{out}/ajax-urls.json", "w"), indent=1)
    except Exception as e:
        log(f"  FIGYELEM: az AJAX spider URL-listája nem menthető: {e}")
    phase("end", f"{tag}{level}:ajaxspider")
    log(f"  AJAX spider kész: {n_ajax} találat, {time.time()-t1:.0f} s")
    wait_pscan(log)
    admin_pw_ok(log, "crawl után")

    wait_mem(log, "active scan")
    ensure_policy(log)
    scanners = api("ascan", "view", "scanners", scanPolicyName=SCAN_POLICY)["scanners"]
    json.dump(scanners, open(f"{out}/scan-policy-scanners.json", "w"), indent=1, ensure_ascii=False)
    off = [x["id"] for x in scanners if x["alertThreshold"] == "OFF" or x["enabled"] == "false"]
    log(f"  scan policy: {SCAN_POLICY}, {len(scanners)} szabály, kikapcsolva: {off or 'egy sem'}")
    t2 = time.time()
    phase("start", f"{tag}{level}:activescan")
    aid = api("ascan", "action", "scanAsUser", url=TARGET, contextId=ctx_id, userId=user_id,
              recurse="true", scanPolicyName=SCAN_POLICY)["scanAsUser"]
    last = -1
    while (p := int(api("ascan", "view", "status", scanId=aid)["status"])) < 100:
        if p != last:
            n_alerts = api("core", "view", "numberOfAlerts", baseurl=TARGET)["numberOfAlerts"]
            log(f"  active scan {p}%, riasztások: {n_alerts}")
            last = p
        time.sleep(POLL)
    phase("end", f"{tag}{level}:activescan")
    t3 = time.time()
    log(f"  active scan kész: {t3-t2:.0f} s")
    # Az aktív szkennelés szabályonkénti ideje és kérésszáma, valamint a teljes kérésszám
    progress = api("ascan", "view", "scanProgress", scanId=aid)
    json.dump(progress, open(f"{out}/ascan-progress.json", "w"), indent=1, ensure_ascii=False)
    scan_info = [x for x in api("ascan", "view", "scans")["scans"] if str(x.get("id")) == str(aid)]
    ascan_reqs = int(scan_info[0]["reqCount"]) if scan_info else None
    wait_pscan(log)
    pw_ok = admin_pw_ok(log, "active scan után")
    try:
        verify(level, log)
        still_auth = True
    except SystemExit:
        still_auth = False
        log("  FIGYELEM: az active scan végén már nem volt bejelentkezve a munkamenet")

    # Riportok
    # Csak könnyű sablonok, egyenként (a "plus" sablonok minden kérést/választ beágyaznak,
    # a VM egyszer a HTML-plus riport generálása közben fagyott le).
    for tpl, ext in [("traditional-json", "json"), ("traditional-md", "md"), ("traditional-html", "html")]:
        wait_mem(log, f"riport {tpl}")
        time.sleep(5)
        name = f"zap-{level}-{tpl}.{ext}"
        api("reports", "action", "generate", title=f"DVWA ZAP riport - {level}",
            template=tpl, contexts=CTX, sites="http://127.0.0.1", reportDir=out,
            reportFileName=name, display="false")
    alerts = api("core", "view", "alerts", baseurl=TARGET, start="0", count="100000")["alerts"]
    json.dump(alerts, open(f"{out}/alerts-raw.json", "w"), indent=1)
    json.dump(alert_times(alerts, t2), open(f"{out}/alert-first-seen.json", "w"), indent=1,
              ensure_ascii=False)
    try:
        stats = {"global": api("stats", "view", "stats"),
                 "site": api("stats", "view", "siteStats", site="http://127.0.0.1")}
        json.dump(stats, open(f"{out}/zap-stats.json", "w"), indent=1, ensure_ascii=False)
    except Exception as e:  # a statisztika hiánya ne buktassa el a szintet
        log(f"  FIGYELEM: ZAP-statisztika nem menthető: {e}")
    summary = {
        "level": level,
        "run": run,
        "vm": {"vcpu": os.cpu_count(), "mem_total_mib": mem_total_mib()},
        "ascan_requests": ascan_reqs,
        "spider_urls": n_urls, "ajax_results": int(n_ajax),
        "durations_s": {"spider": round(t1 - t0), "ajax": round(t2 - t1),
                        "ascan": round(t3 - t2)},
        "phase_epochs": {"spider": t0, "ajax": t1, "ascan": t2, "ascan_end": t3},
        "auth": "látható Firefox-belépés (login.php) + ZAP Manual Authentication, forced user",
        "scan_policy": SCAN_POLICY,
        "ascan_threads_per_host": int(ASCAN_THREADS_PER_HOST),
        "zap_cpu_limit": "nincs magkorlát (a VM összes vCPU-ja elérhető), csökkentett prioritás (nice)",
        "still_authenticated_after_ascan": still_auth,
        "admin_password_unchanged": pw_ok,
        "alerts_by_risk": api("core", "view", "alertsSummary", baseurl=TARGET)["alertsSummary"],
        "messages": int(api("core", "view", "numberOfMessages", baseurl=TARGET)["numberOfMessages"]),
        "finished_utc": now(),
    }
    json.dump(summary, open(f"{out}/summary.json", "w"), indent=1, ensure_ascii=False)
    log(f"  összegzés: {json.dumps(summary['alerts_by_risk'])}")

    subprocess.run([f"{BASE_DIR}/scripts/db.sh", "snapshot",
                    f"after-scan-{('run' + str(run) + '-') if run else ''}{level}"], check=True)
    # A munkamenet a newSession óta folyamatosan erre a fájlra íródik, külön mentés nem kell.
    log(f"=== {level.upper()} szint kész ===")


def main():
    args = sys.argv[1:]
    check_only = "--check" in args
    run = None
    if "--run" in args:
        i = args.index("--run")
        run = int(args[i + 1])
        del args[i:i + 2]
    levels = [a for a in args if a != "--check"] or ["low", "medium", "high"]
    for lv in levels:
        if lv not in LEVELS:
            raise SystemExit(f"ismeretlen szint: {lv}")
    for i, lv in enumerate(levels):
        if i:
            time.sleep(LEVEL_PAUSE_S)
        run_level(lv, check_only, run)
    # Visszaállítás: a Replacer szabályt levesszük, hogy a kézi szakaszt ne befolyásolja
    for r in api("replacer", "view", "rules")["rules"]:
        if r["description"].startswith(("DVWA security=", "DVWA csrf-guard")):
            api("replacer", "action", "removeRule", description=r["description"])
    print(f"{now()} MINDEN SZINT KÉSZ", flush=True)


if __name__ == "__main__":
    main()
