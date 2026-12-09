"""Minimális W3C WebDriver kliens (geckodriver) külső függőség nélkül.

A ZAP profiljában lévő geckodriverrel indít egy LÁTHATÓ Firefoxot a VM :0
kijelzőjén, a ZAP proxyn (127.0.0.1:8090) keresztül, hogy minden kérés
megjelenjen a ZAP History fülén.
"""
import base64
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request

GECKO = os.environ.get("GECKODRIVER", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "zap-profile/webdriver/linux/64/geckodriver"))
ELEM = "element-6066-11e4-a52e-4f735466cecf"
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class WebDriverError(Exception):
    pass


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Firefox:
    def __init__(self, proxy="127.0.0.1:8090", log_path=None):
        self.port = _free_port()
        env = dict(os.environ, DISPLAY=":0", XAUTHORITY=os.path.expanduser("~/.Xauthority"))
        self.proc = subprocess.Popen(
            [GECKO, "--port", str(self.port)], env=env,
            stdout=open(log_path or os.devnull, "a"), stderr=subprocess.STDOUT)
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(50):
            try:
                self._req("GET", "/status")
                break
            except Exception:
                time.sleep(0.2)
        caps = {"capabilities": {"alwaysMatch": {
            "browserName": "firefox",
            "acceptInsecureCerts": True,
            "unhandledPromptBehavior": "ignore",
            "proxy": {"proxyType": "manual", "httpProxy": proxy, "sslProxy": proxy},
            "moz:firefoxOptions": {"prefs": {
                # A Firefox alapból megkerüli a proxyt localhostra -> kikapcsoljuk
                "network.proxy.allow_hijacking_localhost": True,
                "network.proxy.no_proxies_on": "",
                "browser.startup.homepage_override.mstone": "ignore",
                "datareporting.policy.dataSubmissionEnabled": False,
                "browser.shell.checkDefaultBrowser": False,
                # zajcsökkentés: ne menjen háttérforgalom a Mozilla felé a ZAP History-ba
                "browser.safebrowsing.malware.enabled": False,
                "browser.safebrowsing.phishing.enabled": False,
                "browser.safebrowsing.downloads.enabled": False,
                "browser.safebrowsing.provider.mozilla.updateURL": "",
                "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False,
                "app.normandy.enabled": False,
                "extensions.update.enabled": False,
                "browser.newtabpage.activity-stream.feeds.topsites": False,
                # kisebb memóriaigény (a ZAP JVM mellett)
                "dom.ipc.processCount": 1,
                "dom.ipc.processCount.webIsolated": 1,
                "fission.autostart": False,
                "browser.sessionstore.resume_from_crash": False,
            }},
        }}}
        for attempt in range(3):   # a Firefox indulása néha átmenetileg elhasal (marionette)
            try:
                self.sid = self._req("POST", "/session", caps)["sessionId"]
                break
            except WebDriverError:
                if attempt == 2:
                    self.proc.terminate()
                    raise
                time.sleep(3)
        self._s("POST", "/window/maximize", {})

    # --- alacsony szint ---
    def _req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with _opener.open(req, timeout=120) as r:
                return json.loads(r.read())["value"]
        except urllib.error.HTTPError as e:
            v = json.loads(e.read()).get("value", {})
            raise WebDriverError(f"{v.get('error')}: {v.get('message', '')[:300]}") from None

    def _s(self, method, path, body=None):
        return self._req(method, f"/session/{self.sid}{path}", body)

    # --- navigáció, elemek ---
    def get(self, url):
        self._s("POST", "/url", {"url": url})

    @property
    def url(self):
        return self._s("GET", "/url")

    @property
    def source(self):
        return self._s("GET", "/source")

    def find(self, css):
        return self._s("POST", "/element", {"using": "css selector", "value": css})[ELEM]

    def finds(self, css):
        return [e[ELEM] for e in self._s("POST", "/elements", {"using": "css selector", "value": css})]

    def type(self, css, text, clear=True):
        el = self.find(css)
        if clear:
            self._s("POST", f"/element/{el}/clear", {})
        self._s("POST", f"/element/{el}/value", {"text": text})

    def click(self, css):
        self._s("POST", f"/element/{self.find(css)}/click", {})

    def text(self, css="body"):
        return self._s("GET", f"/element/{self.find(css)}/text")

    def js(self, script, *args):
        return self._s("POST", "/execute/sync", {"script": script, "args": list(args)})

    def js_async(self, script, *args):
        return self._s("POST", "/execute/async", {"script": script, "args": list(args)})

    # --- dialógusok, sütik, képernyőkép ---
    def alert_text(self):
        try:
            return self._s("GET", "/alert/text")
        except WebDriverError:
            return None

    def alert_accept(self):
        try:
            self._s("POST", "/alert/accept", {})
            return True
        except WebDriverError:
            return False

    def cookies(self):
        return {c["name"]: c["value"] for c in self._s("GET", "/cookie")}

    def add_cookie(self, name, value, path="/"):
        self._s("POST", "/cookie", {"cookie": {"name": name, "value": value, "path": path}})

    def delete_cookies(self):
        self._s("DELETE", "/cookie")

    def screenshot(self, path):
        open(path, "wb").write(base64.b64decode(self._s("GET", "/screenshot")))

    def quit(self):
        try:
            self._req("DELETE", f"/session/{self.sid}")
        finally:
            self.proc.terminate()


def x_screenshot(path):
    """A teljes VM-kijelzőről (pl. nyitott alert ablakkal együtt)."""
    env = dict(os.environ, DISPLAY=":0", XAUTHORITY=os.path.expanduser("~/.Xauthority"))
    subprocess.run(["import", "-window", "root", path], env=env, check=False)
