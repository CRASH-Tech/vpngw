#!/usr/bin/env python3
"""Screenshots of the web UI signed in as the local administrator, for
checks on the lab. Standard library only; the browser is headless Chromium
from the playwright image (no playwright module needed).

    EMERGENCY_USER=... EMERGENCY_PASS=... test/e2e/uishot.py https://vpn.example.com:8443 OUTDIR admin/ admin/problems "admin/mesh/nodes?tab=x" ""

Pages are paths under the site's root: admin/... the panel ("admin/" is its
Home), "" the portal, "login" the sign-in page. Each is opened, given 3 s to load
(the SSE streams keep the network busy, so a plain --screenshot would fire
too early or never), then captured as OUTDIR/<page>.png; exceptions and
console errors of the page are printed. Options: UISHOT_SIZE=1400x860,
UISHOT_THEME=light, UISHOT_WAIT=3 (seconds per page), UISHOT_COOKIE=<vpngw_session
value> to use a session of a user instead (a portal user signed in through the
IdP, test/e2e/authentik_login.py), UISHOT_JS=<script> run on each page after
the wait (a promise is awaited; 2 s more before the capture), to click or type.
"""
import base64, http.cookiejar, json, os, socket, ssl, struct, subprocess, sys, time, urllib.parse, urllib.request

IMAGE = "mcr.microsoft.com/playwright/python:v1.49.0-noble"
SHELL = "/ms-playwright/chromium_headless_shell-1148/chrome-linux/headless_shell"
PORT = 19222


def login(base):
    """The session cookie of the local administrator (or UISHOT_COOKIE)."""
    if os.environ.get("UISHOT_COOKIE"):
        return os.environ["UISHOT_COOKIE"]
    jar = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx))
    op.addheaders = [("User-Agent", "Mozilla/5.0 Chrome/130")]
    data = json.dumps({"username": os.environ["EMERGENCY_USER"], "password": os.environ["EMERGENCY_PASS"]}).encode()
    op.open(urllib.request.Request(base + "/api/login", data, {"Content-Type": "application/json"}))
    for c in jar:
        if c.name == "vpngw_session":
            return c.value
    raise SystemExit("local sign-in failed")


class WS:
    def __init__(self, url):
        hostport, path = url[len("ws://"):].split("/", 1)
        host, p = hostport.split(":")
        self.s = socket.create_connection((host, int(p)))
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        self.rest = buf.split(b"\r\n\r\n", 1)[1]
        self.id = 0
        self.events = []
    def _read(self, n):
        while len(self.rest) < n:
            chunk = self.s.recv(1 << 20)
            if not chunk: raise EOFError
            self.rest += chunk
        out, self.rest = self.rest[:n], self.rest[n:]
        return out
    def send(self, method, **params):
        self.id += 1
        data = json.dumps({"id": self.id, "method": method, "params": params}).encode()
        n = len(data)
        hdr = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else bytes([0x80 | 127]) + struct.pack(">Q", n)))
        mask = os.urandom(4)
        self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        return self.id
    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7F
            if n == 126: n = struct.unpack(">H", self._read(2))[0]
            elif n == 127: n = struct.unpack(">Q", self._read(8))[0]
            msg += self._read(n)
            if b1 & 0x80: return json.loads(msg)
    def call(self, method, **params):
        i = self.send(method, **params)
        while True:
            m = self.recv()
            if m.get("id") == i: return m.get("result", m.get("error"))
            self.events.append(m)


def main():
    base, outdir, pages = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3:] or [""]
    w, h = (int(x) for x in os.environ.get("UISHOT_SIZE", "1400x860").split("x"))
    token = login(base)
    os.makedirs(outdir, exist_ok=True)
    cid = subprocess.check_output(["docker", "run", "-d", "--rm", "--network", "host", IMAGE, SHELL, "--no-sandbox", "--hide-scrollbars",
                                   "--ignore-certificate-errors", "--remote-debugging-address=127.0.0.1", f"--remote-debugging-port={PORT}", "about:blank"]).decode().strip()
    try:
        for _ in range(100):
            try:
                targets = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json"))
                break
            except Exception:
                time.sleep(0.2)
        page = next(t for t in targets if t["type"] == "page")
        ws = WS(page["webSocketDebuggerUrl"])
        for m in ("Page.enable", "Runtime.enable", "Network.enable"):
            ws.call(m)
        ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
        ws.call("Network.setCookie", name="vpngw_session", value=token, url=base + "/", secure=True, httpOnly=True)
        if os.environ.get("UISHOT_THEME") == "light":
            ws.call("Page.addScriptToEvaluateOnNewDocument", source="localStorage.setItem('vpngw.theme','light')")
        for p in pages:
            name = (p.strip("/").replace("/", "_").replace("?", "_").replace("=", "_") or "portal") + ".png"
            ws.events = []
            ws.call("Page.navigate", url=f"{base}/{p}")
            end = time.time() + float(os.environ.get("UISHOT_WAIT", "3"))
            ws.s.settimeout(0.2)
            while time.time() < end:
                try:
                    ws.events.append(ws.recv())
                except socket.timeout:
                    pass
            js = os.environ.get("UISHOT_JS")
            if js:
                ws.s.settimeout(None)
                ws.call("Runtime.evaluate", expression=js, awaitPromise=True)
                end = time.time() + 2
                ws.s.settimeout(0.2)
                while time.time() < end:
                    try:
                        ws.events.append(ws.recv())
                    except socket.timeout:
                        pass
            ws.s.settimeout(None)
            for e in ws.events:
                if e.get("method") == "Runtime.exceptionThrown":
                    d = e["params"]["exceptionDetails"]
                    print(f"  {p or 'home'}: exception:", d.get("exception", {}).get("description", d["text"]))
                if e.get("method") == "Runtime.consoleAPICalled" and e["params"]["type"] in ("error", "warning"):
                    print(f"  {p or 'home'}: console:", [a.get("value", a.get("description")) for a in e["params"]["args"]])
            shot = ws.call("Page.captureScreenshot", format="png")
            path = os.path.join(outdir, name)
            with open(path, "wb") as f:
                f.write(base64.b64decode(shot["data"]))
            print(path)
    finally:
        subprocess.run(["docker", "kill", cid], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
