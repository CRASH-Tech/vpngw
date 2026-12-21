#!/usr/bin/env python3
"""Sign in to the vpngw portal through Authentik's flow executor API, without
a browser (playwright is not needed). Returns a requests session holding the
portal's cookie.

    from authentik_login import portal_login
    s = portal_login("https://vpn.example.com:8443", user, password)
    page = s.get("https://vpn.example.com:8443/").text

Handles the identification, password, user-login and consent stages; any
other stage (MFA, captcha) stops with its name.
"""
import re, urllib.parse, requests, urllib3
urllib3.disable_warnings()

def portal_login(portal, user, password, ua="Mozilla/5.0"):
    s = requests.Session(); s.verify = False; s.headers["User-Agent"] = ua
    r = s.get(portal.rstrip("/") + "/oidc/login", allow_redirects=True)
    for _ in range(10):
        u = urllib.parse.urlparse(r.url)
        if r.url.startswith(portal.rstrip("/")) and "/oidc/" not in u.path and "/login" not in u.path:
            return s
        m = re.match(r"/if/flow/([^/]+)/", u.path)
        if not m:
            raise SystemExit("unexpected page %s" % r.url)
        base = "%s://%s" % (u.scheme, u.netloc)
        api = base + "/api/v3/flows/executor/%s/?query=%s" % (m.group(1), urllib.parse.quote(u.query))
        ch = s.get(api).json()
        for _ in range(10):
            comp = ch.get("component")
            if comp == "xak-flow-redirect":
                r = s.get(urllib.parse.urljoin(base, ch["to"]), allow_redirects=True)
                break
            if comp == "ak-stage-identification":
                body = {"component": comp, "uid_field": user}
                if ch.get("password_fields"):
                    body["password"] = password
            elif comp == "ak-stage-password":
                body = {"component": comp, "password": password}
            elif comp == "ak-stage-user-login":
                body = {"component": comp, "remember_me": False}
            elif comp == "ak-stage-consent":
                body = {"component": comp, "token": ch.get("token", "")}
            else:
                raise SystemExit("unhandled stage %s: %s" % (comp, str(ch)[:300]))
            ch = s.post(api, json=body).json()
        else:
            raise SystemExit("flow did not finish")
    raise SystemExit("too many redirects")
