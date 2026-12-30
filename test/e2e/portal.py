#!/usr/bin/env python3
"""Small client for the vpngw portal and panel API, used by the e2e scripts.

  portal.py URL local USER PASS           sign in as the local administrator
  portal.py URL cookies FILE              reuse a Playwright storage state
then commands (chainable):
  password                                print the VPN password
  download KIND [LOGIN] OUT               save a profile (ovpn|ovpn-saved|mikrotik|ps1|mobileconfig|sswan|swanctl)
  kill IP                                 admin: disconnect a session
  revoke USER                             admin: disconnect a user, revoke the password
  reissue                                 reissue own password (prints the new one)
  sessions                                admin: print this node's sessions
  set KEY=VALUE                           admin: change a setting (KEY= puts it back to the default)
"""
import json
import sys
import urllib.parse

import requests
import urllib3

urllib3.disable_warnings()


class APIError(Exception):
    pass


class Portal:
    def __init__(self, url):
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self.s.verify = False
        self._csrf = None

    def get(self, path):
        r = self.s.get(self.url + path, allow_redirects=True)
        r.raise_for_status()
        return r

    def csrf(self):
        if self._csrf is None:
            self._csrf = self.s.get(self.url + "/api/session").json().get("csrf", "")
        return self._csrf

    def api(self, method, path, body=None):
        """A call of the JSON API; an answer with an error raises APIError."""
        headers = {"Accept": "application/json"}
        if method != "GET":
            headers["X-CSRF-Token"] = self.csrf()
        r = self.s.request(method, self.url + path, json=body, headers=headers)
        data = r.json() if r.headers.get("Content-Type", "").startswith("application/json") else {}
        if r.status_code >= 400:
            raise APIError("%s %s: %d %s" % (method, path, r.status_code, data.get("error", r.text[:200])))
        return data

    def local_login(self, user, pw):
        r = self.s.post(self.url + "/api/login", json={"username": user, "password": pw})
        if r.status_code != 200:
            raise SystemExit("local login failed: %s" % r.text)
        self._csrf = None

    def load_state(self, path):
        st = json.load(open(path))
        for c in st["cookies"]:
            self.s.cookies.set(c["name"], c["value"], domain=c["domain"], path=c["path"])
        self._csrf = None

    # --- the user's portal ---

    def me(self):
        return self.api("GET", "/api/me")

    def password(self):
        try:
            return self.api("GET", "/api/me/password")["password"]
        except APIError:
            return None

    def reissue(self):
        return self.api("POST", "/api/me/password")["message"]

    def rules(self):
        """The user's own rules with what they do: rules, notes, logins."""
        return self.api("GET", "/api/me/rules")

    def set_rules(self, rules):
        """Saves the user's rules ({"logins": [{"group", "entries", "own_dns"}]});
        rules with errors raise APIError (422)."""
        return self.api("PUT", "/api/me/rules", rules)

    def download(self, kind, login, out):
        me = self.me()
        host = me["endpoints"][0]["host"]
        q = {"ep": host}
        if kind == "ovpn-saved":
            kind, q["saved"] = "ovpn", "1"
        if login:
            ok = [l for l in me["logins"] if l["login"] == login and (kind in l["downloads"])]
            if not ok:
                raise SystemExit("no %s download for %s" % (kind, login))
            q = dict(login=login, **q)
        self.last_download = "/download/%s?%s" % (kind, urllib.parse.urlencode(q))
        r = self.get(self.last_download)
        open(out, "wb").write(r.content)
        print("saved", out, len(r.content), "bytes")

    # --- the admin panel ---

    def sessions(self):
        return self.api("GET", "/api/sessions")["sessions"]

    def disconnect(self, ip):
        return self.api("POST", "/api/sessions/%s/disconnect" % ip)["message"]

    def revoke(self, user):
        return self.api("POST", "/api/users/%s/revoke" % urllib.parse.quote(user))["message"]

    def settings(self, set=None, reset=None):
        """Changes settings; returns the answer (changed, pending, message)."""
        return self.api("PUT", "/api/settings", {"set": set or {}, "reset": reset or []})

    def setting(self, key):
        for s in self.api("GET", "/api/settings")["settings"]:
            if s["key"] == key:
                return s
        return None

    def blocks(self):
        return [b["key"] for b in self.api("GET", "/api/firewall")["blocks"]]

    def unblock(self, key):
        return self.api("POST", "/api/firewall/unblock", {"key": key})["message"]

    def node_name(self):
        return self.api("GET", "/api/mesh/self")["name"]


def main():
    args = sys.argv[1:]
    p = Portal(args.pop(0))
    mode = args.pop(0)
    if mode == "local":
        p.local_login(args.pop(0), args.pop(0))
    elif mode == "cookies":
        p.load_state(args.pop(0))
    while args:
        cmd = args.pop(0)
        if cmd == "password":
            print(p.password())
        elif cmd == "download":
            kind = args.pop(0)
            login = args.pop(0) if kind != "ovpn" else ""
            p.download(kind, login, args.pop(0))
        elif cmd == "kill":
            print(p.disconnect(args.pop(0)))
        elif cmd == "revoke":
            print(p.revoke(args.pop(0)))
        elif cmd == "reissue":
            print(p.reissue())
            print(p.password())
        elif cmd == "sessions":
            for s in p.sessions():
                print(" | ".join(str(s.get(k, "")) for k in ("proto", "login", "from", "addr", "state", "in", "out")))
        elif cmd == "set":
            k, _, v = args.pop(0).partition("=")
            print(p.settings(reset=[k]) if v == "" else p.settings(set={k: v}))
        else:
            raise SystemExit("unknown command " + cmd)


if __name__ == "__main__":
    main()
