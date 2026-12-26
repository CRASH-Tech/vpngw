package portal

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/store"
	"vpngw/internal/testutil"
	"vpngw/internal/tlsmgr"
)

func testServer(t *testing.T) (*Server, *testutil.Env) {
	t.Helper()
	env := testutil.NewEnv(t, nil)
	s, err := New(Deps{Core: env.Core, Cfg: env.Cfg, Store: env.Store})
	if err != nil {
		t.Fatal(err)
	}
	return s, env
}

// client keeps the cookies of one browser.
type client struct {
	s       *Server
	cookies map[string]*http.Cookie
	csrf    string
}

func (c *client) do(method, url, body string, out any) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for _, k := range c.cookies {
		req.AddCookie(k)
	}
	rec := httptest.NewRecorder()
	c.s.Mux.ServeHTTP(rec, req)
	for _, k := range rec.Result().Cookies() {
		if k.MaxAge < 0 {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k
		}
	}
	if out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/admin/mesh/nodes": "/admin/mesh/nodes", "//evil.example/x": "/", "https://evil.example/": "/", "": "/", "/\\evil": "/",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestLocalLogin(t *testing.T) {
	s, _ := testServer(t)
	c := &client{s: s, cookies: map[string]*http.Cookie{}}
	var e map[string]string
	if rec := c.do("POST", "/api/login", `{"username":"root","password":"wrong"}`, &e); rec.Code != http.StatusUnauthorized || e["error"] == "" {
		t.Fatalf("a wrong password: %d %v", rec.Code, e)
	}
	if rec := c.do("POST", "/api/login", "username=root&password=emergency-pass", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("a form post (no JSON) is refused: %d", rec.Code)
	}
	var ok map[string]string
	if rec := c.do("POST", "/api/login", `{"username":"root","password":"emergency-pass","return":"//evil.example/"}`, &ok); rec.Code != http.StatusOK || ok["return"] != "/" {
		t.Fatalf("sign-in: %d %v", rec.Code, ok)
	}
	if c.cookies[sessionCookie] == nil {
		t.Fatal("no session cookie")
	}
	var me Me
	if rec := c.do("GET", "/api/me", "", &me); rec.Code != http.StatusOK || !me.Emergency || !me.Admin || me.Password != nil {
		t.Fatalf("me: %d %+v", rec.Code, me)
	}
	if rec := c.do("GET", "/api/me/password", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("the local administrator has no VPN password to show: %d", rec.Code)
	}
	var st LoginState
	c.do("GET", "/api/login", "", &st)
	if !st.SignedIn || !st.VPN {
		t.Fatalf("login state: %+v", st)
	}
}

func TestLocalLoginBlocks(t *testing.T) {
	s, _ := testServer(t)
	c := &client{s: s, cookies: map[string]*http.Cookie{}}
	limit := config.AuthFailLimit
	for range limit {
		c.do("POST", "/api/login", `{"username":"root","password":"wrong"}`, nil)
	}
	if rec := c.do("POST", "/api/login", `{"username":"root","password":"emergency-pass"}`, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures the address is blocked: %d", limit, rec.Code)
	}
}

func TestLoginErrorShownOnce(t *testing.T) {
	s, _ := testServer(t)
	c := &client{s: s, cookies: map[string]*http.Cookie{}}
	rec := c.do("GET", "/oidc/callback?state=x&code=y", "", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?error=1" {
		t.Fatalf("a callback without its request: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var st LoginState
	c.do("GET", "/api/login", "", &st)
	if !strings.Contains(st.Error, "expired") {
		t.Fatalf("the reason: %+v", st)
	}
	st = LoginState{}
	c.do("GET", "/api/login", "", &st)
	if st.Error != "" {
		t.Fatalf("the reason is shown once: %q", st.Error)
	}
}

func TestLoginWithoutSSO(t *testing.T) {
	s := &Server{Deps: Deps{Cfg: config.NewFromMap(map[string]string{"PORTAL_HOSTNAME": "gw.example"})}}
	rec := httptest.NewRecorder()
	s.handleLogin(rec, httptest.NewRequest("GET", "/oidc/login", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?error=1" {
		t.Fatalf("no SSO: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// signIn makes a web session of an IdP user (the callback's result).
func signIn(t *testing.T, s *Server, u *store.User) *client {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := s.startSession(rec, u.ID, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	c := &client{s: s, cookies: map[string]*http.Cookie{}}
	for _, k := range rec.Result().Cookies() {
		c.cookies[k.Name] = k
	}
	var info struct{ CSRF string }
	ws, _ := s.Store.WebSession(hashToken(c.cookies[sessionCookie].Value))
	info.CSRF = ws.CSRF
	c.csrf = info.CSRF
	return c
}

func TestMe(t *testing.T) {
	s, env := testServer(t)
	u, pw := env.Login(t)
	c := signIn(t, s, u)
	var me Me
	if rec := c.do("GET", "/api/me", "", &me); rec.Code != http.StatusOK {
		t.Fatalf("me: %d", rec.Code)
	}
	if me.Username != u.Username || me.Password == nil || !me.Password.Active || len(me.Endpoints) == 0 || me.Sessions == nil || me.Logins == nil {
		t.Fatalf("me: %+v", me)
	}
	raw, _ := json.Marshal(me)
	if strings.Contains(string(raw), pw) {
		t.Fatal("/api/me carries the password")
	}
	var got map[string]string
	if c.do("GET", "/api/me/password", "", &got); got["password"] != pw {
		t.Fatalf("password: %v", got)
	}
	if rec := c.do("POST", "/api/me/sessions/10.250.0.9/disconnect", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("a session not of this user: %d", rec.Code)
	}
	csrf := c.csrf
	c.csrf = ""
	if rec := c.do("POST", "/api/me/password", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("a reissue without CSRF: %d", rec.Code)
	}
	c.csrf = csrf
	if rec := c.do("POST", "/api/me/password", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("reissue: %d", rec.Code)
	}
	if c.do("GET", "/api/me/password", "", &got); got["password"] == pw || got["password"] == "" {
		t.Fatal("the password did not change")
	}
	anon := &client{s: s, cookies: map[string]*http.Cookie{}}
	var e map[string]string
	if rec := anon.do("GET", "/api/me", "", &e); rec.Code != http.StatusUnauthorized || e["login"] != "/login" {
		t.Fatalf("without a session: %d %v", rec.Code, e)
	}
	if rec := anon.do("GET", "/download/ovpn", "", nil); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?return=") {
		t.Fatalf("a download without a session goes to sign in: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// The .mobileconfig opens by the page's profile link without a session
// (Safari after another browser on iOS); nothing else does.
func TestProfileLink(t *testing.T) {
	s, env := testServer(t)
	s.TLS = tlsmgr.New(s.Cfg) // the IKEv2 identity: the host name
	u, _ := env.Login(t)
	c := signIn(t, s, u)
	var me Me
	if c.do("GET", "/api/me", "", &me); me.ProfileLink == "" {
		t.Fatal("no profile link")
	}
	anon := &client{s: s, cookies: map[string]*http.Cookie{}}
	t.Run("serves the .mobileconfig", func(t *testing.T) {
		rec := anon.do("GET", "/download/mobileconfig?login="+u.Username+"&t="+me.ProfileLink, "", nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
			t.Fatalf("%d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
	})
	t.Run("not another kind", func(t *testing.T) {
		if rec := anon.do("GET", "/download/ovpn?t="+me.ProfileLink, "", nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%d", rec.Code)
		}
	})
	t.Run("not another user's login", func(t *testing.T) {
		if rec := anon.do("GET", "/download/mobileconfig?login=bob&t="+me.ProfileLink, "", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%d", rec.Code)
		}
	})
	t.Run("a bad or expired link signs in, and comes back without it", func(t *testing.T) {
		expired, _ := json.Marshal(profileLink{User: u.ID, Expires: time.Now().Add(-time.Minute).Unix()})
		for _, tok := range []string{"garbage", base64.RawURLEncoding.EncodeToString(s.Core.Box.Seal(expired, linkAD))} {
			rec := anon.do("GET", "/download/mobileconfig?login="+u.Username+"&t="+tok, "", nil)
			if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login?return=") || strings.Contains(loc, "t%3D") {
				t.Fatalf("%d %q", rec.Code, loc)
			}
		}
	})
}

func TestRulesAPI(t *testing.T) {
	s, env := testServer(t)
	u, _ := env.Login(t)
	c := signIn(t, s, u)
	var got meRules
	if rec := c.do("GET", "/api/me/rules", "", &got); rec.Code != http.StatusOK || !got.Rules.IsZero() || len(got.Logins) != 3 {
		t.Fatalf("no rules: %d %+v", rec.Code, got)
	}
	good := `{"logins":[{"group":"","entries":["!192.168.1.0/24"]},{"group":"vpn-internet","entries":["youtube.com","googlevideo.com"]}]}`
	got = meRules{}
	if rec := c.do("POST", "/api/me/rules/preview", good, &got); rec.Code != http.StatusOK || len(got.Notes) != 0 {
		t.Fatalf("preview: %d %+v", rec.Code, got)
	}
	var inet meLogin
	for _, l := range got.Logins {
		if l.Group == "vpn-internet" {
			inet = l
		}
	}
	if !inet.Only || inet.Internet || inet.FullTunnel || len(inet.DNS) != 1 || len(inet.Networks) != 0 {
		t.Fatalf("the whitelisted login: %+v", inet)
	}
	if got = (meRules{}); c.do("GET", "/api/me/rules", "", &got) != nil && !got.Rules.IsZero() {
		t.Fatal("a preview saved the rules")
	}
	bad := `{"logins":[{"group":"vpn-dc1","entries":["172.16.0.0/12"]}]}`
	got = meRules{}
	if rec := c.do("PUT", "/api/me/rules", bad, &got); rec.Code != http.StatusUnprocessableEntity || got.Error == "" || len(got.Notes) != 2 || !got.Notes[0].Error {
		t.Fatalf("rules with errors: %d %+v", rec.Code, got)
	}
	if rec := c.do("PUT", "/api/me/rules", `{"bogus":1}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown fields: %d", rec.Code)
	}
	got = meRules{}
	if rec := c.do("PUT", "/api/me/rules", good, &got); rec.Code != http.StatusOK || got.Message == "" {
		t.Fatalf("save: %d %+v", rec.Code, got)
	}
	var me Me
	c.do("GET", "/api/me", "", &me)
	for _, l := range me.Logins {
		switch l.Group {
		case "":
			if strings.Join(l.Excluded, ",") != "" || l.Internet {
				t.Errorf("plain login: %+v", l)
			}
		case "vpn-dc1":
			if len(l.Excluded) != 0 || len(l.Networks) == 0 {
				t.Errorf("dc login: %+v", l)
			}
		case "vpn-internet":
			if !l.Only || strings.Join(l.Names, ",") != "googlevideo.com,youtube.com" || len(l.Excluded) != 0 {
				t.Errorf("internet login: %+v", l)
			}
		}
	}
	if c.do("GET", "/api/me/rules", "", &got); len(got.Rules.Exclude) != 0 || len(got.Rules.Logins) != 2 {
		t.Fatalf("saved: %+v", got.Rules)
	}
	// The internet less excluded names: the gateway's DNS, the nearest exit.
	excl := `{"logins":[{"group":"vpn-internet","entries":["!*.ru"]}]}`
	if rec := c.do("PUT", "/api/me/rules", excl, &got); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %+v", rec.Code, got)
	}
	me = Me{}
	c.do("GET", "/api/me", "", &me)
	for _, l := range me.Logins {
		if l.Group == "vpn-internet" && (!l.DNSGateway || l.Exit == "" || !l.Internet || strings.Join(l.Names, ",") != "!ru") {
			t.Errorf("internet login less names: %+v", l)
		}
	}
}
