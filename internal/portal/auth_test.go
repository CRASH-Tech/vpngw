package portal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/store"
	"vpngw/internal/testutil"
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
	s, env := testServer(t)
	c := &client{s: s, cookies: map[string]*http.Cookie{}}
	limit := env.Cfg.Int("AUTH_FAIL_LIMIT")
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
	if err := s.startSession(rec, u.ID, false, time.Now(), ""); err != nil {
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
