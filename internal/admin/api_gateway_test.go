package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"vpngw/internal/backend"
	"vpngw/internal/config"
	"vpngw/internal/tlsmgr"
)

// upload calls the API with a body (JSON unless contentType says otherwise).
func (s *signedIn) upload(method, url string, body io.Reader, contentType string, out any) int {
	req := httptest.NewRequest(method, url, body)
	req.AddCookie(&http.Cookie{Name: "vpngw_session", Value: s.token})
	req.Header.Set("X-CSRF-Token", s.csrf)
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	s.Mux.ServeHTTP(rec, req)
	if out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code
}

func (s *signedIn) sendJSON(method, url string, v any, out any) int {
	b, _ := json.Marshal(v)
	return s.upload(method, url, bytes.NewReader(b), "", out)
}

func setting(v SettingsView, key string) SettingView {
	for _, s := range v.Settings {
		if s.Key == key {
			return s
		}
	}
	return SettingView{}
}

func TestAPISettings(t *testing.T) {
	s := testSignedIn(t, 0)
	var v SettingsView
	if code := s.do("GET", "/api/settings", "", &v); code != http.StatusOK {
		t.Fatalf("settings: %d", code)
	}
	if len(v.Sections) == 0 || len(v.Settings) != len(config.Defs) {
		t.Fatalf("sections %d, settings %d", len(v.Sections), len(v.Settings))
	}
	// Secrets: whether they are set, never the value.
	pass := setting(v, "EMERGENCY_PASS")
	if pass.Value != "" || !pass.Set || pass.Origin != "env" || pass.Kind != "secret" {
		t.Fatalf("a secret from the environment: %+v", pass)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "emergency-pass") {
		t.Fatal("a secret's value is in the answer")
	}
	if p := setting(v, "VPN_POOLS"); p.Origin != "default" || p.Restart != "gateway" {
		t.Fatalf("VPN_POOLS: %+v", p)
	}
	if p := setting(v, "OPENVPN_PORT"); p.Restart != "part" {
		t.Fatalf("OPENVPN_PORT restarts OpenVPN only: %+v", p)
	}

	// A change is checked as a whole: one bad value saves nothing.
	var ref settingsRefusal
	code := s.sendJSON("PUT", "/api/settings", settingsChange{Set: map[string]string{"SESSION_LIMIT": "5", "OPENVPN_PORT": "99999", "PORTAL_HOSTNAME": "x.example"}}, &ref)
	if code != http.StatusBadRequest || ref.Fields["OPENVPN_PORT"] == "" || !strings.Contains(ref.Fields["PORTAL_HOSTNAME"], "environment") {
		t.Fatalf("a bad change: %d %+v", code, ref)
	}
	if s.Cfg.Int("SESSION_LIMIT") != 3 {
		t.Fatal("a refused change was applied in part")
	}
	if code := s.sendJSON("PUT", "/api/settings", settingsChange{Reset: []string{"EMERGENCY_PASS"}}, &ref); code != http.StatusBadRequest {
		t.Fatalf("a reset of an environment key: %d", code)
	}

	var res struct {
		Changed []string `json:"changed"`
		Pending []string `json:"pending"`
	}
	if code := s.sendJSON("PUT", "/api/settings", settingsChange{Set: map[string]string{"SESSION_LIMIT": "5", "VPN_POOLS": "10.77.0.0/24", "METRICS_TOKEN": "tok-123"}}, &res); code != http.StatusOK {
		t.Fatalf("save: %d", code)
	}
	if !slices.Equal(res.Changed, []string{"METRICS_TOKEN", "SESSION_LIMIT", "VPN_POOLS"}) || !slices.Equal(res.Pending, []string{"VPN_POOLS"}) {
		t.Fatalf("save: %+v", res)
	}
	if s.Cfg.Int("SESSION_LIMIT") != 5 {
		t.Fatal("not applied")
	}
	if stored, _ := s.Store.Settings(); stored["SESSION_LIMIT"] != "5" {
		t.Fatalf("not stored: %v", stored)
	}
	s.do("GET", "/api/settings", "", &v)
	if p := setting(v, "SESSION_LIMIT"); p.Origin != "panel" || p.Value != "5" {
		t.Fatalf("after save: %+v", p)
	}
	if p := setting(v, "METRICS_TOKEN"); p.Value != "" || !p.Set {
		t.Fatalf("a secret set in the panel: %+v", p)
	}
	if !slices.Equal(v.Pending, []string{"VPN_POOLS"}) {
		t.Fatalf("pending: %v", v.Pending)
	}

	// Back to the default: nothing pending again.
	if code := s.sendJSON("PUT", "/api/settings", settingsChange{Reset: []string{"VPN_POOLS", "SESSION_LIMIT"}}, &res); code != http.StatusOK || len(res.Pending) != 0 {
		t.Fatalf("reset: %d %+v", code, res)
	}
	if s.Cfg.Int("SESSION_LIMIT") != 3 {
		t.Fatal("reset not applied")
	}
}

func TestAPISettingsNeedRecentSignIn(t *testing.T) {
	s := testSignedIn(t, 24*time.Hour)
	var e apiErr
	if code := s.sendJSON("PUT", "/api/settings", settingsChange{Set: map[string]string{"SESSION_LIMIT": "5"}}, &e); code != http.StatusUnauthorized || !e.Reauth {
		t.Fatalf("an old sign-in: %d %+v", code, e)
	}
	if code := s.do("PUT", "/api/settings", "", &e); code != http.StatusForbidden {
		t.Fatalf("no CSRF: %d", code)
	}
}

func TestAPIConfigs(t *testing.T) {
	s := testSignedIn(t, 0)
	s.Configs = backend.NewConfigs(s.Store)
	s.Configs.Register(&backend.ConfigFile{Name: "test.conf", Backend: config.OpenVPN, Path: t.TempDir() + "/test.conf",
		Generate: func() (string, error) { return "a\nb\nc\n", nil }})
	var restarted []string
	s.Hooks.RestartBackend = func(p string) { restarted = append(restarted, p) }

	var list struct{ Configs []ConfigView }
	if s.do("GET", "/api/configs", "", &list); len(list.Configs) != 1 || list.Configs[0].Overridden {
		t.Fatalf("list: %+v", list)
	}
	if code := s.sendJSON("PUT", "/api/configs/test.conf", map[string]string{"content": "a\r\nB\r\nc\r\n"}, nil); code != http.StatusOK {
		t.Fatalf("save: %d", code)
	}
	var d ConfigDetail
	s.do("GET", "/api/configs/test.conf", "", &d)
	if !d.Overridden || d.UpdatedBy != "root" || d.Effective != "a\nB\nc\n" || d.Generated != "a\nb\nc\n" {
		t.Fatalf("after save: %+v", d)
	}
	var ops []string
	for _, l := range d.Diff {
		ops = append(ops, l.Op+l.Text)
	}
	if !slices.Equal(ops, []string{" a", "-b", "+B", " c", " "}) {
		t.Fatalf("diff: %q", ops)
	}
	if code := s.do("DELETE", "/api/configs/test.conf", s.csrf, nil); code != http.StatusOK {
		t.Fatalf("reset: %d", code)
	}
	s.do("GET", "/api/configs/test.conf", "", &d)
	if d.Overridden || len(d.Diff) != 0 {
		t.Fatalf("after reset: %+v", d)
	}
	// Saving the generated text is no override.
	s.sendJSON("PUT", "/api/configs/test.conf", map[string]string{"content": "a\nb\nc\n"}, nil)
	if s.do("GET", "/api/configs/test.conf", "", &d); d.Overridden {
		t.Fatal("the generated text saved as an override")
	}
	if !slices.Equal(restarted, []string{config.OpenVPN, config.OpenVPN, config.OpenVPN}) {
		t.Fatalf("restarts: %v", restarted)
	}
	if code := s.do("GET", "/api/configs/nope.conf", "", nil); code != http.StatusNotFound {
		t.Fatalf("unknown config: %d", code)
	}
}

func selfSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.test"}, DNSNames: []string{"vpn.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func TestAPICertificateMismatch(t *testing.T) {
	s := testSignedIn(t, 0)
	s.TLS = tlsmgr.New(s.Cfg)
	cert, _ := selfSigned(t)
	_, otherKey := selfSigned(t)
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	_ = mw.WriteField("cert", string(cert))
	fw, _ := mw.CreateFormFile("key", "tls.key")
	_, _ = fw.Write(otherKey)
	_ = mw.Close()
	var e apiErr
	if code := s.upload("POST", "/api/certificate", &b, mw.FormDataContentType(), &e); code != http.StatusBadRequest || !strings.Contains(e.Error, "do not match") {
		t.Fatalf("a key of another certificate: %d %+v", code, e)
	}
	if code := s.upload("POST", "/api/certificate", strings.NewReader("{}"), "", &e); code != http.StatusBadRequest {
		t.Fatalf("not a form: %d", code)
	}
}

func TestAPIUnblock(t *testing.T) {
	s := testSignedIn(t, 0)
	l := s.Core.Limiter()
	for range 20 {
		l.Fail("203.0.113.9", "", "")
	}
	var fw Firewall
	if s.do("GET", "/api/firewall", "", &fw); len(fw.Blocks) != 1 || fw.Blocks[0].Key != "203.0.113.9" {
		t.Fatalf("blocks: %+v", fw.Blocks)
	}
	if code := s.sendJSON("POST", "/api/firewall/unblock", map[string]string{"key": "198.51.100.1"}, nil); code != http.StatusNotFound {
		t.Fatalf("unblock of an address not blocked: %d", code)
	}
	if code := s.sendJSON("POST", "/api/firewall/unblock", map[string]string{"key": "203.0.113.9"}, nil); code != http.StatusOK {
		t.Fatalf("unblock: %d", code)
	}
	if blocked, _ := l.Blocked("203.0.113.9"); blocked {
		t.Fatal("still blocked")
	}
}

// A user blocked after wrong passwords shows in the list, on the user's
// page and among the problems, linked to the user; a block of a name nobody
// has only on the Firewall page.
func TestAPIUserBlocked(t *testing.T) {
	s := testSignedIn(t, 0)
	addUser(t, s.env.Store, "alice", `{}`)
	l := s.Core.Limiter()
	for range config.AuthFailLimit {
		l.Fail("user:alice", "alice", "203.0.113.9")
		l.Fail("user:admin", "admin", "198.51.100.7")
	}
	var list struct{ Users []APIUser }
	if s.do("GET", "/api/users", "", &list); len(list.Users) != 1 || list.Users[0].BlockedUntil.IsZero() {
		t.Fatalf("users: %+v", list.Users)
	}
	var d APIUserDetail
	if s.do("GET", "/api/users/alice", "", &d); len(d.Blocks) != 1 || d.Blocks[0].Key != "user:alice" || d.Blocks[0].Addrs[0] != "203.0.113.9" {
		t.Fatalf("user blocks: %+v", d.Blocks)
	}
	var sum Summary
	s.do("GET", "/api/summary", "", &sum)
	var found []Problem
	for _, p := range sum.Problems {
		if strings.Contains(p.Title, "blocked") {
			found = append(found, p)
		}
	}
	if len(found) != 1 || found[0].Link != "/admin/access/users/alice" || !strings.Contains(found[0].Detail, "203.0.113.9") {
		t.Fatalf("problems: %+v", found)
	}
	var fw Firewall
	if s.do("GET", "/api/firewall", "", &fw); len(fw.Blocks) != 2 {
		t.Fatalf("firewall blocks: %+v", fw.Blocks)
	}
}

func TestAPIServices(t *testing.T) {
	s := testSignedIn(t, 0)
	var v Services
	if code := s.do("GET", "/api/services", "", &v); code != http.StatusOK || !v.VPN || v.Processes == nil || v.Endpoints == nil {
		t.Fatalf("services: %d %+v", code, v)
	}
	if code := s.do("POST", "/api/services/nope/restart", s.csrf, nil); code != http.StatusNotFound {
		t.Fatalf("restart of no service: %d", code)
	}
	if code := s.do("POST", "/api/restart", s.csrf, nil); code != http.StatusNotImplemented {
		t.Fatalf("restart without a supervisor hook: %d", code)
	}
}

// An override made against an older generated config is stale: a problem,
// the difference between the generated configs, and a way to keep it.
func TestAPIConfigStale(t *testing.T) {
	s := testSignedIn(t, 0)
	s.Configs = backend.NewConfigs(s.Store)
	gen := "a\nb\nc\n"
	s.Configs.Register(&backend.ConfigFile{Name: "test.conf", Backend: config.OpenVPN, Path: t.TempDir() + "/test.conf",
		Generate: func() (string, error) { return gen, nil }})
	s.Hooks.RestartBackend = func(string) {}
	s.sendJSON("PUT", "/api/configs/test.conf", map[string]string{"content": "a\nB\nc\n"}, nil)
	var d ConfigDetail
	if s.do("GET", "/api/configs/test.conf", "", &d); d.Stale || len(d.BaseDiff) != 0 {
		t.Fatalf("fresh override: %+v", d)
	}
	gen = "a\nb\nc\nd\n" // a setting changed
	s.do("GET", "/api/configs/test.conf", "", &d)
	var ops []string
	for _, l := range d.BaseDiff {
		if l.Op != " " {
			ops = append(ops, l.Op+l.Text)
		}
	}
	if !d.Stale || !slices.Equal(ops, []string{"+d"}) || d.Effective != "a\nB\nc\n" {
		t.Fatalf("stale override: %+v (changes %q)", d, ops)
	}
	stale := func() bool {
		for _, p := range s.Admin.summary(context.Background()).Problems {
			if strings.Contains(p.Title, "test.conf is older than the generated config") {
				return true
			}
		}
		return false
	}
	if !stale() {
		t.Fatal("no problem for the stale override")
	}
	if code := s.do("POST", "/api/configs/test.conf/rebase", s.csrf, nil); code != http.StatusOK {
		t.Fatalf("rebase: %d", code)
	}
	d = ConfigDetail{}
	if s.do("GET", "/api/configs/test.conf", "", &d); d.Stale || d.Effective != "a\nB\nc\n" || stale() {
		t.Fatalf("kept override: %+v", d)
	}
	if code := s.do("POST", "/api/configs/nope.conf/rebase", s.csrf, nil); code != http.StatusNotFound {
		t.Fatalf("rebase of nothing: %d", code)
	}
}

// Settings vpngw derives or generates say so, with the value in use.
func TestSettingsAutomatic(t *testing.T) {
	s := testSignedIn(t, 0)
	var v SettingsView
	if code := s.do("GET", "/api/settings", "", &v); code != http.StatusOK {
		t.Fatalf("settings: %d", code)
	}
	got := map[string]SettingView{}
	for _, x := range v.Settings {
		got[x.Key] = x
	}
	if n := got["NODE_NAME"]; n.Origin != "auto" || !strings.Contains(n.Auto, s.Cfg.SiteName()) {
		t.Errorf("NODE_NAME: %+v", n)
	}
	if n := got["MASTER_KEY"]; n.Origin != "auto" {
		t.Errorf("MASTER_KEY: %+v", n)
	}
	if n := got["SESSION_LIMIT"]; n.Origin != "default" || n.Auto != "" {
		t.Errorf("SESSION_LIMIT: %+v", n)
	}
}
