package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpngw/internal/portal"
	"vpngw/internal/store"
	"vpngw/internal/testutil"
)

// signedIn is an admin API with a session of the emergency admin, signed
// in authAge ago.
type signedIn struct {
	*Admin
	env   *testutil.Env
	token string
	csrf  string
}

func testSignedIn(t *testing.T, authAge time.Duration) *signedIn {
	t.Helper()
	env := testutil.NewEnv(t, nil)
	s := &portal.Server{Deps: portal.Deps{Core: env.Core, Cfg: env.Cfg, Store: env.Store, Version: "v-test"}, Mux: http.NewServeMux()}
	a := &Admin{Server: s}
	a.registerAPI()
	token := "test-session-token"
	h := sha256.Sum256([]byte(token))
	ws := &store.WebSession{ID: hex.EncodeToString(h[:]), Emergency: true, CSRF: "test-csrf", AuthTime: time.Now().Add(-authAge),
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := env.Store.CreateWebSession(ws); err != nil {
		t.Fatal(err)
	}
	return &signedIn{a, env, token, ws.CSRF}
}

// do calls the API; csrf "" leaves the header out.
func (s *signedIn) do(method, url, csrf string, out any) int {
	req := httptest.NewRequest(method, url, nil)
	req.AddCookie(&http.Cookie{Name: "vpngw_session", Value: s.token})
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	s.Mux.ServeHTTP(rec, req)
	if out != nil {
		_ = json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code
}

func addUser(t *testing.T, st *store.Store, name string, claim string) *store.User {
	t.Helper()
	u := &store.User{Sub: "sub-" + name, Username: name, Email: name + "@example.com", Groups: []string{"vpn-dc1"}, VPNClaim: claim,
		Status: store.StatusActive, PwHash: "x", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := st.SaveUser(u); err != nil {
		t.Fatal(err)
	}
	got, err := st.UserByUsername(name)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAPIAccessGates(t *testing.T) {
	s := testSignedIn(t, 0)
	var e apiErr
	if code := s.do("POST", "/api/sessions/10.250.0.2/disconnect", "", &e); code != http.StatusForbidden || !strings.Contains(e.Error, "CSRF") {
		t.Fatalf("a change without CSRF: %d %+v", code, e)
	}
	if code := s.do("POST", "/api/sessions/10.250.0.2/disconnect", s.csrf, &e); code != http.StatusNotFound {
		t.Fatalf("disconnect of no session: %d %+v", code, e)
	}
	if code := s.do("GET", "/api/sessions/nonsense", "", &e); code != http.StatusBadRequest {
		t.Fatalf("check of a bad address: %d %+v", code, e)
	}

	stale := testSignedIn(t, 24*time.Hour)
	addUser(t, stale.env.Store, "alice", "")
	if code := stale.do("POST", "/api/users/alice/revoke", stale.csrf, &e); code != http.StatusUnauthorized || !e.Reauth {
		t.Fatalf("a change with an old sign-in: %d %+v", code, e)
	}
}

func TestAPISessionsAndUsers(t *testing.T) {
	s := testSignedIn(t, 0)
	var live liveSessions
	if code := s.do("GET", "/api/sessions", "", &live); code != http.StatusOK || live.Sessions == nil || live.Totals.Count != 0 {
		t.Fatalf("sessions: %d %+v", code, live)
	}
	var mesh meshSessions
	if code := s.do("GET", "/api/mesh/sessions", "", &mesh); code != http.StatusOK || mesh.Sessions == nil || mesh.Errors == nil {
		t.Fatalf("mesh sessions without a mesh: %d %+v", code, mesh)
	}

	u := addUser(t, s.env.Store, "alice", `{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16"]}}`)
	if err := s.env.Store.AddTraffic(u.ID, time.Now(), 1000, 2000); err != nil {
		t.Fatal(err)
	}
	var list struct{ Users []APIUser }
	if code := s.do("GET", "/api/users", "", &list); code != http.StatusOK || len(list.Users) != 1 {
		t.Fatalf("users: %d %+v", code, list)
	}
	if got := list.Users[0]; got.Name != "alice" || got.Status != "active" || got.Day != [2]int64{1000, 2000} || len(got.Groups) != 1 {
		t.Fatalf("user row: %+v", got)
	}

	var d APIUserDetail
	if code := s.do("GET", "/api/users/alice", "", &d); code != http.StatusOK {
		t.Fatalf("user: %d", code)
	}
	if len(d.Logins) == 0 || d.Logins[0].Profile == nil || d.Logins[0].Profile.Networks[0] != "10.4.0.0/16" || d.Claim == "" {
		t.Fatalf("user detail: %+v", d)
	}
	var e apiErr
	if code := s.do("GET", "/api/users/bob", "", &e); code != http.StatusNotFound {
		t.Fatalf("no such user: %d %+v", code, e)
	}

	var tr TrafficSeries
	if code := s.do("GET", "/api/users/alice/traffic", "", &tr); code != http.StatusOK || len(tr.Hours) != 48 || len(tr.Days) != 30 {
		t.Fatalf("traffic: %d %d hours %d days", code, len(tr.Hours), len(tr.Days))
	}
	if last := tr.Hours[47]; last.In != 1000 || last.Out != 2000 {
		t.Fatalf("this hour's bucket: %+v", last)
	}
	if code := s.do("GET", "/api/traffic", "", &tr); code != http.StatusOK || tr.Days[29].In != 1000 {
		t.Fatalf("node traffic: %d %+v", code, tr.Days[29])
	}

	if code := s.do("POST", "/api/users/alice/revoke", s.csrf, nil); code != http.StatusOK {
		t.Fatalf("revoke: %d", code)
	}
	if got, _ := s.env.Store.UserByUsername("alice"); got.Status != store.StatusRevoked {
		t.Fatalf("revoked user's status: %s", got.Status)
	}
}

func TestAPIJournal(t *testing.T) {
	s := testSignedIn(t, 0)
	for i := 0; i < 3; i++ {
		s.env.Core.Audit("info", "portal.login", "", "alice", "", "198.51.100.1", "signed in")
	}
	s.env.Core.Audit("warn", "vpn.denied", "", "bob", "openvpn", "198.51.100.2", "refused")
	var p journalPage
	if code := s.do("GET", "/api/journal?user=alice&limit=2", "", &p); code != http.StatusOK || len(p.Entries) != 2 || p.Before == 0 {
		t.Fatalf("first page: %d %+v", code, p)
	}
	if len(p.Events) == 0 || len(p.Protocols) != 3 {
		t.Fatalf("filters: %+v %+v", p.Events, p.Protocols)
	}
	var next journalPage
	s.do("GET", "/api/journal?user=alice&limit=2&before="+itoa(p.Before), "", &next)
	if len(next.Entries) != 1 || next.Before != 0 || next.Entries[0].User != "alice" {
		t.Fatalf("second page: %+v", next)
	}
	var denied journalPage
	s.do("GET", "/api/journal?event=vpn.denied", "", &denied)
	if len(denied.Entries) != 1 || denied.Entries[0].Protocol != "openvpn" || denied.Entries[0].Level != "warn" {
		t.Fatalf("by event: %+v", denied)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestSeriesFillsBuckets(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 30, 0, 0, time.UTC)
	pts := []store.TrafficPoint{{TS: time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC), RX: 5, TX: 7}}
	got := series(pts, 48, time.Hour, now)
	if len(got) != 48 || !got[47].TS.Equal(time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)) || got[45].RX != 5 || got[46].RX != 0 {
		t.Fatalf("hours: last %v, [45] %+v", got[47].TS, got[45])
	}
	days := series([]store.TrafficPoint{{TS: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), TX: 9}}, 30, 24*time.Hour, now)
	if len(days) != 30 || days[28].TX != 9 || !days[29].TS.Equal(time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("days: %+v %+v", days[28], days[29])
	}
}

func TestAPIGroups(t *testing.T) {
	s := testSignedIn(t, 0)
	addUser(t, s.env.Store, "alice", `{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16"],"vpnPool":"10.77.0.0/24"},"vpn-lat":{"vpnRoutes":["10.5.0.0/16"]}}`)
	addUser(t, s.env.Store, "bob", `{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16"],"vpnPool":"10.77.0.0/24"}}`)
	var list []apiGroupBrief
	if code := s.do("GET", "/api/groups", "", &list); code != http.StatusOK || len(list) != 2 {
		t.Fatalf("groups: %d %+v", code, list)
	}
	if g := list[0]; g.Name != "vpn-dc1" || g.Members != 2 || g.Active != 2 || g.Pool != "10.77.0.0/24" || g.Networks != 1 {
		t.Fatalf("group row: %+v", g)
	}
	var d apiGroupDetail
	if code := s.do("GET", "/api/groups/VPN-DC1", "", &d); code != http.StatusOK {
		t.Fatalf("group: %d", code)
	}
	if d.Profile == nil || d.Profile.Networks[0] != "10.4.0.0/16" || len(d.Members) != 2 || len(d.PoolSource) != 1 || d.PoolSource[0].String() != "10.77.0.0/24" {
		t.Fatalf("group detail: %+v", d)
	}
	var lat apiGroupDetail
	s.do("GET", "/api/groups/vpn-lat", "", &lat)
	if len(lat.PoolSource) == 0 || lat.PoolSource[0].String() != "10.250.0.0/18" {
		t.Fatalf("site pools for a group without vpnPool: %+v", lat.PoolSource)
	}
	var e apiErr
	if code := s.do("GET", "/api/groups/nobody", "", &e); code != http.StatusNotFound {
		t.Fatalf("no such group: %d %+v", code, e)
	}
}
