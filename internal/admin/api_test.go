package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"vpngw/internal/config"
	"vpngw/internal/portal"
)

func testAPI(env map[string]string) *Admin {
	s := &portal.Server{Deps: portal.Deps{Cfg: config.NewFromMap(env), Version: "v-test"}, Mux: http.NewServeMux()}
	a := &Admin{Server: s}
	a.registerAPI()
	return a
}

func call(a *Admin, method, url string) (int, map[string]any) {
	rec := httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(method, url, nil))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAPIWithoutSession(t *testing.T) {
	a := testAPI(map[string]string{"PORTAL_HOSTNAME": "gw.example", "NODE_NAME": "gw"})
	code, out := call(a, "GET", "/api/summary")
	if code != http.StatusUnauthorized || out["login"] != "/login" {
		t.Fatalf("summary without a session: %d %v", code, out)
	}
	code, out = call(a, "GET", "/api/no-such-thing")
	if code != http.StatusNotFound || out["error"] == nil {
		t.Fatalf("unknown call: %d %v", code, out)
	}
	code, out = call(a, "GET", "/api/session")
	if code != http.StatusOK || out["signed_in"] != false || out["node"] != "gw" || out["version"] != "v-test" {
		t.Fatalf("session: %d %v", code, out)
	}
}

func TestSummaryProblems(t *testing.T) {
	a := testAPI(map[string]string{})
	s := a.summary(context.Background())
	found := false
	for _, p := range s.Problems {
		if p.Page == "settings" && p.Severity == "error" && p.Title == "Setting PORTAL_HOSTNAME is missing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a missing required setting is a problem of Settings: %+v", s.Problems)
	}
	if s.Pools == nil || s.Problems == nil {
		t.Fatal("lists must be [] in JSON, not null")
	}
}
