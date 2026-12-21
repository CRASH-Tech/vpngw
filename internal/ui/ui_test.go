package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterServesTheApp(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	Register(mux)
	for _, p := range []string{"/", "/login", "/admin/", "/admin/mesh/nodes/vpn-test"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		want := http.StatusNotFound // a build without the UI says so
		if Built() {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", p, rec.Code, want)
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/session", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("the app must not shadow other routes: %d", rec.Code)
	}
}
