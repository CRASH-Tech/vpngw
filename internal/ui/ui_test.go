package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterGuardsPages(t *testing.T) {
	mux := http.NewServeMux()
	guarded := 0
	Register(mux, func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { guarded++; h(w, r) }
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/ui", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("/ui: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/mesh/nodes", nil))
	if guarded != 1 {
		t.Fatalf("a page of the UI must pass the guard")
	}
	if Built() && rec.Code != http.StatusOK {
		t.Fatalf("/ui/mesh/nodes: %d", rec.Code)
	}
}
