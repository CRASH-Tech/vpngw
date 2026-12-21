package portal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"vpngw/internal/config"
)

// Without single sign-on /login sends to the local sign-in, keeping where to return.
func TestLoginWithoutSSO(t *testing.T) {
	s := &Server{Deps: Deps{Cfg: config.NewFromMap(map[string]string{"PORTAL_HOSTNAME": "gw.example"})}}
	for ret, want := range map[string]string{
		"/ui/mesh/nodes":   "/login/local?return=%2Fui%2Fmesh%2Fnodes",
		"//evil.example/x": "/login/local?return=%2F",
		"":                 "/login/local",
	} {
		rec := httptest.NewRecorder()
		s.handleLogin(rec, httptest.NewRequest("GET", "/login?return="+ret, nil))
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("return %q: %d %q, want %q", ret, rec.Code, rec.Header().Get("Location"), want)
		}
	}
	if d := localLoginData("https://evil.example/"); d["Return"] != "/" {
		t.Errorf("a foreign return must become /: %v", d)
	}
}
