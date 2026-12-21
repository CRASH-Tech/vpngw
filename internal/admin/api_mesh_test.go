package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/secret"
	"vpngw/internal/tunnels"
)

// withMesh is a signed-in API with a tunnel manager whose node does not run.
func withMesh(t *testing.T) *signedIn {
	t.Helper()
	s := testSignedIn(t, time.Minute)
	box, _ := secret.NewBox(secret.RandomBytes(32))
	s.Hooks.Tunnels = &tunnels.Manager{Cfg: s.Cfg, Store: s.Store, Box: box}
	return s
}

// send calls the API with a JSON body; it returns the code and the raw answer.
func (s *signedIn) send(method, url, csrf string, body any) (int, string) {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, url, strings.NewReader(string(b)))
	req.AddCookie(&http.Cookie{Name: "vpngw_session", Value: s.token})
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	s.Mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestMeshAPIWithoutNode(t *testing.T) {
	s := testSignedIn(t, time.Minute)
	var out map[string]any
	if code := s.do("GET", "/api/mesh/nodes", "", &out); code != http.StatusNotFound || !strings.Contains(out["error"].(string), "does not run") {
		t.Fatalf("no mesh: %d %v", code, out)
	}
}

func TestMeshSelfAndNodes(t *testing.T) {
	s := withMesh(t)
	var self apiSelf
	if code := s.do("GET", "/api/mesh/self", "", &self); code != http.StatusOK {
		t.Fatalf("self: %d", code)
	}
	if self.Key == "" || self.KeyFrom != "generated" || self.Exports == nil || self.ExportsFrom != "default" || self.Panel != "https://vpn.test:8443/admin/" {
		t.Fatalf("self: %+v", self)
	}
	var nodes []apiNode
	if code := s.do("GET", "/api/mesh/nodes", "", &nodes); code != http.StatusOK || len(nodes) != 1 || !nodes[0].Self || nodes[0].Key != self.Key {
		t.Fatalf("nodes: %+v", nodes)
	}
}

func TestMeshLinksKeepSecrets(t *testing.T) {
	s := withMesh(t)
	k, _ := keys.GeneratePrivateKey()
	link := apiLinkForm{PublicKey: k.Public().String(), Endpoint: "dc1.example.com:444", PSK: "very-secret-psk"}
	if code, body := s.send("PUT", "/api/mesh/links/dc1", "", link); code != http.StatusForbidden {
		t.Fatalf("a change without CSRF: %d %s", code, body)
	}
	if code, body := s.send("PUT", "/api/mesh/links/dc1", s.csrf, link); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, body)
	}
	// Saved again without a PSK: the old one stays.
	link.PSK = ""
	link.Keepalive = 25
	if code, body := s.send("PUT", "/api/mesh/links/dc1", s.csrf, link); code != http.StatusOK {
		t.Fatalf("save again: %d %s", code, body)
	}
	code, body := s.send("GET", "/api/mesh/links", "", nil)
	if code != http.StatusOK || strings.Contains(body, "very-secret-psk") {
		t.Fatalf("links: %d %s", code, body)
	}
	var links apiLinks
	_ = json.Unmarshal([]byte(body), &links)
	if len(links.Links) != 1 || !links.Links[0].PSKSet || links.Links[0].Keepalive != 25 || links.Links[0].Iface == "" {
		t.Fatalf("links: %+v", links.Links)
	}
	for _, url := range []string{"/api/mesh/self", "/api/mesh/nodes", "/api/mesh/links/dc1/remote"} {
		if code, body := s.send("GET", url, "", nil); code != http.StatusOK || strings.Contains(body, "very-secret-psk") || strings.Contains(body, "PRIVATE") {
			t.Fatalf("%s: %d %s", url, code, body)
		}
	}
	if code, body := s.send("PUT", "/api/mesh/links/dc2", s.csrf, apiLinkForm{PublicKey: "bad"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a bad key: %d %s", code, body)
	}
	if code, body := s.send("POST", "/api/mesh/links/dc1/toggle", s.csrf, nil); code != http.StatusOK || !strings.Contains(body, "disabled") {
		t.Fatalf("toggle: %d %s", code, body)
	}
	if code, body := s.send("DELETE", "/api/mesh/links/dc1", s.csrf, nil); code != http.StatusOK {
		t.Fatalf("delete: %d %s", code, body)
	}
	if code, _ := s.send("DELETE", "/api/mesh/links/dc1", s.csrf, nil); code != http.StatusNotFound {
		t.Fatalf("delete again: %d", code)
	}
}

func TestMeshSettings(t *testing.T) {
	s := withMesh(t)
	if code, body := s.send("PUT", "/api/mesh/self/exports", s.csrf, map[string]string{"exports": "10.1.0.0/16 nonsense"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("bad exports: %d %s", code, body)
	}
	routed := "10.240.0.0/20"
	if code, body := s.send("PUT", "/api/mesh/self/exports", s.csrf, map[string]any{"exports": "10.1.0.0/16, 0.0.0.0/0", "acl": "dc1", "routed": routed}); code != http.StatusOK {
		t.Fatalf("exports: %d %s", code, body)
	}
	if s.Cfg.Str("TUNNEL_EXPORTS") != "10.1.0.0/16 0.0.0.0/0" || s.Cfg.Str("TUNNEL_EXPORT_ACL") != "dc1" || s.Cfg.Str("ROUTED_SOURCES") != routed {
		t.Fatalf("settings: %q %q %q", s.Cfg.Str("TUNNEL_EXPORTS"), s.Cfg.Str("TUNNEL_EXPORT_ACL"), s.Cfg.Str("ROUTED_SOURCES"))
	}
	var self apiSelf
	s.do("GET", "/api/mesh/self", "", &self)
	if self.ExportsFrom != "admin" || len(self.Exports) != 2 || self.Routed[0] != routed {
		t.Fatalf("self after: %+v", self)
	}
	if code, body := s.send("PUT", "/api/mesh/self/transit-gateway", s.csrf, map[string]any{"gateway": []string{"nowhere"}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a gateway that is no exit: %d %s", code, body)
	}
	if code, body := s.send("PUT", "/api/mesh/policy", s.csrf, map[string]string{"policy": "10.0.0.0/8 sideways dc1"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a bad rule: %d %s", code, body)
	}
	if code, body := s.send("PUT", "/api/mesh/policy", s.csrf, map[string]string{"policy": "0.0.0.0/0 failover dc1 dc2"}); code != http.StatusOK {
		t.Fatalf("a rule: %d %s", code, body)
	}
	var nets apiNetworks
	if code := s.do("GET", "/api/mesh/networks", "", &nets); code != http.StatusOK || nets.PolicyFrom != "admin" || len(nets.Networks) == 0 || !nets.Networks[0].Internet {
		t.Fatalf("networks: %d %+v", code, nets)
	}
}

func TestCoverage(t *testing.T) {
	p := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	for _, c := range []struct {
		ours, routed []netip.Prefix
		want         string
	}{
		{nil, p("10.0.0.0/8"), ""},
		{p("10.240.0.0/20"), nil, "nat"},
		{p("10.240.0.0/20"), p("10.240.0.0/16"), "routed"},
		{p("10.240.0.0/20", "10.221.0.0/24"), p("10.240.0.0/20"), "partly"},
		{p("10.240.0.0/20"), p("10.240.0.0/24"), "partly"},
	} {
		if got := coverage(c.ours, c.routed); got != c.want {
			t.Errorf("coverage(%v, %v) = %q, want %q", c.ours, c.routed, got, c.want)
		}
	}
}
