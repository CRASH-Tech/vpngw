package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"vpngw/internal/tunnels"
)

func TestExportEnv(t *testing.T) {
	s := withMesh(t)
	if err := s.Hooks.Tunnels.Save(tunnels.Peer{Name: "dc1", PublicKey: "Wj9cD3dHQwWnVYnS/9Fm7lNiUrGf3dL0IcyOqYo5tE0=", Endpoint: "dc1.example.com:444, tls://dc1.example.com:8444",
		Source: "admin"}); err != nil {
		t.Fatal(err)
	}
	seven := "7"
	_ = s.Store.SetSetting("SESSION_LIMIT", &seven, "root")
	s.Cfg.SetOverrides(map[string]string{"SESSION_LIMIT": "7"})

	code, body := s.send("GET", "/api/settings/export", "", nil)
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, body)
	}
	for _, want := range []string{
		"SESSION_LIMIT=7\n",
		"# EMERGENCY_PASS: set (a secret, left out)",
		"# TUNNEL_PRIVATE_KEY: generated (a secret, left out)",
		"TUNNEL_PEER_dc1_PUBLIC_KEY=Wj9cD3dHQwWnVYnS/9Fm7lNiUrGf3dL0IcyOqYo5tE0=",
		"TUNNEL_PEER_dc1_ENDPOINT='dc1.example.com:444, tls://dc1.example.com:8444'",
		"# TUNNEL_ADDRESS: automatic (10.255.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in\n%s", want, body)
		}
	}
	if strings.Contains(body, "PSK") || strings.Contains(body, "emergency-pass") || strings.Contains(body, "VPN_POOLS=") {
		t.Fatalf("a secret or a default in the export:\n%s", body)
	}
	// With secrets: a recent sign-in (withMesh signed in a minute ago).
	code, body = s.send("GET", "/api/settings/export?secrets=1", "", nil)
	if code != http.StatusOK || !strings.Contains(body, "TUNNEL_PRIVATE_KEY=") {
		t.Fatalf("export with secrets: %d\n%s", code, body)
	}
	old := testSignedIn(t, 24*time.Hour)
	old.Hooks.Tunnels = s.Hooks.Tunnels
	if code, body := old.send("GET", "/api/settings/export?secrets=1", "", nil); code != http.StatusUnauthorized || !strings.Contains(body, "reauth") {
		t.Fatalf("secrets without a recent sign-in: %d %s", code, body)
	}
}

// The generated metrics token: in the URL the panel shows after a recent
// sign-in, the same in the export with secrets, not without.
func TestMetricsURL(t *testing.T) {
	s := withMesh(t)
	code, body := s.send("GET", "/api/settings/metrics", "", nil)
	tok, err := s.Core.MetricsToken()
	if code != http.StatusOK || err != nil || len(tok) < 20 || !strings.Contains(body, "/metrics?token="+tok) || !strings.Contains(body, `"generated":true`) {
		t.Fatalf("metrics URL: %d %s (%v)", code, body, err)
	}
	if again, _ := s.Core.MetricsToken(); again != tok {
		t.Fatal("the generated token is not kept")
	}
	if _, body := s.send("GET", "/api/settings/export", "", nil); strings.Contains(body, tok) || !strings.Contains(body, "# METRICS_TOKEN: generated") {
		t.Fatalf("export without secrets:\n%s", body)
	}
	if _, body := s.send("GET", "/api/settings/export?secrets=1", "", nil); !strings.Contains(body, "METRICS_TOKEN="+tok) {
		t.Fatalf("export with secrets:\n%s", body)
	}
	old := testSignedIn(t, 24*time.Hour)
	if code, _ := old.send("GET", "/api/settings/metrics", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("without a recent sign-in: %d", code)
	}
}

func TestEnvQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":                "",
		"10.0.0.0/8":      "10.0.0.0/8",
		"a b":             "'a b'",
		"it's $x":         `"it's $$x"`,
		`say "hi" it's`:   `"say \"hi\" it's"`,
		"0.0.0.0/0 pin a": "'0.0.0.0/0 pin a'",
	} {
		if got := envQuote(in); got != want {
			t.Errorf("envQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
