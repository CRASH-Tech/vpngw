package config

import (
	"testing"
	"time"
)

func TestResolveOrder(t *testing.T) {
	c := NewFromMap(map[string]string{"SESSION_LIMIT": "5"})
	if v, src := c.Resolve("SESSION_LIMIT"); v != "5" || src != SourceEnv {
		t.Fatalf("env: %s %s", v, src)
	}
	if v, src := c.Resolve("OIDC_GRACE_PERIOD"); v != "15m" || src != SourceDefault {
		t.Fatalf("default: %s %s", v, src)
	}
	var changed []string
	c.OnChange(func(k []string) { changed = k })
	v := "7"
	if err := c.Apply(map[string]*string{"SESSION_LIMIT": &v}); err != nil {
		t.Fatal(err)
	}
	if c.Int("SESSION_LIMIT") != 7 || len(changed) != 1 {
		t.Fatal("admin override must win")
	}
	if err := c.Apply(map[string]*string{"SESSION_LIMIT": nil}); err != nil || c.Int("SESSION_LIMIT") != 5 {
		t.Fatal("reset must return to env")
	}
	bad := "abc"
	if err := c.Apply(map[string]*string{"SESSION_LIMIT": &bad}); err == nil {
		t.Fatal("invalid int must be rejected")
	}
	if c.Dur("OIDC_REVALIDATE_INTERVAL") != 5*time.Minute {
		t.Fatal("duration default")
	}
}

func TestPools(t *testing.T) {
	p, err := ParsePools("openvpn=10.99.0.0/24")
	if err != nil || p[OpenVPN].String() != "10.99.0.0/24" || p[AnyConnect].String() != "10.250.0.0/20" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ParsePools("openvpn=10.250.0.0/24"); err == nil {
		t.Fatal("overlapping pools must be rejected")
	}
	if _, err := ParsePools("ftp=10.1.0.0/24"); err == nil {
		t.Fatal("unknown protocol must be rejected")
	}
}

func TestPortalURL(t *testing.T) {
	c := NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.x", "PORTAL_HOSTNAME": "vpn.x", "OIDC_ISSUER": "https://idp"})
	if c.PortalURL() != "https://vpn.x:8443" {
		t.Fatal(c.PortalURL())
	}
	c = NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.x", "PORTAL_HOSTNAME": "portal.x", "OIDC_ISSUER": "https://idp"})
	if c.PortalURL() != "https://portal.x" {
		t.Fatal(c.PortalURL())
	}
}

func TestEndpoints(t *testing.T) {
	c := NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.x", "VPN_ENDPOINTS": "Riga=VPN-Riga.x, vpn2.x, vpn.x, Main=vpn.x, 192.0.2.10"})
	eps := c.Endpoints()
	if len(eps) != 4 || eps[0] != (Endpoint{"Main", "vpn.x"}) || eps[1] != (Endpoint{"Riga", "vpn-riga.x"}) || eps[3].Host != "192.0.2.10" {
		t.Fatalf("%+v", eps)
	}
	for _, bad := range []string{"a b", "x=", "ex ample.com", "::1"} {
		if _, err := ParseEndpoints(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestTunnelsOnlyMode(t *testing.T) {
	c := NewFromMap(map[string]string{"PORTAL_HOSTNAME": "gw.x", "EMERGENCY_USER": "a", "EMERGENCY_PASS": "b"})
	if c.VPNEnabled() || len(c.CheckRequired()) != 0 || c.Str("VPN_HOSTNAME") != "gw.x" || c.PortalURL() != "https://gw.x:8443" {
		t.Fatalf("tunnels-only: vpn=%v missing=%v url=%s", c.VPNEnabled(), c.CheckRequired(), c.PortalURL())
	}
	c = NewFromMap(map[string]string{"PORTAL_HOSTNAME": "gw.x", "EMERGENCY_USER": "a", "EMERGENCY_PASS": "b", "OIDC_ISSUER": "https://idp"})
	if !c.VPNEnabled() || len(c.CheckRequired()) != 3 || c.PortalURL() != "https://gw.x:8443" {
		t.Fatalf("vpn: missing=%v url=%s", c.CheckRequired(), c.PortalURL())
	}
}
