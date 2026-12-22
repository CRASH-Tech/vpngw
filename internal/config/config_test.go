package config

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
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
	if err := c.Apply(map[string]*string{"SESSION_LIMIT": &v}); err == nil || c.Int("SESSION_LIMIT") != 5 {
		t.Fatal("a setting from the environment must be fixed")
	}
	c.SetOverrides(map[string]string{"SESSION_LIMIT": "9"})
	if c.Int("SESSION_LIMIT") != 5 {
		t.Fatal("environment must win over a stored value")
	}
	if err := c.Apply(map[string]*string{"OIDC_GRACE_PERIOD": &v}); err == nil {
		t.Fatal("invalid duration must be rejected")
	}
	g := "30m"
	if err := c.Apply(map[string]*string{"OIDC_GRACE_PERIOD": &g}); err != nil || c.Dur("OIDC_GRACE_PERIOD") != 30*time.Minute || len(changed) != 1 {
		t.Fatal("admin value must apply")
	}
	if err := c.Apply(map[string]*string{"OIDC_GRACE_PERIOD": nil}); err != nil || c.Dur("OIDC_GRACE_PERIOD") != 15*time.Minute {
		t.Fatal("reset must return to the default")
	}
	bad := "abc"
	if err := c.Apply(map[string]*string{"OIDC_MAX_CONCURRENCY": &bad}); err == nil {
		t.Fatal("invalid int must be rejected")
	}
	if c.Dur("OIDC_REVALIDATE_INTERVAL") != 5*time.Minute {
		t.Fatal("duration default")
	}
}

func TestPools(t *testing.T) {
	str := func(ps []netip.Prefix) string { return fmt.Sprint(ps) }
	p, err := ParsePools("")
	if err != nil || str(p[OpenVPN]) != "[10.250.0.0/18]" || str(p[IKEv2]) != "[10.250.0.0/18]" || len(p.Ranges()) != 1 {
		t.Fatalf("default: %v %v", p, err)
	}
	p, err = ParsePools("10.250.0.0/20, openvpn=10.99.0.0/24 10.99.1.5/24; ikev2=10.98.0.0/24")
	if err != nil || str(p[AnyConnect]) != "[10.250.0.0/20]" || str(p[OpenVPN]) != "[10.99.0.0/24 10.99.1.0/24]" || str(p[IKEv2]) != "[10.98.0.0/24]" {
		t.Fatalf("%v %v", p, err)
	}
	if r := p.Ranges(); len(r) != 4 {
		t.Fatalf("ranges %v", r)
	}
	if r, ok := p.Overlaps(netip.MustParsePrefix("10.99.1.128/25")); !ok || r.String() != "10.99.1.0/24" {
		t.Fatalf("overlaps %v %v", r, ok)
	}
	for _, bad := range []string{
		"openvpn=10.250.0.0/24, 10.250.0.0/16", // overlap
		"ftp=10.1.0.0/24",                      // unknown protocol
		"openvpn=10.1.0.0/24",                  // the others have none
		"10.1.0.0/30", "10.0.0.0/7", "fd00::/64", "x",
		"anyconnect=10.1.0.0/24, anyconnect=10.2.0.0/24, 10.3.0.0/24",
	} {
		if _, err := ParsePools(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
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

func TestCheckEnv(t *testing.T) {
	problems := CheckEnv([]string{
		"PATH=/usr/bin", "HOSTNAME=x", // not ours
		"OPENVPN_PROTO=tcp", "OPENVPN_PORT=444", "LOG_LEVEL=debug", // fine
		"OPENVPN_PORT=70000", "OPENVPN_PROTO=sctp", "LOG_LEVEL=loud", "ENABLE_IKEV2=yes", "OIDC_REVALIDATE_INTERVAL=5",
		"TUNNEL_TRANSPORT=quic", "TUNNEL_LISTEN=444", "EMERGENCY_ROUTES=10.0.0.0/33", "EMERGENCY_GATEWAY=bad name",
		"OPENVPN_PROTOCOL=tcp",             // typo
		"TUNNEL_PEER_X_SUBNETS=10.0.0.0/8", // checked by the tunnels package
	})
	want := []string{"OPENVPN_PORT: a port number", "OPENVPN_PROTO: udp or tcp", "LOG_LEVEL: debug, info", "ENABLE_IKEV2: true or false",
		"OIDC_REVALIDATE_INTERVAL: a duration", "TUNNEL_TRANSPORT: udp, aead or tls", "TUNNEL_LISTEN: host:port",
		"EMERGENCY_ROUTES:", "EMERGENCY_GATEWAY:", "unknown setting OPENVPN_PROTOCOL (did you mean OPENVPN_PROTO?)"}
	all := strings.Join(problems, "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
	if len(problems) != len(want) {
		t.Errorf("%d problems, want %d:\n%s", len(problems), len(want), all)
	}
}

func TestCheckEnvKubernetesServiceLinks(t *testing.T) {
	links := []string{"VPN_SERVICE_HOST=10.96.0.5", "VPN_SERVICE_PORT=443", "VPN_SERVICE_PORT_HTTPS=443", "VPN_PORT=tcp://10.96.0.5:443",
		"VPN_PORT_443_TCP=tcp://10.96.0.5:443", "VPN_PORT_443_TCP_PROTO=tcp", "VPN_PORT_443_TCP_PORT=443", "VPN_PORT_443_TCP_ADDR=10.96.0.5"}
	if p := CheckEnv(links); len(p) != len(links) {
		t.Fatalf("outside Kubernetes these look like typos: %v", p)
	}
	if p := CheckEnv(append(links, "KUBERNETES_SERVICE_HOST=10.96.0.1", "VPN_HOSTNMAE=x")); len(p) != 1 || !strings.Contains(p[0], "VPN_HOSTNMAE") {
		t.Fatalf("in Kubernetes service links are skipped, typos are not: %v", p)
	}
	// A Service named openvpn sets OPENVPN_PORT, which is a setting.
	p := CheckEnv([]string{"KUBERNETES_SERVICE_HOST=10.96.0.1", "OPENVPN_PORT=udp://10.96.0.7:1194"})
	if len(p) != 1 || !strings.Contains(p[0], "Service named openvpn") || !strings.Contains(p[0], "enableServiceLinks: false") {
		t.Fatalf("service link over a setting: %v", p)
	}
}

func TestSiteName(t *testing.T) {
	c := NewFromMap(map[string]string{"VPN_HOSTNAME": "gw-lat.example.com"})
	if c.SiteName() != "gw-lat" || !c.IsSelf("GW-LAT") || c.IsSelf("") {
		t.Fatalf("site name from the host name: %q", c.SiteName())
	}
	c = NewFromMap(map[string]string{"VPN_HOSTNAME": "gw-lat.example.com", "NODE_NAME": "LV-EXIT"})
	if c.SiteName() != "LV-EXIT" || !c.IsSelf("lv-exit") || c.IsSelf("KZ-EXIT") {
		t.Fatalf("NODE_NAME wins: %q", c.SiteName())
	}
}

func TestTunnelListenValues(t *testing.T) {
	d, _ := Lookup("TUNNEL_LISTEN")
	if d.Default != "0.0.0.0:444" {
		t.Fatalf("default %q", d.Default)
	}
	for _, v := range []string{"off", "OFF", "none", "0.0.0.0:444", ":444", "0.0.0.0:444, tls://0.0.0.0:8444", "aead://10.0.0.1:9000"} {
		if err := Validate(d, v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"444", "0.0.0.0:444, tls://x", "0.0.0.0:70000"} {
		if err := Validate(d, v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

// A secret setting comes from KEY_FILE when KEY is not set; KEY wins; an
// unreadable or invalid file is a problem; only secrets are read from files.
func TestSecretFiles(t *testing.T) {
	env := map[string]string{
		"EMERGENCY_PASS_FILE":     "/run/secrets/pass",
		"OIDC_CLIENT_SECRET":      "from-env",
		"OIDC_CLIENT_SECRET_FILE": "/run/secrets/oidc",
		"MASTER_KEY_FILE":         "/missing",
		"TUNNEL_JOIN_FILE":        "/run/secrets/join",
		"LOG_LEVEL_FILE":          "/run/secrets/level",
	}
	files := map[string]string{"/run/secrets/pass": "s3cret-pass\n", "/run/secrets/oidc": "from-file", "/run/secrets/join": "junk", "/run/secrets/level": "debug"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	c := newFromLookup(lookup, read)
	if v, src := c.Resolve("EMERGENCY_PASS"); v != "s3cret-pass" || src != SourceEnv {
		t.Fatalf("EMERGENCY_PASS %q %s", v, src)
	}
	if p, ok := c.File("EMERGENCY_PASS"); !ok || p != "/run/secrets/pass" {
		t.Fatalf("file %q %v", p, ok)
	}
	if c.Str("OIDC_CLIENT_SECRET") != "from-env" {
		t.Fatal("the file won over the variable")
	}
	if _, ok := c.File("OIDC_CLIENT_SECRET"); ok {
		t.Fatal("a value from the environment is said to come from a file")
	}
	if c.Str("LOG_LEVEL") != "info" {
		t.Fatal("a setting that is no secret was read from a file")
	}
	p := strings.Join(c.FileProblems(), "\n")
	if !strings.Contains(p, "MASTER_KEY_FILE") || c.Str("TUNNEL_JOIN") != "junk" { // a join string is checked with the tunnels
		t.Fatalf("problems %q", p)
	}
	environ := []string{"LOG_LEVEL_FILE=/x", "EMERGENCY_PASS_FILE=/run/secrets/pass"}
	if got := strings.Join(CheckEnv(environ), "\n"); !strings.Contains(got, "LOG_LEVEL_FILE: only secret settings") || strings.Contains(got, "EMERGENCY_PASS_FILE") {
		t.Fatalf("CheckEnv %q", got)
	}
}

func TestParseBandwidth(t *testing.T) {
	for in, want := range map[string][2]uint64{"": {0, 0}, "1G": {1e9, 1e9}, "500M/100M": {5e8, 1e8}, "100 Mbit/s": {1e8, 1e8}, "1.5g/20m": {15e8, 2e7}, "250000": {250000, 250000}, "10Mbps": {1e7, 1e7}} {
		d, u, err := ParseBandwidth(in)
		if err != nil || d != want[0] || u != want[1] {
			t.Errorf("ParseBandwidth(%q) = %d, %d, %v; want %v", in, d, u, err, want)
		}
	}
	for _, in := range []string{"fast", "0", "-1G", "1G/", "1G/x", "10"} {
		if _, _, err := ParseBandwidth(in); err == nil {
			t.Errorf("ParseBandwidth(%q) took it", in)
		}
		if ValidateSetting("TUNNEL_BANDWIDTH", in) == nil {
			t.Errorf("TUNNEL_BANDWIDTH=%q valid", in)
		}
	}
	for v, ok := range map[string]bool{"LV": true, "de": true, "": true, "LVA": false, "1A": false, "Ä": false} {
		if (ValidateSetting("NODE_COUNTRY", v) == nil) != ok {
			t.Errorf("NODE_COUNTRY=%q: valid %v", v, !ok)
		}
	}
}
