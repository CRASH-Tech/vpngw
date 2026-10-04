package tunnels

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"vpngw/internal/config"
	"vpngw/internal/goproxy/keys"
	"vpngw/internal/secret"
	"vpngw/internal/store"
)

func newManager(t *testing.T) *Manager {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secret.NewBox(secret.RandomBytes(32))
	cfg := config.NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.example.com"})
	return &Manager{Cfg: cfg, Store: st, Box: box, Dir: t.TempDir()}
}

func pub(t *testing.T) string {
	k, _ := keys.GeneratePrivateKey()
	return k.Public().String()
}

func TestIfaceName(t *testing.T) {
	for in, want := range map[string]string{"lat": "gp-lat", "DC_Riga": "gp-dc-riga", "very-long-site-name": "gp-very-long-si"} {
		if got := IfaceName(in); got != want || len(got) > 15 {
			t.Errorf("IfaceName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPeersAndRoutes(t *testing.T) {
	m := newManager(t)
	t.Setenv("TUNNEL_PEER_ENVDC_PUBLIC_KEY", pub(t))
	t.Setenv("TUNNEL_PEER_ENVDC_SUBNETS", "10.7.0.0/16, 10.8.0.0/24")
	t.Setenv("TUNNEL_PEER_ENVDC_EXIT", "true")
	pools := []netip.Prefix{netip.MustParsePrefix("10.250.0.0/16")}
	p := Peer{Name: "lat", PublicKey: pub(t), Endpoint: "89.218.33.238:444", PSK: "secret", NAT: true,
		Subnets: []netip.Prefix{netip.MustParsePrefix("10.6.0.0/16")}, Source: "admin"}
	if err := m.Validate(p, pools); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	peers := m.Peers()
	if len(peers) != 2 || peers[0].Source != "env" || !peers[0].NAT || !peers[0].Exit || peers[1].PSK != "secret" {
		t.Fatalf("peers %+v", peers)
	}
	routes := m.Routes()
	if len(routes) != 3 || routes[0].Prefix.String() != "10.6.0.0/16" || routes[0].Dev != "gp-lat" {
		t.Fatalf("routes %+v", routes)
	}
	if f, ok := m.Find("LAT"); !ok || f.Interface() != "gp-lat" {
		t.Fatal("find by name is case-insensitive")
	}
	// Conversion for goproxy: own interface, exit accepts any source.
	gp := goproxyPeers(peers, true)
	if gp[0].Interface != "gp-envdc" || !strings.Contains(strings.Join(gp[0].Routes, " "), "0.0.0.0/0") || gp[1].Routes[0] != "10.6.0.0/16" {
		t.Fatalf("goproxy peers %+v", gp)
	}

	bad := []Peer{
		{Name: "x y", PublicKey: pub(t), Subnets: p.Subnets},
		{Name: "dup", PublicKey: pub(t), Subnets: []netip.Prefix{netip.MustParsePrefix("10.6.0.0/16")}},
		{Name: "pool", PublicKey: pub(t), Subnets: []netip.Prefix{netip.MustParsePrefix("10.250.1.0/24")}},
		{Name: "nothing", PublicKey: pub(t)},
		{Name: "envdc", PublicKey: pub(t), Exit: true},
		{Name: "key", PublicKey: "bad", Exit: true},
	}
	for _, b := range bad {
		if err := m.Validate(b, pools); err == nil {
			t.Errorf("peer %q must be rejected", b.Name)
		}
	}
}

func TestNodeKeyPersisted(t *testing.T) {
	m := newManager(t)
	k1 := m.PublicKey()
	if k1 == "" || m.PublicKey() != k1 {
		t.Fatal("generated key must persist")
	}
	cfg, err := m.nodeConfig()
	if err != nil || cfg.PushRoutes != "false" || cfg.InterfaceName != "gp0" || cfg.Transport != "udp" {
		t.Fatalf("node config %+v %v", cfg, err)
	}
	if !strings.Contains(m.RemoteConfig(Peer{Name: "lat", NAT: true}, "vpn.example.com:444"), "_ROUTES=10.255.250.1/32") {
		t.Fatal("remote config must list the node address")
	}
}
