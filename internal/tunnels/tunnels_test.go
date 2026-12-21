package tunnels

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/policy"
	"vpngw/internal/secret"
	"vpngw/internal/store"
)

func newManager(t *testing.T, settings ...string) *Manager {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secret.NewBox(secret.RandomBytes(32))
	env := map[string]string{"VPN_HOSTNAME": "vpn.example.com", "TUNNEL_ADDRESS": "10.255.250.1"}
	for i := 0; i+1 < len(settings); i += 2 {
		env[settings[i]] = settings[i+1]
	}
	return &Manager{Cfg: config.NewFromMap(env), Store: st, Box: box}
}

func pub(t *testing.T) string {
	k, _ := keys.GeneratePrivateKey()
	return k.Public().String()
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestIfaceName(t *testing.T) {
	for in, want := range map[string]string{"lat": "gp-lat", "DC_Riga": "gp-dc-riga", "very-long-site-name": "gp-very-long-si"} {
		if got := IfaceName(in); got != want || len(got) > 15 {
			t.Errorf("IfaceName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPeers(t *testing.T) {
	m := newManager(t, "TUNNEL_PSK", "default-psk")
	t.Setenv("TUNNEL_PEER_ENVDC_PUBLIC_KEY", pub(t))
	p := Peer{Name: "lat", PublicKey: pub(t), Endpoint: "203.0.113.10:444", PSK: "secret", Source: "admin"}
	if err := m.Validate(p); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	peers := m.Peers()
	if len(peers) != 2 || peers[0].Source != "env" || peers[1].PSK != "secret" {
		t.Fatalf("peers %+v", peers)
	}
	// For the node: interface, PSK (TUNNEL_PSK by default), endpoints with
	// the default transport.
	mp := m.meshPeers(peers)
	if mp[0].Interface != "gp-envdc" || mp[0].PSK != mesh.DerivePSK("default-psk") || mp[1].PSK != mesh.DerivePSK("secret") ||
		len(mp[1].Endpoints) != 1 || mp[1].Endpoints[0] != (mesh.Endpoint{Transport: "udp", Addr: "203.0.113.10:444"}) {
		t.Fatalf("mesh peers %+v", mp)
	}
	multi := Peer{Name: "multi", PublicKey: pub(t), Endpoint: "dc.example.com:444, tls://dc2.example.com:8444", Transport: "aead"}
	if err := m.Validate(multi); err != nil {
		t.Fatal(err)
	}
	if eps, _ := multi.Endpoints("udp"); len(eps) != 2 || eps[0].Transport != "aead" || eps[1] != (mesh.Endpoint{Transport: "tls", Addr: "dc2.example.com:8444"}) {
		t.Fatalf("endpoints %+v", eps)
	}
	if len(m.meshPeers([]Peer{{Name: "off", PublicKey: pub(t), Disabled: true}})) != 0 {
		t.Fatal("disabled site given to the node")
	}
	for _, b := range []Peer{
		{Name: "x y", PublicKey: pub(t)},
		{Name: "envdc", PublicKey: pub(t)},
		{Name: "dup", PublicKey: p.PublicKey},
		{Name: "key", PublicKey: "bad"},
		{Name: "self", PublicKey: m.PublicKey()},
		{Name: "ep", PublicKey: pub(t), Endpoint: "dc.example.com"},
		{Name: "ep2", PublicKey: pub(t), Endpoint: "quic://dc.example.com:444"},
		{Name: "ep3", PublicKey: pub(t), Endpoint: ":444"},
	} {
		if err := m.Validate(b); err == nil {
			t.Errorf("site %q must be rejected", b.Name)
		}
	}
}

// Routes, exits and allowances come from the mesh's nodes.
func TestRoutingFromNodes(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16 0.0.0.0/0", "TUNNEL_EXPORT_ACL", "SITE1 SITE3")
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Self: true, Exports: []netip.Prefix{pfx("10.1.0.0/16"), pfx("0.0.0.0/0")}},
			{Name: "SITE1", Iface: "gp-site1", Reachable: true, Cost: 30, AllowsUs: true, Exit: true, Addr: netip.MustParseAddr("10.255.7.1"),
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.200.0.0/24"), pfx("0.0.0.0/0")}},
			{Name: "SITE2", Iface: "gp-site2", Reachable: true, Cost: 20, AllowsUs: true,
				Exports: []netip.Prefix{pfx("10.202.0.0/24"), pfx("10.200.0.0/24"), pfx("10.1.0.0/16")}},
			{Name: "SITE3", Iface: "gp-site3", Reachable: false, AllowsUs: true, Exports: []netip.Prefix{pfx("10.203.0.0/24")}},
			{Name: "SITE4", Iface: "gp-site4", Reachable: true, AllowsUs: false, Exit: true, Exports: []netip.Prefix{pfx("10.204.0.0/24")}},
		}
	}
	got := map[string]string{}
	pl := m.Planner()
	for _, h := range pl.Plan("alice", nil) {
		if h.Overlay {
			if h.Prefix != pfx("10.255.7.1/32") || h.Dev != "gp-site1" {
				t.Errorf("overlay route %+v", h)
			}
			continue
		}
		v := h.Node + "/" + h.Dev + "/" + strings.Join(h.Order, ",")
		if h.Drop {
			v += "/drop"
		}
		if h.Host {
			v += "/host"
		}
		got[h.Prefix.String()] = v
	}
	want := map[string]string{
		"0.0.0.0/0":     "vpn//vpn/host",       // the internet without a rule: this host
		"10.1.0.0/16":   "vpn//vpn,SITE2/host", // our own network stays here, also when SITE2 offers it
		"10.201.0.0/24": "SITE1/gp-site1/SITE1",
		"10.202.0.0/24": "SITE2/gp-site2/SITE2",
		"10.203.0.0/24": "SITE3//SITE3/drop", // unreachable: dropped, never elsewhere
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("route %s = %q, want %q", k, got[k], v)
		}
	}
	// Two nodes with the same network: clients are balanced over them.
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		for _, h := range pl.Plan(strings.Repeat("u", i+1), nil) {
			if h.Prefix == pfx("10.200.0.0/24") {
				seen[h.Node] = true
			}
		}
	}
	if !seen["SITE1"] || !seen["SITE2"] || len(seen) != 2 {
		t.Fatalf("10.200.0.0/24 balanced over SITE1 and SITE2: %v", seen)
	}
	if _, ok := got["10.204.0.0/24"]; ok {
		t.Fatal("SITE4 does not admit us")
	}
	if e := m.Exits(); len(e) != 1 || e[0] != "SITE1" {
		t.Fatalf("exits %v (SITE4 does not admit us)", e)
	}
	if f, ok := m.Find("gp-site1"); !ok || f.Name != "SITE1" || !f.Exit || !f.Reachable {
		t.Fatalf("find by interface: %+v", f)
	}
	if f, ok := m.Find("site2"); !ok || f.Exit {
		t.Fatalf("SITE2 is no exit: %+v", f)
	}
	if _, ok := m.Find("vpn"); ok {
		t.Fatal("this node is not a gateway target")
	}
	// Our exports, for the nodes our ACL admits; the exit gives the
	// internet, not the private networks we did not export.
	allow := map[string]bool{}
	for _, a := range m.Allowances() {
		allow[a.Dev+" "+a.Prefix.String()] = true
	}
	for _, want := range []string{"gp-site1 10.1.0.0/16", "gp-site1 8.0.0.0/7", "gp-site1 11.0.0.0/8", "gp-site1 192.0.0.0/9", "gp-site3 10.1.0.0/16"} {
		if !allow[want] {
			t.Errorf("allowances lack %s: %v", want, allow)
		}
	}
	for _, not := range []string{"gp-site2 10.1.0.0/16", "gp-site1 0.0.0.0/0", "gp-site1 10.0.0.0/8", "gp-site1 192.168.0.0/16", "gp-site1 172.16.0.0/12"} {
		if allow[not] {
			t.Errorf("allowances have %s", not)
		}
	}
	for _, a := range m.Allowances() {
		for _, p := range privateNets {
			if a.Prefix.Overlaps(p) && a.Prefix != pfx("10.1.0.0/16") {
				t.Errorf("%s overlaps the private %s", a.Prefix, p)
			}
		}
	}
	if ln := m.LocalNetworks(); len(ln) != 1 || ln[0] != pfx("10.1.0.0/16") {
		t.Fatalf("local networks %v", ln)
	}
}

func TestNodeAddress(t *testing.T) {
	m := newManager(t)
	m.Cfg = config.NewFromMap(map[string]string{})
	a, auto := m.NodeAddress()
	if !auto || a.Bits() != 32 || a.Addr().As4()[0] != 10 || a.Addr().As4()[1] != 255 || a.Addr().As4()[3] == 0 || a.Addr().As4()[3] == 255 {
		t.Fatalf("automatic address %v", a)
	}
	if b, _ := m.NodeAddress(); b != a {
		t.Fatal("automatic address must be stable")
	}
	m.Cfg = config.NewFromMap(map[string]string{"TUNNEL_ADDRESS": "10.255.9.9/32"})
	if a, auto := m.NodeAddress(); auto || a.String() != "10.255.9.9/32" {
		t.Fatalf("set address %v", a)
	}
}

func TestNodeConfig(t *testing.T) {
	m := newManager(t, "TUNNEL_LISTEN", "0.0.0.0:444, tls://:8444", "TUNNEL_EXPORTS", "10.1.0.0/16", "NODE_NAME", "GW-1")
	cfg, err := m.nodeConfig()
	if err != nil || cfg.Address.String() != "10.255.250.1/32" || len(cfg.Listen) != 2 || cfg.DeadAfter != 5*time.Second ||
		cfg.Name != "GW-1" || len(cfg.Exports) != 1 || len(cfg.Public) != 2 || cfg.Public[1] != "tls://vpn.example.com:8444" {
		t.Fatalf("node config %+v %v", cfg, err)
	}
	rc := m.RemoteConfig(Peer{Name: "lat"})
	for _, want := range []string{`TUNNEL_PEER_GW_1_PUBLIC_KEY: ` + m.PublicKey(), `TUNNEL_PEER_GW_1_ENDPOINT: "udp://vpn.example.com:444, tls://vpn.example.com:8444"`,
		"TUNNEL_PSK: \"<the shared PSK>\"\n", "TUNNEL_EXPORTS"} {
		if !strings.Contains(rc, want) {
			t.Errorf("remote config lacks %q:\n%s", want, rc)
		}
	}
	if strings.Contains(rc, "SUBNETS") || strings.Contains(rc, "ALLOW") {
		t.Errorf("remote config mirrors networks:\n%s", rc)
	}
}

func TestNewKey(t *testing.T) {
	m := newManager(t)
	dc1Key := pub(t)
	old := m.PublicKey()
	pub, changes, err := m.NewKey(context.Background())
	if err != nil || pub == old || m.PublicKey() != pub || len(changes) != 0 {
		t.Fatalf("new key: %v %q %q %+v", err, old, pub, changes)
	}
	if m.prevKey() != old {
		t.Fatalf("previous key %q, want %q", m.prevKey(), old)
	}
	if cfg, _ := m.nodeConfig(); cfg.PrevKey != old {
		t.Fatalf("the record does not name the previous key: %q", cfg.PrevKey)
	}
	// Without a running node every neighbour is down: not told.
	if err := m.Save(Peer{Name: "dc1", PublicKey: dc1Key, Source: "admin"}); err != nil {
		t.Fatal(err)
	}
	if ch, err := m.CheckNewKey(context.Background()); err != nil || len(ch) != 1 || !ch[0].Down || ch[0].OK {
		t.Fatalf("check without a node: %v %+v", err, ch)
	}
	k, _ := keys.GeneratePrivateKey()
	m.Cfg = config.NewFromMap(map[string]string{"TUNNEL_PRIVATE_KEY": k.String()})
	if !m.KeyConfigured() {
		t.Fatal("key from TUNNEL_PRIVATE_KEY")
	}
	if _, _, err := m.NewKey(context.Background()); err == nil {
		t.Fatal("a configured key must not be replaced")
	}
}

// A neighbour's new key: stored for a neighbour from the database (with
// its path MTU), refused for one from the environment.
func TestHandleRekey(t *testing.T) {
	m := newManager(t)
	var journal []string
	m.Audit = func(level, msg string) { journal = append(journal, msg) }
	oldK, _ := keys.GeneratePrivateKey()
	newK, _ := keys.GeneratePrivateKey()
	envK, _ := keys.GeneratePrivateKey()
	t.Setenv("TUNNEL_PEER_ENVDC_PUBLIC_KEY", envK.Public().String())
	if err := m.Save(Peer{Name: "dc1", PublicKey: oldK.Public().String(), PSK: "link-psk", Source: "admin"}); err != nil {
		t.Fatal(err)
	}
	m.keepPathMTU(oldK.Public(), "dc1", 1200)
	if why, _ := m.handleRekey("ENVDC", envK.Public(), newK.Public(), false); !strings.Contains(why, "set TUNNEL_PEER_ENVDC_PUBLIC_KEY there") {
		t.Fatalf("env neighbour: %q", why)
	}
	if why, _ := m.handleRekey("x", newK.Public(), oldK.Public(), false); why == "" {
		t.Fatal("an unknown neighbour's key was taken")
	}
	if why, _ := m.handleRekey("dc1", oldK.Public(), envK.Public(), true); !strings.Contains(why, "ENVDC's here") {
		t.Fatalf("another neighbour's key: %q", why)
	}
	why, done := m.handleRekey("dc1", oldK.Public(), newK.Public(), false)
	if why != "" || done != nil {
		t.Fatalf("check: %q %v", why, done != nil)
	}
	why, done = m.handleRekey("dc1", oldK.Public(), newK.Public(), true)
	if why != "" || done == nil {
		t.Fatalf("apply: %q", why)
	}
	done()
	var got Peer
	for _, p := range m.Peers() {
		if p.Name == "dc1" {
			got = p
		}
	}
	if got.PublicKey != newK.Public().String() || got.PSK != "link-psk" {
		t.Fatalf("stored %+v", got)
	}
	if m.knownPathMTU(newK.Public()) != 1200 {
		t.Fatal("the path MTU did not follow the key")
	}
	if len(journal) != 1 || !strings.Contains(journal[0], "neighbour dc1 has a new key") {
		t.Fatalf("journal %q", journal)
	}
}

func TestCheckEnv(t *testing.T) {
	pools := []netip.Prefix{pfx("10.250.0.0/16")}
	key := pub(t)
	t.Setenv("TUNNEL_PEER_GOOD_PUBLIC_KEY", key)
	t.Setenv("TUNNEL_PEER_GOOD_ENDPOINT", "dc.example.com:444")
	cfg := config.NewFromMap(map[string]string{"TUNNEL_EXPORTS": "10.1.0.0/16 0.0.0.0/0"})
	if p := CheckEnv(cfg, pools); len(p) != 0 {
		t.Fatalf("valid environment: %v", p)
	}
	t.Setenv("TUNNEL_PEER_DUP_PUBLIC_KEY", key)
	t.Setenv("TUNNEL_PEER_BAD_PUBLIC_KEY", "nope")
	t.Setenv("TUNNEL_PEER_BAD_DISABLED", "yes")
	t.Setenv("TUNNEL_PEER_BAD_KEEPALIVE", "-1")
	t.Setenv("TUNNEL_PEER_GOOD_ENDPONT", "x:1")
	t.Setenv("TUNNEL_PEER_GOOD_SUBNETS", "10.4.0.0/16")
	t.Setenv("TUNNEL_PEER_GOOD_EXIT", "true")
	t.Setenv("TUNNEL_PEER_NOKEY_ENDPOINT", "dc.example.com:444")
	cfg = config.NewFromMap(map[string]string{"TUNNEL_LISTEN": "0.0.0.0", "TUNNEL_EXPORTS": "10.250.1.0/24", "TUNNEL_ADDRESS": "nope"})
	all := strings.Join(CheckEnv(cfg, pools), "\n")
	for _, w := range []string{
		"TUNNEL_PEER_GOOD: public key already used by site DUP",
		"TUNNEL_PEER_BAD_DISABLED: true or false", "TUNNEL_PEER_BAD_KEEPALIVE: seconds",
		"unknown setting TUNNEL_PEER_GOOD_ENDPONT (did you mean TUNNEL_PEER_GOOD_ENDPOINT?)",
		"TUNNEL_PEER_GOOD_SUBNETS: no longer used: each site announces its networks itself",
		"TUNNEL_PEER_GOOD_EXIT: no longer used: an internet exit exports 0.0.0.0/0",
		"TUNNEL_PEER_NOKEY_PUBLIC_KEY: required",
		"TUNNEL_LISTEN: 0.0.0.0: need host:port",
		"TUNNEL_EXPORTS: 10.250.1.0/24 overlaps the VPN pool",
		"TUNNEL_ADDRESS: an IPv4 address",
	} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
}

func TestFailbackHold(t *testing.T) {
	m := newManager(t, "TUNNEL_POLICY", "10.20.0.0/16 failover dc1 dc2", "TUNNEL_FAILBACK_HOLD", "1h")
	dc1 := true
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Self: true},
			{Name: "dc1", Iface: "gp-dc1", Reachable: dc1, AllowsUs: true, Exports: []netip.Prefix{pfx("10.20.0.0/16")}},
			{Name: "dc2", Iface: "gp-dc2", Reachable: true, AllowsUs: true, Exports: []netip.Prefix{pfx("10.20.0.0/16")}},
		}
	}
	exit := func() string {
		for _, h := range m.Planner().Plan("u", nil) {
			if h.Prefix == pfx("10.20.0.0/16") {
				return h.Node
			}
		}
		return ""
	}
	if e := exit(); e != "dc1" {
		t.Fatalf("first in order, up from the start (no hold): %s", e)
	}
	dc1 = false
	if e := exit(); e != "dc2" {
		t.Fatalf("failover: %s", e)
	}
	dc1 = true
	if e := exit(); e != "dc2" {
		t.Fatalf("dc1 is back but holds for TUNNEL_FAILBACK_HOLD: %s", e)
	}
	m.amu.Lock()
	m.avail["dc1"].upAt = time.Now().Add(-2 * time.Hour)
	m.amu.Unlock()
	if e := exit(); e != "dc1" {
		t.Fatalf("failback after the hold: %s", e)
	}
	ex := m.Planner().Exits()
	for _, e := range ex {
		if e.Prefix == pfx("10.20.0.0/16") && (e.Mode != "failover" || len(e.Candidates) != 2 || e.Candidates[0].Name != "dc1") {
			t.Fatalf("exits for the panel: %+v", e)
		}
	}
	// A rule naming an unknown node is reported.
	if p := m.Planner().RuleProblems(m.Rules()); len(p) != 0 {
		t.Fatalf("no problems: %v", p)
	}
	rs, _ := policy.ParseRules("0.0.0.0/0 pin nowhere-node; 10.99.0.0/16 pin dc1")
	if p := m.Planner().RuleProblems(rs); len(p) != 2 {
		t.Fatalf("problems: %v", p)
	}
}
