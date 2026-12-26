package tunnels

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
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
	m := newManager(t)
	t.Setenv("TUNNEL_PEER_ENVDC_PUBLIC_KEY", pub(t))
	p := Peer{Name: "lat", PublicKey: pub(t), Endpoint: "203.0.113.10:444", Source: "admin"}
	if err := m.Validate(p); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	peers := m.Peers()
	if len(peers) != 2 || peers[0].Source != "env" || peers[1].Source != "admin" {
		t.Fatalf("peers %+v", peers)
	}
	// For the node: interface, endpoints with the default transport.
	mp := m.meshPeers(peers)
	if mp[0].Interface != "gp-envdc" ||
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
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16 0.0.0.0/0")
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Self: true, Exports: []netip.Prefix{pfx("10.1.0.0/16"), pfx("0.0.0.0/0")}},
			{Name: "SITE1", Iface: "gp-site1", Reachable: true, Cost: 30, Exit: true, Addr: netip.MustParseAddr("10.255.7.1"),
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.200.0.0/24"), pfx("0.0.0.0/0")}},
			{Name: "SITE2", Iface: "gp-site2", Reachable: true, Cost: 20,
				Exports: []netip.Prefix{pfx("10.202.0.0/24"), pfx("10.200.0.0/24"), pfx("10.1.0.0/16")}},
			{Name: "SITE3", Iface: "gp-site3", Reachable: false, Exports: []netip.Prefix{pfx("10.203.0.0/24")}},
			{Name: "SITE4", Iface: "gp-site4", Reachable: true, Exit: true, Exports: []netip.Prefix{pfx("10.204.0.0/24"), pfx("10.200.0.0/24"), pfx("0.0.0.0/0")},
				Backup: []netip.Prefix{pfx("10.200.0.0/24")}},
		}
	}
	got := map[string]string{}
	pl := m.Planner()
	for _, h := range pl.Plan("") {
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
		"0.0.0.0/0":     "vpn//vpn/host",       // the internet without vpnGateway: this host
		"10.1.0.0/16":   "vpn//vpn,SITE2/host", // our own network stays here, also when SITE2 offers it
		"10.201.0.0/24": "SITE1/gp-site1/SITE1",
		"10.202.0.0/24": "SITE2/gp-site2/SITE2",
		"10.203.0.0/24": "SITE3//SITE3/drop", // unreachable: dropped, never elsewhere
		"10.204.0.0/24": "SITE4/gp-site4/SITE4",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("route %s = %q, want %q", k, got[k], v)
		}
	}
	// Two nodes with the same network: the nearer one; the backup comes
	// last.
	if v := got["10.200.0.0/24"]; v != "SITE2/gp-site2/SITE2,SITE1,SITE4" {
		t.Fatalf("10.200.0.0/24 = %q: the nearest, the backup last", v)
	}
	if e := m.Exits(); len(e) != 2 || e[0] != "SITE1" || e[1] != "SITE4" {
		t.Fatalf("exits %v", e)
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
	// Our exports, for every node; the exit gives the internet, not the
	// private networks we did not export.
	allow := map[string]bool{}
	for _, a := range m.Allowances() {
		allow[a.Dev+" "+a.Prefix.String()] = true
	}
	for _, want := range []string{"gp-site1 10.1.0.0/16", "gp-site1 8.0.0.0/7", "gp-site1 11.0.0.0/8", "gp-site1 192.0.0.0/9", "gp-site3 10.1.0.0/16", "gp-site2 10.1.0.0/16"} {
		if !allow[want] {
			t.Errorf("allowances lack %s: %v", want, allow)
		}
	}
	for _, not := range []string{"gp-site1 0.0.0.0/0", "gp-site1 10.0.0.0/8", "gp-site1 192.168.0.0/16", "gp-site1 172.16.0.0/12"} {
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
	if err != nil || cfg.Address.String() != "10.255.250.1/32" || len(cfg.Listen) != 2 || !cfg.AutoLinks ||
		cfg.Name != "GW-1" || len(cfg.Exports) != 1 || len(cfg.Public) != 2 || cfg.Public[1] != "tls://vpn.example.com:8444" {
		t.Fatalf("node config %+v %v", cfg, err)
	}
	rc := m.RemoteConfig(Peer{Name: "lat"})
	for _, want := range []string{`TUNNEL_PEER_GW_1_PUBLIC_KEY: ` + m.PublicKey(), `TUNNEL_PEER_GW_1_ENDPOINT: "udp://vpn.example.com:444, tls://vpn.example.com:8444"`,
		"TUNNEL_EXPORTS"} {
		if !strings.Contains(rc, want) || strings.Contains(rc, "PSK") {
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
	if err := m.Save(Peer{Name: "dc1", PublicKey: oldK.Public().String(), Source: "admin"}); err != nil {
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
	if got.PublicKey != newK.Public().String() || got.Source != "admin" {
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
	t.Setenv("TUNNEL_PEER_GOOD_PSK", "secret")
	t.Setenv("TUNNEL_PEER_NOKEY_ENDPOINT", "dc.example.com:444")
	cfg = config.NewFromMap(map[string]string{"TUNNEL_LISTEN": "0.0.0.0", "TUNNEL_EXPORTS": "10.250.1.0/24", "TUNNEL_ADDRESS": "nope"})
	all := strings.Join(CheckEnv(cfg, pools), "\n")
	for _, w := range []string{
		"TUNNEL_PEER_GOOD: public key already used by site DUP",
		"TUNNEL_PEER_BAD_DISABLED: true or false", "TUNNEL_PEER_BAD_KEEPALIVE: seconds",
		"unknown setting TUNNEL_PEER_GOOD_ENDPONT (did you mean TUNNEL_PEER_GOOD_ENDPOINT?)",
		"TUNNEL_PEER_GOOD_SUBNETS: no longer used: each site announces its networks itself",
		"TUNNEL_PEER_GOOD_EXIT: no longer used: an internet exit exports 0.0.0.0/0",
		"TUNNEL_PEER_GOOD_PSK: no longer used: every link's PSK is derived from the two node keys",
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

func TestExitChoice(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16")
	m.hold = time.Hour
	cc := map[string]string{"vpn": "RU", "lat": "LV", "nl": "NL", "inet": "DE", "inet2": "AE"}
	m.countries = func() map[string]string { return cc }
	up := map[string]bool{"dc1": true, "dc2": true, "dc3": true, "lat": true, "nl": true, "inet": true, "inet2": true}
	cost := map[string]int{"dc1": 30, "dc2": 20, "dc3": 5, "lat": 50, "nl": 20, "inet": 5, "inet2": 50}
	m.nodes = func() []mesh.NodeStatus {
		n := func(name string, exports ...string) mesh.NodeStatus {
			s := mesh.NodeStatus{Name: name, Iface: "gp-" + name, Reachable: up[name], Cost: cost[name]}
			for _, e := range exports {
				s.Exports = append(s.Exports, pfx(e))
			}
			return s
		}
		dc3 := n("dc3", "10.20.0.0/16")
		dc3.Backup = []netip.Prefix{pfx("10.20.0.0/16")}
		return []mesh.NodeStatus{{Name: "vpn", Self: true}, n("dc1", "10.20.0.0/16"), n("dc2", "10.20.0.0/16"), dc3,
			n("lat", "0.0.0.0/0"), n("nl", "0.0.0.0/0"), n("inet", "0.0.0.0/0"), n("inet2", "0.0.0.0/0")}
	}
	exit := func(gw string, dst netip.Prefix) Hop {
		for _, h := range m.Planner().Plan(gw) {
			if h.Prefix == dst {
				return h
			}
		}
		t.Fatalf("no hop for %s", dst)
		return Hop{}
	}
	age := func() { // the choices are past their grace
		m.choices.mu.Lock()
		for k, c := range m.choices.m {
			c.at = c.at.Add(-time.Minute)
			m.choices.m[k] = c
		}
		m.choices.mu.Unlock()
	}
	dc := pfx("10.20.0.0/16")
	step := func(what, want string) {
		t.Helper()
		if h := exit("", dc); h.Node != want || h.Drop {
			t.Fatalf("%s: %s (drop %v), want %s", what, h.Node, h.Drop, want)
		}
	}
	step("the nearest without backup", "dc2")
	cost["dc1"], cost["dc2"] = 10, 40
	step("young: still the nearest", "dc1")
	age()
	cost["dc1"], cost["dc2"] = 40, 10
	step("kept while it is up", "dc1")
	up["dc1"] = false
	step("its node is down: the next without backup", "dc2")
	up["dc2"] = false
	step("then the backup", "dc3")
	up["dc2"] = true
	step("dc2 is back within the grace of the choice of dc3, but holds", "dc3")
	age()
	step("dc2 is back, but holds", "dc3")
	m.amu.Lock()
	m.avail["dc2"].upAt = time.Now().Add(-2 * time.Hour)
	m.amu.Unlock()
	step("back for the hold: preferred to the backup", "dc2")
	up["dc1"] = true
	age()
	m.amu.Lock()
	m.avail["dc1"].upAt = time.Now().Add(-2 * time.Hour)
	m.amu.Unlock()
	cost["dc1"] = 1
	step("as preferred as the one in use: no move", "dc2")
	for _, e := range m.Planner().Exits() {
		if e.Prefix == dc && (len(e.Candidates) != 3 || e.Candidates[0].Name != "dc1" || !e.Candidates[2].Backup || e.Hop.Node != "dc2") {
			t.Fatalf("exits for the panel: %+v", e)
		}
	}

	// The internet: this host's own route; with a vpnGateway the nearest of
	// its nodes, then the nearest internet exit in another country, then
	// dropped.
	inet := pfx("0.0.0.0/0")
	if h := exit("", inet); !h.Host {
		t.Fatalf("no vpnGateway: %+v", h)
	}
	if h := exit("lat,nl", inet); h.Node != "nl" || h.Fallback {
		t.Fatalf("vpnGateway lat,nl: %+v", h)
	}
	up["lat"], up["nl"] = false, false
	if h := exit("lat,nl", inet); h.Node != "inet" || !h.Fallback {
		t.Fatalf("its nodes down: %+v", h)
	}
	up["nl"] = true // back, within its hold
	age()
	if h := exit("lat,nl", inet); h.Node != "inet" {
		t.Fatalf("nl holds: %+v", h)
	}
	up["inet"] = false // the one in use is gone: nl, though it holds, before the other internet exit
	if h := exit("lat,nl", inet); h.Node != "nl" || h.Fallback {
		t.Fatalf("nl within its hold: %+v", h)
	}
	up["nl"] = false
	if h := exit("lat,nl", inet); h.Node != "inet2" || !h.Fallback {
		t.Fatalf("the other internet exit: %+v", h)
	}
	up["inet2"] = false
	if h := exit("lat,nl", inet); !h.Drop {
		t.Fatalf("no exit at all: %+v", h)
	}
	// Not in this node's country, nor where the country is not known.
	up["inet"], up["inet2"] = true, true
	cc["inet"], cc["inet2"] = "RU", ""
	if h := exit("lat,nl", inet); !h.Drop || slices.Contains(h.Order, "inet") || slices.Contains(h.Order, "inet2") || slices.Contains(h.Order, "vpn") {
		t.Fatalf("an exit in this country or nowhere known: %+v", h)
	}
	cc["inet2"] = "AE"
	if h := exit("lat,nl", inet); h.Node != "inet2" || !h.Fallback {
		t.Fatalf("the exit abroad: %+v", h)
	}
	delete(cc, "vpn")
	if h := exit("lat,nl", inet); !h.Drop {
		t.Fatalf("this node's country not known: %+v", h)
	}
	// This node is an exit only when its vpnGateway names it.
	if h := exit("vpn,lat", inet); !h.Host {
		t.Fatalf("named: %+v", h)
	}
	if p := m.Planner().GatewayProblems("lat, dc1, nowhere-node"); len(p) != 2 || !strings.Contains(p[0], "dc1 is no internet exit") || !strings.Contains(p[1], "nowhere-node") {
		t.Fatalf("problems: %v", p)
	}
}
