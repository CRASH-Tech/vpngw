package tunnels

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

func TestCanInvite(t *testing.T) {
	if why := newManager(t).CanInvite(); why != "" {
		t.Errorf("with the default TUNNEL_LISTEN: %q", why)
	}
	if why := newManager(t, "TUNNEL_LISTEN", "off").CanInvite(); !strings.Contains(why, "TUNNEL_LISTEN is off") {
		t.Errorf("with TUNNEL_LISTEN=off: %q", why)
	}
	// Without a known address the node still invites: the address is given
	// with the invitation.
	bare := newManager(t, "NODE_NAME", "gw", "TUNNEL_LISTEN", "0.0.0.0:444", "VPN_HOSTNAME", "", "PORTAL_HOSTNAME", "")
	if why := bare.CanInvite(); why != "" {
		t.Errorf("without a public name: %q", why)
	}
	if s := bare.InviteEndpoints(); s != "" {
		t.Errorf("suggested %q without a public name", s)
	}
	if _, _, err := bare.Invite(time.Hour, "admin", ""); err == nil || !strings.Contains(err.Error(), "give the address") {
		t.Errorf("an invitation without an address: %v", err)
	}
	for _, bad := range []string{"0.0.0.0:444", ":444", "lb.example.com", "ftp://lb.example.com:444"} {
		if _, _, err := bare.Invite(time.Hour, "admin", bad); err == nil || !strings.Contains(err.Error(), "address to connect to") {
			t.Errorf("address %q: %v", bad, err)
		}
	}
	if why := newManager(t, "TUNNEL_LISTEN", "0.0.0.0:444").CanInvite(); why != "" {
		t.Errorf("with TUNNEL_LISTEN: %q", why)
	}
}

func TestInviteAndAnswer(t *testing.T) {
	var journal []string
	m := newManager(t, "NODE_NAME", "gw", "TUNNEL_LISTEN", "0.0.0.0:444", "TUNNEL_PUBLIC_ENDPOINTS", "gw.example.com:444, tls://gw2.example.com:8444")
	m.Audit = func(level, msg string) { journal = append(journal, level+": "+msg) }
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{{Name: "gw", Self: true, Key: m.PublicKey(), Addr: netip.MustParseAddr("10.255.250.1")},
			{Name: "dc1", Key: pub(t), Iface: "gp-dc1", Addr: netip.MustParseAddr("10.255.1.1")}}
	}
	s, exp, err := m.Invite(30*time.Minute, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(exp); d < 29*time.Minute || d > 30*time.Minute {
		t.Errorf("expires in %s", d)
	}
	inv, err := mesh.ParseInvitation(s)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Name != "gw" || inv.Key.String() != m.PublicKey() || len(inv.Endpoints) != 2 || inv.Endpoints[1].String() != "tls://gw2.example.com:8444" {
		t.Fatalf("invitation %+v", inv)
	}
	if _, _, err := m.Invite(8*24*time.Hour, "admin", ""); err == nil {
		t.Error("an invitation for 8 days")
	}
	jk := inv.JoinKey.Public()
	nodeKey := pub(t)
	ask := func(name, key, addr string) *mesh.JoinAnswer {
		return m.answerJoin(jk, mesh.JoinRequest{Key: key, Name: name, Address: addr}, mesh.ProtocolVersion)
	}
	// Not an invitation: no answer at all.
	if a := m.answerJoin(keys.PublicKey{1}, mesh.JoinRequest{Key: nodeKey, Name: "site"}, mesh.ProtocolVersion); a != nil {
		t.Fatalf("unknown key answered: %+v", a)
	}
	for _, c := range []struct{ name, key, addr, want string }{
		{"gw", nodeKey, "", "this node's own"},
		{"DC1", nodeKey, "", "taken in the mesh"},
		{"site", nodeKey, "10.255.1.1", "used by node dc1"},
		{"bad name!", nodeKey, "", "not valid"},
		{"site", "junk", "", "no valid node key"},
	} {
		if a := ask(c.name, c.key, c.addr); a == nil || !strings.Contains(a.Error, c.want) {
			t.Errorf("join as %s: %+v, want %q", c.name, a, c.want)
		}
	}
	if a := m.answerJoin(jk, mesh.JoinRequest{Key: nodeKey, Name: "site"}, 2); a == nil || !strings.Contains(a.Error, "older vpngw") {
		t.Errorf("old protocol: %+v", a)
	}
	a := ask("site", nodeKey, "10.255.3.3")
	if a == nil || a.Error != "" || a.Name != "gw" || a.PSK == "" {
		t.Fatalf("join: %+v", a)
	}
	var p Peer
	for _, o := range m.Peers() {
		if o.Name == "site" {
			p = o
		}
	}
	if p.PublicKey != nodeKey || p.PSK != a.PSK || !p.Incoming() || p.Source != "admin" {
		t.Fatalf("stored neighbour %+v", p)
	}
	// Asked again (the answer was lost): the same answer; anyone else: used.
	if again := ask("site", nodeKey, ""); again == nil || again.PSK != a.PSK {
		t.Errorf("again: %+v", again)
	}
	if other := ask("site2", pub(t), ""); other == nil || !strings.Contains(other.Error, "used already (by site)") {
		t.Errorf("another node: %+v", other)
	}
	ivs := m.Invites()
	if len(ivs) != 1 || ivs[0].State != "used" || ivs[0].UsedByName != "site" || ivs[0].CreatedBy != "admin" {
		t.Fatalf("invitations %+v", ivs)
	}
	if len(journal) == 0 || !strings.Contains(strings.Join(journal, "\n"), "info: node site (key "+nodeKey+") joined the mesh") {
		t.Errorf("journal %q", journal)
	}

	// Revoked and expired invitations are refused with the reason.
	s2, _, _ := m.Invite(time.Hour, "admin", "")
	inv2, _ := mesh.ParseInvitation(s2)
	if err := m.RevokeInvite(inv2.JoinKey.Public().String()); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeInvite(inv2.JoinKey.Public().String()); err == nil {
		t.Error("revoked twice")
	}
	if a := m.answerJoin(inv2.JoinKey.Public(), mesh.JoinRequest{Key: pub(t), Name: "x"}, mesh.ProtocolVersion); a == nil || !strings.Contains(a.Error, "revoked") {
		t.Errorf("revoked: %+v", a)
	}
	s3, _, _ := m.Invite(time.Second, "admin", "")
	inv3, _ := mesh.ParseInvitation(s3)
	time.Sleep(1100 * time.Millisecond)
	if a := m.answerJoin(inv3.JoinKey.Public(), mesh.JoinRequest{Key: pub(t), Name: "x"}, mesh.ProtocolVersion); a == nil || !strings.Contains(a.Error, "expired") {
		t.Errorf("expired: %+v", a)
	}
	states := map[string]int{}
	for _, iv := range m.Invites() {
		states[iv.State]++
	}
	if states["used"] != 1 || states["revoked"] != 1 || states["expired"] != 1 {
		t.Errorf("states %v", states)
	}
}

func TestInviteEndpoints(t *testing.T) {
	m := newManager(t, "NODE_NAME", "gw", "TUNNEL_LISTEN", "0.0.0.0:444", "VPN_HOSTNAME", "gw.example.com")
	if s := m.InviteEndpoints(); s != "udp://gw.example.com:444" {
		t.Errorf("suggested %q", s)
	}
	// Behind a load balancer: the operator gives its address.
	s, _, err := m.Invite(time.Hour, "admin", "10.172.161.20:444, tls://lb.example.com:8444")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := mesh.ParseInvitation(s)
	if got := endpointList(inv.Endpoints); got != "udp://10.172.161.20:444, tls://lb.example.com:8444" {
		t.Errorf("join string carries %q", got)
	}
	s, _, _ = m.Invite(time.Hour, "admin", "")
	if inv, _ = mesh.ParseInvitation(s); endpointList(inv.Endpoints) != "udp://gw.example.com:444" {
		t.Errorf("default %v", inv.Endpoints)
	}

	// The joining node connects where it is told instead of the string's
	// address.
	site := newManager(t, "NODE_NAME", "site")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := site.Join(ctx, s, "tls://127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "tls://127.0.0.1:1") || strings.Contains(err.Error(), "gw.example.com") {
		t.Errorf("join with another address: %v", err)
	}
	if _, err := site.Join(ctx, s, "0.0.0.0:444"); err == nil || !strings.Contains(err.Error(), "address to connect to") {
		t.Errorf("join with a bad address: %v", err)
	}
}

func TestJoinChecks(t *testing.T) {
	gw := newManager(t, "NODE_NAME", "gw", "TUNNEL_LISTEN", "0.0.0.0:444")
	s, _, err := gw.Invite(time.Hour, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Join(context.Background(), s, ""); err == nil || !strings.Contains(err.Error(), "this node's own") {
		t.Errorf("own string: %v", err)
	}
	site := newManager(t, "NODE_NAME", "site")
	if err := site.Save(Peer{Name: "gw", PublicKey: gw.PublicKey(), Endpoint: "gw.example.com:444"}); err != nil {
		t.Fatal(err)
	}
	var linked *AlreadyLinked
	if _, err := site.Join(context.Background(), s, ""); !errors.As(err, &linked) || linked.Name != "gw" {
		t.Errorf("linked already: %v", err)
	}
	other := newManager(t, "NODE_NAME", "other")
	if err := other.Save(Peer{Name: "GW", PublicKey: pub(t), Endpoint: "elsewhere.example.com:444"}); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Join(context.Background(), s, ""); err == nil || !strings.Contains(err.Error(), "link named GW exists") {
		t.Errorf("name taken here: %v", err)
	}
	if _, err := other.Join(context.Background(), "vpngw-join:xyz", ""); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("damaged string: %v", err)
	}
}

func TestListenDefault(t *testing.T) {
	m := newManager(t)
	if l, err := m.Listen(); err != nil || len(l) != 1 || l[0].String() != "udp://0.0.0.0:444" {
		t.Fatalf("default listen %v %v", l, err)
	}
	if !m.Enabled() || !m.listenDefault() {
		t.Fatal("a node without neighbours does not run by default, or the listen is not soft")
	}
	off := newManager(t, "TUNNEL_LISTEN", "off")
	if l, _ := off.Listen(); len(l) != 0 || off.Enabled() {
		t.Fatalf("TUNNEL_LISTEN=off listens on %v", l)
	}
	if set := newManager(t, "TUNNEL_LISTEN", "0.0.0.0:444"); set.listenDefault() {
		t.Fatal("a listen address set by hand is soft")
	}
}
