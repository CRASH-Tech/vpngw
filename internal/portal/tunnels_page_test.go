package portal

import (
	"html/template"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/store"
	"vpngw/internal/tunnels"
)

// The tunnels page renders sites in every state, with their reasons, probes
// and endpoints, and the refused connections.
func TestTunnelsPageRenders(t *testing.T) {
	s := &Server{pages: map[string]*template.Template{}}
	if err := s.loadTemplates(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	up := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "lat", Endpoint: "lat.example.com:444, tls://lat2.example.com:8444", Source: "admin"},
		State: mesh.StateUp, Connected: true,
		Live: mesh.PeerStatus{Name: "lat", State: mesh.StateUp, InterfaceUp: true, MTU: 1200, LastUp: now.Add(-time.Hour), Reconnects: 2,
			Endpoints: []mesh.EndpointStatus{
				{Endpoint: mesh.Endpoint{Transport: "udp", Addr: "lat.example.com:444"}, Error: &mesh.Reason{Kind: "noanswer", Text: "no answer: …", Err: "i/o timeout"}},
				{Endpoint: mesh.Endpoint{Transport: "tls", Addr: "lat2.example.com:8444"}, Current: true}},
			Links: []mesh.LinkStatus{{Direction: "out", Transport: "tls", Active: true, Probes: true, SRTT: 23 * time.Millisecond,
				Loss: 0.004, MTU: 1320, PathMTU: 1200, Version: 3}}}}
	down := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "dc", Endpoint: "dc.example.com:444", Source: "env"}, State: mesh.StateDown,
		Live: mesh.PeerStatus{Name: "dc", State: mesh.StateDown, DownSince: now.Add(-5 * time.Minute),
			LastError: &mesh.Reason{Kind: "psk", Text: "PSK mismatch: the site knows this node's key but uses another PSK", Err: "noise: …"}}}
	waiting := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "office", Source: "admin"}, State: mesh.StateWaiting,
		Live: mesh.PeerStatus{Name: "office", State: mesh.StateWaiting}}
	off := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "off", Disabled: true, Source: "admin"}, State: "disabled"}
	nodes := []mesh.NodeStatus{
		{Name: "gw", Self: true, Reachable: true, Addr: netip.MustParseAddr("10.255.1.1"), Version: "v1", Exports: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}},
		{Name: "lat", Iface: "gp-lat", Neighbor: true, Reachable: true, Hops: 1, Via: "lat", Cost: 33, Addr: netip.MustParseAddr("10.255.1.2"),
			Exports: []netip.Prefix{netip.MustParsePrefix("10.6.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}, AllowsUs: true, Exit: true,
			Links: []mesh.NodeLink{{Name: "gw", State: "up", RTT: 23 * time.Millisecond}, {Name: "far", State: "degraded", RTT: 80 * time.Millisecond, Loss: 0.1}}},
		{Name: "far", Iface: "gp-far", Reachable: true, Hops: 2, Via: "lat", Cost: 140, ACL: []string{"lat"},
			Exports: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}, AllowsUs: false},
		{Name: "gone", Iface: "gp-gone", Exports: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/16")}, AllowsUs: true},
	}
	inet, n6, n8 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.6.0.0/16"), netip.MustParsePrefix("10.8.0.0/16")
	exits := []tunnels.Exit{
		{Prefix: inet, Rule: "0.0.0.0/0 failover lat back", Mode: "failover",
			Candidates: []tunnels.ExitNode{{Name: "lat", Up: true, Settled: true}, {Name: "back", Up: true}}},
		{Prefix: n6, Candidates: []tunnels.ExitNode{{Name: "lat", Up: true, Settled: true}, {Name: "x", Up: true, Settled: true}}, Others: []string{"far"}},
		{Prefix: n8, Candidates: []tunnels.ExitNode{{Name: "gone"}}},
	}
	st := tunnels.Status{Running: true, Since: now, PublicKey: "KEY", Nodes: nodes, Exits: exits,
		Info:    mesh.Info{Listen: []mesh.Endpoint{{Transport: "udp", Addr: "0.0.0.0:444"}}, Transit: 12345},
		Peers:   []tunnels.PeerStatus{up, down, waiting, off},
		Rejects: []mesh.Reject{{Last: now, From: "198.51.100.7", Transport: "udp", Reason: "unknown key: not a site of this node", Key: "NEWKEY", Count: 3}}}
	data := map[string]any{"Status": st, "Transports": []string{"", "udp"}, "SiteName": "gw", "Form": map[string]any{},
		"PublicEndpoints": []string{"udp://vpn.example.com:444"}, "Exports": "10.1.0.0/16", "Exits": []string{"lat"},
		"ExitClients": map[netip.Prefix]map[string]int{inet: {"lat": 3}, n6: {}, n8: {}}, "FailbackHold": "5m0s",
		"Policy": "0.0.0.0/0 failover lat back", "PolicyProblems": []string{"10.9.0.0/16 pin far: no node offers 10.9.0.0/16 to this one"}}
	var b strings.Builder
	if err := s.pages["admin_tunnels"].ExecuteTemplate(&b, "layout", &Page{Title: "Tunnels", Data: data}); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	for _, want := range []string{
		"RTT 23 ms · loss 0.4%", "path MTU 1200", "2 reconnects", "no answer: …", "tls://lat2.example.com:8444",
		"PSK mismatch", "down 5m", "waits for the site to connect", "disabled",
		"Refused connections", "198.51.100.7", "/admin/tunnels?key=NEWKEY#edit", "udp://vpn.example.com:444",
		"Offered to the mesh", `value="10.1.0.0/16"`, "node lat", "Transit", "12.1 KiB",
		"this node", "10.255.1.2 · gp-lat", "direct", "2 hops</span> <span class=\"faint\">via lat", "internet exit", "not for this node",
		"for lat", "unreachable", "far <span class=\"faint\">80 ms · loss 10%",
		"Exits", "failover", "3 clients", "back · holding", "gone · down", "balance (default)", ">far</span>", "no node offers 10.9.0.0/16",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

// The join section: a new join string, the invitations, a failed join; or
// why this node cannot invite.
func TestTunnelsPageJoin(t *testing.T) {
	s := &Server{pages: map[string]*template.Template{}}
	if err := s.loadTemplates(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	invites := []tunnels.Invite{
		{TunnelInvite: store.TunnelInvite{JoinKey: "JK1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), CreatedBy: "admin"}, State: "pending"},
		{TunnelInvite: store.TunnelInvite{JoinKey: "JK2", CreatedAt: now.Add(-time.Hour), UsedAt: now, UsedByName: "office"}, State: "used"},
		{TunnelInvite: store.TunnelInvite{JoinKey: "JK3", CreatedAt: now.Add(-48 * time.Hour)}, State: "expired"},
	}
	render := func(data map[string]any) string {
		t.Helper()
		data["Status"] = tunnels.Status{JoinError: "TUNNEL_JOIN: cannot reach gw: …"}
		data["Form"], data["SiteName"] = map[string]any{}, "site"
		var b strings.Builder
		if err := s.pages["admin_tunnels"].ExecuteTemplate(&b, "layout", &Page{Title: "Tunnels", Data: data}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	html := render(map[string]any{"Invites": invites, "InviteTTLs": []struct{ Value, Label string }{{"1h", "1 hour"}},
		"NewInvite": "vpngw-join:abc", "NewInviteExpires": now, "JoinError": "gw refused the join: the name site is taken", "JoinString": "vpngw-join:xyz"})
	for _, want := range []string{"vpngw-join:abc", "It is shown only now", "pending", `value="JK1"`, "by <b>office</b>", "expired",
		"Not joined: gw refused the join", "vpngw-join:xyz</textarea>", "TUNNEL_JOIN: cannot reach gw", "joins as <b>site</b>"} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, `value="JK2"`) {
		t.Error("a used invitation can be revoked")
	}
	html = render(map[string]any{"InviteTTLs": []struct{ Value, Label string }{{"1h", "1 hour"}}})
	if !strings.Contains(html, "Create join string") || !strings.Contains(html, "valid for 1 hour") {
		t.Error("no invite form")
	}
	html = render(map[string]any{"CanInvite": "this node does not accept links: set TUNNEL_LISTEN (e.g. 0.0.0.0:444)"})
	if !strings.Contains(html, "set TUNNEL_LISTEN") || strings.Contains(html, "Create join string") {
		t.Error("invite form without TUNNEL_LISTEN")
	}
}
