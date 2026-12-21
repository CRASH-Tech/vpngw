package portal

import (
	"html/template"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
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
	up := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "lat", Endpoint: "lat.example.com:444, tls://lat2.example.com:8444", Source: "admin",
		Subnets: []netip.Prefix{netip.MustParsePrefix("10.6.0.0/16")}, Exit: true},
		State: mesh.StateUp, Connected: true,
		Live: mesh.PeerStatus{Name: "lat", State: mesh.StateUp, InterfaceUp: true, MTU: 1200, LastUp: now.Add(-time.Hour), Reconnects: 2,
			Endpoints: []mesh.EndpointStatus{
				{Endpoint: mesh.Endpoint{Transport: "udp", Addr: "lat.example.com:444"}, Error: &mesh.Reason{Kind: "noanswer", Text: "no answer: …", Err: "i/o timeout"}},
				{Endpoint: mesh.Endpoint{Transport: "tls", Addr: "lat2.example.com:8444"}, Current: true}},
			Links: []mesh.LinkStatus{{Direction: "out", Transport: "tls", Active: true, Probes: true, SRTT: 23 * time.Millisecond,
				Loss: 0.004, MTU: 1320, PathMTU: 1200, TunnelIP: "10.255.7.2", Version: 2}}}}
	down := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "dc", Endpoint: "dc.example.com:444", Source: "env"}, State: mesh.StateDown,
		Live: mesh.PeerStatus{Name: "dc", State: mesh.StateDown, DownSince: now.Add(-5 * time.Minute),
			LastError: &mesh.Reason{Kind: "psk", Text: "PSK mismatch: the site knows this node's key but uses another PSK", Err: "noise: …"}}}
	waiting := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "office", Source: "admin", Address: netip.MustParseAddr("10.255.7.3")}, State: mesh.StateWaiting,
		Live: mesh.PeerStatus{Name: "office", State: mesh.StateWaiting}}
	old := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "old", Endpoint: "old.example.com:444"}, State: mesh.StateUp, Connected: true,
		Live: mesh.PeerStatus{Name: "old", State: mesh.StateUp, InterfaceUp: true, Links: []mesh.LinkStatus{{Direction: "out", Active: true, Version: 1}}}}
	off := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "off", Disabled: true, Source: "admin"}, State: "disabled"}
	st := tunnels.Status{Running: true, Since: now, PublicKey: "KEY",
		Info:    mesh.Info{Listen: []mesh.Endpoint{{Transport: "udp", Addr: "0.0.0.0:444"}}},
		Peers:   []tunnels.PeerStatus{up, down, waiting, old, off},
		Rejects: []mesh.Reject{{Last: now, From: "198.51.100.7", Transport: "udp", Reason: "unknown key: not a site of this node", Key: "NEWKEY", Count: 3}}}
	data := map[string]any{"Status": st, "Transports": []string{"", "udp"}, "SiteName": "gw", "Form": map[string]any{},
		"PublicEndpoints": []string{"udp://vpn.example.com:444"}, "Gateways": map[string]any{}}
	var b strings.Builder
	if err := s.pages["admin_tunnels"].ExecuteTemplate(&b, "layout", &Page{Title: "Tunnels", Data: data}); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	for _, want := range []string{
		"RTT 23 ms · loss 0.4%", "path MTU 1200", "2 reconnects", "no answer: …", "tls://lat2.example.com:8444",
		"PSK mismatch", "down 5m", "waits for the site to connect", "no probes (old version)", "disabled",
		"Refused connections", "198.51.100.7", "/admin/tunnels?key=NEWKEY#edit", "udp://vpn.example.com:444",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
