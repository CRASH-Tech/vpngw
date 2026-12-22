package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"time"
	"vpngw/internal/core"

	"vpngw/internal/mesh"
	"vpngw/internal/tunnels"
)

func TestMetricsAuth(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }
	lim := core.NewLimiter(3, time.Minute, time.Minute)
	h := metricsAuth(func() (string, error) { return "t0k", nil }, lim, ok)
	get := func(remote, url string, auth string) int {
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = remote
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i, c := range []struct {
		remote, url, auth string
		want              int
	}{
		{"10.0.0.5:5000", "/metrics?token=t0k", "", 200},
		{"127.0.0.1:5000", "/metrics", "", 404},   // no exception for localhost
		{"10.0.0.6:5000", "/metrics", "t0k", 404}, // the URL only
		{"10.0.0.6:5000", "/metrics?token=nope", "", 404},
	} {
		if got := get(c.remote, c.url, c.auth); got != c.want {
			t.Errorf("case %d (%s %s): %d, want %d", i, c.remote, c.url, got, c.want)
		}
	}
	// A third failure blocks the address: then even the token is a 404.
	get("10.0.0.6:5000", "/metrics?token=x", "")
	if got := get("10.0.0.6:5000", "/metrics?token=t0k", ""); got != 404 {
		t.Errorf("blocked address: %d", got)
	}
	if got := get("10.0.0.5:5000", "/metrics?token=t0k", ""); got != 200 {
		t.Errorf("another address: %d", got)
	}
	// No token (cannot be read): nobody.
	h = metricsAuth(func() (string, error) { return "", nil }, core.NewLimiter(3, time.Minute, time.Minute), ok)
	if got := get("10.0.0.5:5000", "/metrics?token=", ""); got != 404 {
		t.Errorf("empty token: %d", got)
	}
}

func TestUserMetricsFormat(t *testing.T) {
	var b strings.Builder
	writeUserMetrics(&b, []core.UserStat{{Username: `a"b`, Protocol: "openvpn", Connections: 2, BytesIn: 5, BytesOut: 7}})
	out := b.String()
	for _, want := range []string{
		`vpngw_user_connections_total{user="a\"b",protocol="openvpn"} 2`,
		`vpngw_user_traffic_bytes_total{user="a\"b",protocol="openvpn",direction="received"} 5`,
		`vpngw_user_traffic_bytes_total{user="a\"b",protocol="openvpn",direction="sent"} 7`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestTunnelMetricsFormat(t *testing.T) {
	up := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "lat"}, State: mesh.StateUp, Connected: true,
		Live: mesh.PeerStatus{RTT: 25 * time.Millisecond, Loss: 0.05, RxBytes: 100, TxBytes: 200, Reconnects: 3,
			Links: []mesh.LinkStatus{{Active: true, Probes: true, PathMTU: 1200}}}}
	down := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "dc"}, State: mesh.StateDown}
	off := tunnels.PeerStatus{Peer: tunnels.Peer{Name: "off", Disabled: true}, State: "disabled"}
	var b strings.Builder
	nodes := []mesh.NodeStatus{{Name: "gw", Self: true}, {Name: "lat", Reachable: true, Hops: 1, RxBytes: 5}, {Name: "far", Reachable: false}}
	writeTunnelMetrics(&b, tunnels.Status{Running: true, Peers: []tunnels.PeerStatus{up, down, off}, Nodes: nodes,
		Info: mesh.Info{Transit: 77}, Refused: map[string]uint64{"unknown_key": 4}})
	out := b.String()
	for _, want := range []string{
		`vpngw_mesh_link_up{site="lat"} 1`, `vpngw_mesh_link_up{site="dc"} 0`,
		`vpngw_mesh_link_rtt_seconds{site="lat"} 0.025`, `vpngw_mesh_link_loss_ratio{site="lat"} 0.05`,
		`vpngw_mesh_link_path_mtu{site="lat"} 1200`, `vpngw_mesh_link_bytes_total{site="lat",direction="sent"} 200`,
		`vpngw_mesh_link_reconnects_total{site="lat"} 3`, `vpngw_mesh_refused_total{reason="unknown_key"} 4`,
		`vpngw_mesh_refused_total{reason="wrong_node_key"} 0`, `vpngw_mesh_refused_total{reason="version"} 0`,
		`vpngw_mesh_node_reachable{node="lat"} 1`, `vpngw_mesh_node_reachable{node="far"} 0`, `vpngw_mesh_node_hops{node="lat"} 1`,
		`vpngw_mesh_node_bytes_total{node="lat",direction="received"} 5`, `vpngw_mesh_transit_bytes_total 77`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
	for _, bad := range []string{`site="off"`, `vpngw_mesh_link_rtt_seconds{site="dc"}`, `node="gw"`, `vpngw_mesh_node_hops{node="far"}`} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	b.Reset()
	writeTunnelMetrics(&b, tunnels.Status{})
	if b.Len() != 0 {
		t.Errorf("no tunnels, but metrics: %s", b.String())
	}
}

func TestExitMetricsFormat(t *testing.T) {
	var b strings.Builder
	writeExitMetrics(&b, map[netip.Prefix]map[string]int{
		netip.MustParsePrefix("0.0.0.0/0"):   {"lat": 3, "nl": 1},
		netip.MustParsePrefix("10.6.0.0/16"): {"dc1": 2},
	}, 7)
	out := b.String()
	for _, want := range []string{
		`vpngw_mesh_exit_clients{network="0.0.0.0/0",exit="lat"} 3`, `vpngw_mesh_exit_clients{network="0.0.0.0/0",exit="nl"} 1`,
		`vpngw_mesh_exit_clients{network="10.6.0.0/16",exit="dc1"} 2`, `vpngw_mesh_failovers_total 7`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}
