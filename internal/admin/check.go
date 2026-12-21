package admin

import (
	"context"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vpngw/internal/core"
	"vpngw/internal/firewall"
	"vpngw/internal/policy"
	"vpngw/internal/portal"
	"vpngw/internal/tunnels"
)

// counterLabels name the firewall's drop counters for people.
var counterLabels = map[string]string{
	"dropped":           "Blocked by profile",
	"c2c_dropped":       "Blocked client to client",
	"inbound_dropped":   "Blocked inbound to clients",
	"tunnel_in_dropped": "Blocked from sites",
	"domain_unmapped":   "Domain addresses not resolved",
	"local_dropped":     "Blocked to this gateway",
	"routed_kept":       "Routed sources kept their address (no NAT)",
}

func (a *Admin) counters() map[string][2]uint64 {
	out := map[string][2]uint64{}
	if a.Hooks.FirewallCounters == nil {
		return out
	}
	for k, v := range a.Hooks.FirewallCounters() {
		if l, ok := counterLabels[k]; ok {
			k = l
		}
		out[k] = v
	}
	return out
}

// destCheck is how one destination of a session is handled.
type destCheck struct {
	Addr    netip.Addr         `json:"addr"`         // address the route is looked up for
	Net     netip.Prefix       `json:"net,omitzero"` // network shown (zero: the address itself)
	Label   string             `json:"label"`
	Domain  string             `json:"domain,omitempty"` // a vpnDomains name; Addr is its real address
	Allowed bool               `json:"allowed"`
	Route   firewall.RouteDiag `json:"-"`
	Site    string             `json:"node,omitempty"` // mesh node the route uses
	SiteUp  bool               `json:"node_up,omitempty"`
	SiteRx  time.Time          `json:"node_rx,omitzero"` // last packet from the node
	OK      bool               `json:"ok"`
	Verdict string             `json:"verdict,omitempty"` // the problem, if any
	Path    string             `json:"path"`              // where the packet goes, in words
	Note    string             `json:"note,omitempty"`    // detail under the path
	Tech    string             `json:"tech"`              // kernel route, as a tooltip
	// Seen is with which source address it arrives (filled in by the API).
	Seen []tunnels.SeenAs `json:"seen_as,omitempty"`
}

// checkResult is how one live session is handled: the kernel's firewall
// entry and where its traffic to a few destinations goes, with a verdict
// each.
type checkResult struct {
	S        core.Session
	FW       firewall.SessionDiag
	Dests    []destCheck
	Gateway  string // where the internet goes
	Counters map[string][2]uint64
}

// sessionCheck is the classic page of checkSession.
func (a *Admin) sessionCheck(w http.ResponseWriter, r *http.Request) {
	ip := core.AddrFromString(r.URL.Query().Get("ip"))
	s, ok := a.Core.SessionByIP(ip)
	if !ok {
		a.Error(w, r, http.StatusNotFound, "No active session with this address.")
		return
	}
	c := a.checkSession(s, r.URL.Query().Get("dst"))
	a.Render(w, r, http.StatusOK, "admin_session_check", &portal.Page{Title: "Check " + ip.String(), Nav: "sessions", Data: map[string]any{
		"S": s, "FW": c.FW, "Dests": c.Dests, "Gateway": c.Gateway, "Counters": c.Counters, "Dst": r.URL.Query().Get("dst"),
	}})
}

// checkSession checks a live session; dst is one more address to check.
func (a *Admin) checkSession(s core.Session, dst string) checkResult {
	ip := s.VPNIP
	fw := a.Core.FW.DiagnoseSession(ip)
	var dests []destCheck
	if d := core.AddrFromString(dst); d.IsValid() && d.Is4() {
		dests = append(dests, destCheck{Addr: d, Label: "requested"})
	}
	if s.Profile.FullTunnel {
		dests = append(dests, destCheck{Addr: netip.MustParseAddr("1.1.1.1"), Net: netip.MustParsePrefix("0.0.0.0/0"), Label: "internet"})
	}
	// The networks of this login, shown as networks and tested with their
	// first address: this site's own, then those behind each site.
	within := func(p netip.Prefix) []netip.Prefix {
		return policy.Subtract([]netip.Prefix{p}, policy.Subtract([]netip.Prefix{p}, s.Profile.Allow))
	}
	add := func(p netip.Prefix, label string) {
		if len(dests) >= 16 {
			return
		}
		for _, d := range dests {
			if d.Net == p {
				return
			}
		}
		if len(dests) > 0 && dests[0].Label == "requested" && p.Contains(dests[0].Addr) {
			dests[0].Label = "requested, " + label
		}
		dests = append(dests, destCheck{Addr: p.Addr().Next(), Net: p, Label: label})
	}
	for _, ln := range a.Core.FW.LocalNets() {
		for _, p := range within(ln) {
			add(p, "network of this site")
		}
	}
	if a.Hooks.Tunnels != nil {
		for _, h := range a.Hooks.Tunnels.Planner().Plan(strings.ToLower(s.Username), s.Profile.Exits) {
			if h.Overlay || h.Host || h.Prefix.Bits() == 0 {
				continue // a node's overlay address, this site, the internet
			}
			for _, p := range within(h.Prefix) {
				add(p, "behind node "+h.Node)
			}
		}
	}
	// Names of vpnDomains the gateway resolved for this session's exit.
	_, exit := a.Core.FW.SessionMark(s.VPNIP)
	if len(s.Profile.Domains) > 0 && a.Hooks.DomainMappings != nil {
		ms := a.Hooks.DomainMappings()
		sort.Slice(ms, func(i, j int) bool { return ms[i].Used.After(ms[j].Used) })
		n := 0
		for _, m := range ms {
			if n >= 10 || m.Gateway != exit || !m.Real.IsValid() || !policy.MatchDomain(s.Profile.Domains, m.Name) {
				continue
			}
			dests = append(dests, destCheck{Addr: m.Real, Domain: m.Name, Label: m.Addr.String() + " → " + m.Real.String()})
			n++
		}
	}
	sites := map[string]struct {
		name string
		up   bool
		rx   time.Time
	}{}
	if a.Hooks.Tunnels != nil {
		st := a.Hooks.Tunnels.Status()
		for _, n := range st.Nodes {
			if !n.Self && n.Iface != "" {
				sites[n.Iface] = struct {
					name string
					up   bool
					rx   time.Time
				}{n.Name, n.Reachable, time.Time{}}
			}
		}
		for _, p := range st.Peers {
			var rx time.Time
			for _, l := range p.Live.Links {
				if l.LastRx.After(rx) {
					rx = l.LastRx
				}
			}
			sites[p.Interface()] = struct {
				name string
				up   bool
				rx   time.Time
			}{p.Name, p.Connected && !p.Disabled, rx}
		}
	}
	for i := range dests {
		d := &dests[i]
		for _, p := range s.Profile.Allow {
			if p.Contains(d.Addr) {
				d.Allowed = true
			}
		}
		if d.Domain != "" {
			d.Allowed = true // through its domain pool address
		}
		d.Route = a.Core.FW.DiagnoseRoute(d.Addr, fw.Mark)
		if st, ok := sites[d.Route.Dev]; ok {
			d.Site, d.SiteUp, d.SiteRx = st.name, st.up, st.rx
		}
		via := d.Route.Dev
		if d.Route.Via != "" {
			via = d.Route.Via + " (" + d.Route.Dev + ")"
		}
		d.Tech = "dev " + d.Route.Dev
		if d.Route.Via != "" {
			d.Tech += " via " + d.Route.Via
		}
		if d.Route.Table != "" {
			d.Tech += ", table " + d.Route.Table
		}
		if fw.Mark != "" {
			d.Tech += ", mark " + fw.Mark
		}
		switch {
		case d.Route.Error != "":
			d.Path = "nowhere"
		case d.Site != "":
			d.Path = "mesh to node " + d.Site
			if d.Label == "internet" {
				d.Note = d.Site + " must export 0.0.0.0/0 to this node"
			}
		case strings.HasPrefix(d.Route.Dev, "gp-"):
			d.Path = "tunnel " + d.Route.Dev
		case d.Route.Local:
			d.Path, d.Note = "this site's network", "host route via "+via
		default:
			d.Path, d.Note = "this gateway's internet", "via "+via
		}
		switch {
		case !d.Allowed:
			d.Verdict = "not in the networks of this login"
		case !fw.InFirewall:
			d.Verdict = "the session is missing in the firewall"
		case d.Route.Error != "":
			d.Verdict = "no route (" + d.Route.Error + "): exit site down or not found"
		case d.Site != "" && !d.SiteUp:
			d.Verdict = "node " + d.Site + " is not reachable"
		default:
			d.OK = true
		}
	}
	gw := "host default gateway"
	if a.Hooks.Tunnels != nil {
		for _, h := range a.Hooks.Tunnels.Planner().Plan(strings.ToLower(s.Username), s.Profile.Exits) {
			if h.Prefix.Bits() == 0 {
				gw = describeHop(h)
			}
		}
	}
	return checkResult{S: s, FW: fw, Dests: dests, Gateway: gw, Counters: a.counters()}
}

// destSeen fills in, for each allowed destination with a route, with which
// source address it arrives: this node's translations, and the exit's
// asked through the mesh (all at once, each with a short timeout).
func (a *Admin) destSeen(ctx context.Context, s core.Session, dests []destCheck) {
	t := a.Hooks.Tunnels
	if t == nil {
		return
	}
	src := tunnels.Source{Prefix: netip.PrefixFrom(s.VPNIP, 32), Proto: s.Protocol, Live: true}
	var wg sync.WaitGroup
	for i := range dests {
		d := &dests[i]
		if !d.Allowed || d.Route.Error != "" || d.Site == "" && strings.HasPrefix(d.Route.Dev, "gp-") {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.Seen = t.SeenFrom(ctx, src, d.Addr, d.Site, d.Domain != "")
			if pool, _, ok := strings.Cut(d.Label, " → "); ok && d.Domain != "" {
				for j := range d.Seen {
					if c := d.Seen[j].Chain; len(c) > 0 && c[0].Kind == "dnat" {
						c[0].From = pool
					}
				}
			}
		}()
	}
	wg.Wait()
}
