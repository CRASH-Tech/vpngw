package admin

import (
	"net"
	"net/netip"
	"sort"
	"strings"

	"vpngw/internal/policy"
	"vpngw/internal/tunnels"
)

func (a *Admin) pools() []netip.Prefix {
	return a.Cfg.Pools().Ranges()
}

// gatewayInfo describes a vpnGateway value; Missing: nothing by that name
// exists here, so the traffic it should carry is dropped.
type gatewayInfo struct {
	Desc    string
	Missing bool
}

// groupRule is an exit rule of IdP groups (vpnPolicy, vpnGateway) with
// the groups using it and what is wrong with it here.
type groupRule struct {
	Rule     string
	Groups   []string
	Problems []string
}

// groupRules lists the exit rules of the groups of users with a password
// and of the emergency admin.
func (a *Admin) groupRules() []groupRule {
	by := map[string]*groupRule{}
	add := func(r policy.Rule, group string) {
		g := by[r.String()]
		if g == nil {
			g = &groupRule{Rule: r.String()}
			if a.Hooks.Tunnels != nil {
				g.Problems = a.Hooks.Tunnels.Planner().RuleProblems([]policy.Rule{r})
			}
			by[r.String()] = g
		}
		for _, o := range g.Groups {
			if o == group {
				return
			}
		}
		g.Groups = append(g.Groups, group)
	}
	if gw := a.Cfg.Str("EMERGENCY_GATEWAY"); gw != "" {
		if r, err := policy.GatewayRule(gw); err == nil {
			add(r, "emergency admin")
		}
	}
	if users, err := a.Store.UsersWithPassword(); err == nil {
		for _, u := range users {
			for _, o := range a.Core.AvailableLogins(u) {
				if o.Profile == nil {
					continue
				}
				group := o.Group
				if group == "" {
					group = "(all groups)"
				}
				for _, r := range o.Profile.Exits {
					add(r, group)
				}
			}
		}
	}
	out := make([]groupRule, 0, len(by))
	for _, g := range by {
		sort.Strings(g.Groups)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

func (a *Admin) gatewayInfo(gw string) gatewayInfo {
	if strings.Contains(gw, ",") {
		// Several nodes: balanced over them.
		var descs []string
		missing := true
		for _, n := range strings.Split(gw, ",") {
			info := a.gatewayInfo(strings.TrimSpace(n))
			descs = append(descs, info.Desc)
			missing = missing && info.Missing
		}
		return gatewayInfo{Desc: "balanced: " + strings.Join(descs, "; "), Missing: missing}
	}
	if a.Cfg.IsSelf(gw) {
		return gatewayInfo{Desc: "this gateway (host default gateway)"}
	}
	if a.Hooks.Tunnels != nil {
		if p, ok := a.Hooks.Tunnels.Find(gw); ok {
			switch {
			case !p.Exit:
				return gatewayInfo{Desc: "node " + p.Name + " is no internet exit for this one: this traffic is dropped", Missing: true}
			case !p.Reachable:
				return gatewayInfo{Desc: "node " + p.Name + " (" + p.Dev + "), unreachable now: this traffic is dropped until it is back"}
			}
			return gatewayInfo{Desc: "node " + p.Name + " (" + p.Dev + ")"}
		}
	}
	if _, err := netip.ParseAddr(gw); err == nil {
		return gatewayInfo{Desc: "next hop " + gw}
	}
	if _, err := net.InterfaceByName(gw); err == nil {
		return gatewayInfo{Desc: "interface " + gw}
	}
	return gatewayInfo{Desc: "no node or interface " + gw + " known here: this traffic is dropped", Missing: true}
}

func (a *Admin) describeGateway(gw string) string { return a.gatewayInfo(gw).Desc }

func prefixesString(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

// inviteTTLs are the validities offered for a join string.
var inviteTTLs = []struct{ Value, Label string }{{"1h", "1 hour"}, {"24h", "1 day"}, {"168h", "7 days"}}

func findPeer(t *tunnels.Manager, name string) (tunnels.Peer, bool) {
	for _, p := range t.Peers() {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return tunnels.Peer{}, false
}

// describeHop says where traffic for a network goes, for people.
func describeHop(h tunnels.Hop) string {
	var d string
	switch {
	case h.Drop && h.Node != "":
		d = "dropped: node " + h.Node + " is down"
	case h.Drop:
		d = "dropped: no exit the rules allow"
	case h.Host:
		d = "this gateway (host routes)"
	case h.NextHop != "":
		if _, err := netip.ParseAddr(h.NextHop); err == nil {
			d = "next hop " + h.NextHop
		} else {
			d = "interface " + h.NextHop
		}
	default:
		d = "node " + h.Node + " (" + h.Dev + ")"
	}
	if len(h.Order) > 1 {
		var backups []string
		for _, n := range h.Order {
			if !strings.EqualFold(n, h.Node) {
				backups = append(backups, n)
			}
		}
		d += ", then " + strings.Join(backups, ", ")
	}
	if h.Rule != "" {
		d += " · rule " + h.Rule
	}
	return d
}

// profileTunnels describes where a user's traffic with a profile leaves:
// networks of the mesh it may use, and the internet.
func (a *Admin) profileTunnels(user string, p *policy.Profile) (via []string, def string) {
	def = "host default gateway"
	if a.Hooks.Tunnels == nil {
		return nil, def
	}
	for _, h := range a.Hooks.Tunnels.Planner().Plan(strings.ToLower(user), p.Exits) {
		if h.Prefix.Bits() == 0 {
			def = describeHop(h)
			continue
		}
		if h.Overlay || h.Host {
			continue
		}
		inter := policy.Subtract([]netip.Prefix{h.Prefix}, policy.Subtract([]netip.Prefix{h.Prefix}, p.Allow))
		if len(inter) > 0 {
			via = append(via, prefixesString(inter)+" → "+describeHop(h))
		}
	}
	sort.Strings(via)
	return via, def
}
