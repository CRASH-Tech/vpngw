package tunnels

import (
	"strings"

	"vpngw/internal/policy"
)

// ExitNamer names where a profile's traffic leaves this node now, from one
// snapshot of the mesh (a list of sessions or logins asks it many times):
// the internet's exit node, a vpnGateway that is a hop of this host, or
// this node itself; without the internet (and no names through the
// gateway) this node, the one the client is connected to. "" when the
// internet is dropped (no usable exit).
func (m *Manager) ExitNamer() func(*policy.Profile) string {
	self := m.SiteName()
	var planner *Planner
	byGateway := map[string]string{}
	return func(p *policy.Profile) string {
		if p == nil || !(p.Internet || p.FullTunnel || p.Proxied()) {
			return self
		}
		key := strings.ToLower(p.Gateway)
		if exit, ok := byGateway[key]; ok {
			return exit
		}
		if planner == nil {
			planner = m.Planner()
		}
		exit := self
		for _, h := range planner.Plan(p.Gateway) {
			if h.Prefix.Bits() != 0 {
				continue
			}
			switch {
			case h.Drop:
				exit = ""
			case h.Host:
				exit = self
			case h.NextHop != "":
				exit = h.NextHop
			default:
				exit = h.Node
			}
			break
		}
		byGateway[key] = exit
		return exit
	}
}
