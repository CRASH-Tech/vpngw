package main

import (
	"net/netip"

	"vpngw/internal/firewall"
	"vpngw/internal/tunnels"
)

// exitPlanner gives the firewall the exits the mesh planner decides.
type exitPlanner struct{ p *tunnels.Planner }

func newExitPlanner(p *tunnels.Planner) firewall.Planner { return exitPlanner{p} }

func (e exitPlanner) Routes(gateway string) []firewall.Route {
	var out []firewall.Route
	for _, h := range e.p.Plan(gateway) {
		r := firewall.Route{Prefix: h.Prefix, Node: h.Node}
		switch {
		case h.Drop:
			r.Drop = true
		case h.Host:
			r.Host = true
		case h.NextHop != "":
			if a, err := netip.ParseAddr(h.NextHop); err == nil {
				r.Via = a
			} else {
				r.Dev = h.NextHop
			}
		default:
			r.Dev, r.Tunnel = h.Dev, true
		}
		out = append(out, r)
	}
	return out
}
