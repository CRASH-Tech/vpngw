package main

import (
	"net/netip"
	"strings"
	"sync"

	"vpngw/internal/firewall"
	"vpngw/internal/policy"
	"vpngw/internal/tunnels"
)

// exitPlanner gives the firewall the exits the mesh planner decides.
type exitPlanner struct{ p *tunnels.Planner }

func newExitPlanner(p *tunnels.Planner) firewall.Planner { return exitPlanner{p} }

// parsedRules caches exit rules by their text (every session's profile
// carries them as text).
var parsedRules sync.Map

func rulesOf(text string) []policy.Rule {
	if text == "" {
		return nil
	}
	if v, ok := parsedRules.Load(text); ok {
		return v.([]policy.Rule)
	}
	var out []policy.Rule
	// Formatted by policy.FormatRules: parse rule by rule, so one bad rule
	// does not take the others with it.
	for _, r := range strings.Split(text, ";") {
		if rule, err := policy.ParseRule(r); err == nil {
			out = append(out, rule)
		}
	}
	parsedRules.Store(text, out)
	return out
}

func (e exitPlanner) Routes(key, pol string) []firewall.Route {
	var out []firewall.Route
	for _, h := range e.p.Plan(key, rulesOf(pol)) {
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

// gatewayPolicy turns a gateway setting (TUNNEL_TRANSIT_GATEWAY: a node, or
// several balanced) into exit rules; "" leaves the gateway rules.
func gatewayPolicy(gw string) string {
	if gw == "" {
		return ""
	}
	r, err := policy.GatewayRule(gw)
	if err != nil {
		return ""
	}
	return r.String()
}
