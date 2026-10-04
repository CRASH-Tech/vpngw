package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"vpngw/internal/config"
	"vpngw/internal/policy"
	"vpngw/internal/portal"
	"vpngw/internal/tunnels"
)

func (a *Admin) registerTunnels() {
	m := a.Mux
	m.HandleFunc("GET /admin/tunnels", a.RequireAdmin(a.tunnelsPage))
	m.HandleFunc("POST /admin/tunnels", a.RequireAdmin(a.tunnelSave))
	m.HandleFunc("POST /admin/tunnels/delete", a.RequireAdmin(a.tunnelDelete))
	m.HandleFunc("POST /admin/tunnels/toggle", a.RequireAdmin(a.tunnelToggle))
	m.HandleFunc("POST /admin/tunnels/restart", a.RequireAdmin(a.tunnelRestart))
}

type tunnelRoute struct {
	Prefix string
	Peer   string
	Dev    string
	State  string // installed interface or "unreachable"
}

func (a *Admin) pools() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range a.Cfg.Pools() {
		out = append(out, p)
	}
	return out
}

func (a *Admin) tunnelsPage(w http.ResponseWriter, r *http.Request) {
	t := a.Hooks.Tunnels
	st := t.Status()
	installed := map[string]string{}
	if a.Hooks.PeerRoutes != nil {
		installed = a.Hooks.PeerRoutes()
	}
	var routes []tunnelRoute
	for _, rt := range t.Routes() {
		routes = append(routes, tunnelRoute{Prefix: rt.Prefix.String(), Peer: rt.Peer, Dev: rt.Dev, State: installed[rt.Prefix.String()]})
	}
	data := map[string]any{"Status": st, "Routes": routes, "Transports": []string{"", "udp", "aead", "tls"},
		"Listen": a.Cfg.Str("TUNNEL_LISTEN"), "Address": a.Cfg.Str("TUNNEL_ADDRESS"), "Transport": a.Cfg.Str("TUNNEL_TRANSPORT"),
		"Gateways": a.gatewayUsage()}
	if name := r.URL.Query().Get("edit"); name != "" {
		for _, p := range st.Peers {
			if strings.EqualFold(p.Name, name) && p.Source == "admin" {
				data["Edit"] = p.Peer
				data["EditSubnets"] = prefixesString(p.Subnets)
			}
		}
	}
	if name := r.URL.Query().Get("config"); name != "" {
		for _, p := range st.Peers {
			if strings.EqualFold(p.Name, name) {
				endpoint := ""
				if l := a.Cfg.Str("TUNNEL_LISTEN"); l != "" {
					if _, port, ok := strings.Cut(l, ":"); ok {
						endpoint = a.Cfg.Str("VPN_HOSTNAME") + ":" + port
					}
				}
				data["ConfigPeer"] = p.Name
				data["RemoteConfig"] = t.RemoteConfig(p.Peer, endpoint)
			}
		}
	}
	a.Render(w, r, http.StatusOK, "admin_tunnels", &portal.Page{Title: "Tunnels", Nav: "tunnels", Data: data})
}

// gatewayUsage lists vpnGateway values used by IdP groups (of users with a
// password) and the emergency admin, with what they resolve to.
func (a *Admin) gatewayUsage() map[string]string {
	out := map[string]string{}
	add := func(gw string) {
		if gw != "" {
			out[gw] = a.describeGateway(gw)
		}
	}
	add(a.Cfg.Str("EMERGENCY_GATEWAY"))
	if users, err := a.Store.UsersWithPassword(); err == nil {
		for _, u := range users {
			for _, o := range a.Core.AvailableLogins(u) {
				if o.Profile != nil {
					add(o.Profile.Gateway)
				}
			}
		}
	}
	return out
}

func (a *Admin) describeGateway(gw string) string {
	if a.Hooks.Tunnels != nil {
		if p, ok := a.Hooks.Tunnels.Find(gw); ok {
			return "tunnel peer " + p.Name + " (" + p.Interface() + ")"
		}
	}
	if _, err := netip.ParseAddr(gw); err == nil {
		return "next hop " + gw
	}
	return "interface " + gw
}

func prefixesString(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

func (a *Admin) tunnelSave(w http.ResponseWriter, r *http.Request) {
	t := a.Hooks.Tunnels
	p := tunnels.Peer{
		Name:      strings.TrimSpace(r.FormValue("name")),
		PublicKey: strings.TrimSpace(r.FormValue("public_key")),
		Endpoint:  strings.TrimSpace(r.FormValue("endpoint")),
		Transport: r.FormValue("transport"),
		PSK:       r.FormValue("psk"),
		Exit:      r.FormValue("exit") == "1",
		NAT:       r.FormValue("nat") == "1",
		Disabled:  r.FormValue("disabled") == "1",
		Source:    "admin",
	}
	p.Keepalive, _ = strconv.Atoi(r.FormValue("keepalive"))
	for _, s := range config.SplitList(r.FormValue("subnets")) {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.Addr().Is4() {
			portal.Flash(w, "bad", "Invalid subnet "+s)
			http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
			return
		}
		p.Subnets = append(p.Subnets, pfx.Masked())
	}
	p.Subnets = policy.Aggregate(p.Subnets)
	if p.PSK == "" && r.FormValue("keep_psk") == "1" {
		if old, ok := findPeer(t, p.Name); ok {
			p.PSK = old.PSK
		}
	}
	if err := t.Validate(p, a.pools()); err != nil {
		portal.Flash(w, "bad", "Peer not saved: "+err.Error())
		http.Redirect(w, r, "/admin/tunnels?edit="+p.Name, http.StatusSeeOther)
		return
	}
	if err := t.Save(p); err != nil {
		portal.Flash(w, "bad", err.Error())
	} else {
		a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r),
			fmt.Sprintf("tunnel peer %s saved: endpoint %q, subnets %s, exit %v", p.Name, p.Endpoint, prefixesString(p.Subnets), p.Exit))
		portal.Flash(w, "ok", "Peer "+p.Name+" saved and applied.")
	}
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

func findPeer(t *tunnels.Manager, name string) (tunnels.Peer, bool) {
	for _, p := range t.Peers() {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return tunnels.Peer{}, false
}

func (a *Admin) tunnelDelete(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if err := a.Hooks.Tunnels.Delete(name); err != nil {
		portal.Flash(w, "bad", err.Error())
	} else {
		a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "tunnel peer "+name+" deleted")
		portal.Flash(w, "ok", "Peer "+name+" deleted.")
	}
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

func (a *Admin) tunnelToggle(w http.ResponseWriter, r *http.Request) {
	t := a.Hooks.Tunnels
	p, ok := findPeer(t, r.FormValue("name"))
	if !ok || p.Source != "admin" {
		portal.Flash(w, "bad", "Only peers added in the panel can be changed here.")
		http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
		return
	}
	p.Disabled = !p.Disabled
	if err := t.Validate(p, a.pools()); err != nil {
		portal.Flash(w, "bad", err.Error())
	} else if err := t.Save(p); err != nil {
		portal.Flash(w, "bad", err.Error())
	} else {
		state := "enabled"
		if p.Disabled {
			state = "disabled"
		}
		a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "tunnel peer "+p.Name+" "+state)
		portal.Flash(w, "ok", "Peer "+p.Name+" "+state+".")
	}
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

func (a *Admin) tunnelRestart(w http.ResponseWriter, r *http.Request) {
	a.Hooks.Tunnels.Restart()
	a.Core.Audit("info", "admin.restart", a.actor(r), "", "", portal.ClientIP(r), "restarted the tunnel node")
	portal.Flash(w, "ok", "Tunnel node is restarting; tunnels reconnect in a few seconds.")
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

// profileTunnels describes how a profile's traffic leaves: subnets behind
// peers it may use, and its default route.
func (a *Admin) profileTunnels(p *policy.Profile) (via []string, def string) {
	if a.Hooks.Tunnels != nil {
		for _, rt := range a.Hooks.Tunnels.Routes() {
			inter := policy.Subtract([]netip.Prefix{rt.Prefix}, policy.Subtract([]netip.Prefix{rt.Prefix}, p.Allow))
			if len(inter) > 0 {
				via = append(via, fmt.Sprintf("%s → peer %s (%s)", prefixesString(inter), rt.Peer, rt.Dev))
			}
		}
	}
	sort.Strings(via)
	def = "host default gateway"
	if p.Gateway != "" {
		def = a.describeGateway(p.Gateway)
	}
	return via, def
}
