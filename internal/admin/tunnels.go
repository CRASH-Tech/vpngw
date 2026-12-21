package admin

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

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
	m.HandleFunc("POST /admin/tunnels/regenerate-key", a.RequireAdmin(a.tunnelRegenerateKey))
	m.HandleFunc("POST /admin/tunnels/transit-gateway", a.RequireAdmin(a.tunnelTransitGateway))
	m.HandleFunc("POST /admin/tunnels/exports", a.RequireAdmin(a.tunnelExports))
	m.HandleFunc("POST /admin/tunnels/policy", a.RequireAdmin(a.tunnelPolicy))
	m.HandleFunc("POST /admin/tunnels/invite", a.RequireAdmin(a.tunnelInvite))
	m.HandleFunc("POST /admin/tunnels/invite/revoke", a.RequireAdmin(a.tunnelRevokeInvite))
	m.HandleFunc("POST /admin/tunnels/join", a.RequireAdmin(a.tunnelJoin))
}

// peerForm holds the add/edit form, also to show it again after an error.
type peerForm struct {
	Edit      bool // editing a saved peer (name is fixed)
	Name      string
	PublicKey string
	Endpoint  string
	Transport string
	PSK       string
	Keepalive string
	Disabled  bool
}

func formFromRequest(r *http.Request) peerForm {
	return peerForm{
		Edit:      r.FormValue("edit") == "1",
		Name:      strings.TrimSpace(r.FormValue("name")),
		PublicKey: strings.TrimSpace(r.FormValue("public_key")),
		Endpoint:  strings.TrimSpace(r.FormValue("endpoint")),
		Transport: r.FormValue("transport"),
		PSK:       r.FormValue("psk"),
		Keepalive: strings.TrimSpace(r.FormValue("keepalive")),
		Disabled:  r.FormValue("disabled") == "1",
	}
}

func (a *Admin) pools() []netip.Prefix {
	return a.Cfg.Pools().Ranges()
}

func (a *Admin) tunnelsPage(w http.ResponseWriter, r *http.Request) {
	a.renderTunnels(w, r, http.StatusOK, nil, "", nil)
}

// renderTunnels shows the page; form (if not nil) refills the peer form.
// extra adds to the page's data (a new join string, a join error).
func (a *Admin) renderTunnels(w http.ResponseWriter, r *http.Request, status int, form *peerForm, formErr string, extra map[string]any) {
	t := a.Hooks.Tunnels
	st := t.Status()
	nodeAddr, nodeAuto := t.NodeAddress()
	data := map[string]any{"Status": st, "Transports": []string{"", "udp", "aead", "tls"},
		"KeyConfigured": t.KeyConfigured(), "SiteName": t.SiteName(), "Listen": a.Cfg.Str("TUNNEL_LISTEN"), "Address": nodeAddr.String(), "AddressAuto": nodeAuto, "Transport": a.Cfg.Str("TUNNEL_TRANSPORT"),
		"GroupRules": a.groupRules(), "TransitSources": prefixesString(a.Cfg.TransitSources()),
		"TransitGateway": a.Cfg.Str("TUNNEL_TRANSIT_GATEWAY")}
	_, data["TransitFixed"] = a.Cfg.EnvValue("TUNNEL_TRANSIT_GATEWAY")
	if doms := a.Cfg.TransitDomains(); len(doms) > 0 {
		dp := &policy.Profile{Domains: doms}
		labels := dp.DomainLabels()
		data["TransitExcept"] = dp.ExceptLabels()
		via := "the host's default gateway"
		if gw := a.Cfg.TransitDomainsGateway(); gw != "" {
			via = a.describeGateway(gw)
		}
		_, dnsServer := a.Cfg.DomainPool()
		data["TransitDomains"], data["TransitDomainsVia"], data["DomainDNS"] = labels, via, dnsServer
	}
	data["Exits"] = t.Exits()
	pl := t.Planner()
	data["Policy"] = strings.ReplaceAll(a.Cfg.Str("TUNNEL_POLICY"), "; ", "\n")
	_, data["PolicyFixed"] = a.Cfg.EnvValue("TUNNEL_POLICY")
	data["PolicyProblems"] = pl.RuleProblems(t.Rules())
	data["FailbackHold"] = a.Cfg.Dur("TUNNEL_FAILBACK_HOLD").String()
	clients := map[netip.Prefix]map[string]int{}
	if a.Hooks.ExitClients != nil {
		clients = a.Hooks.ExitClients()
	}
	for _, e := range st.Exits {
		if clients[e.Prefix] == nil {
			clients[e.Prefix] = map[string]int{}
		}
	}
	data["ExitClients"] = clients
	data["Exports"], data["ACL"] = prefixesString(t.Exports()), strings.Join(t.ACL(), " ")
	_, data["ExportsFixed"] = a.Cfg.EnvValue("TUNNEL_EXPORTS")
	data["Routed"] = prefixesString(a.Cfg.RoutedSources())
	_, data["RoutedFixed"] = a.Cfg.EnvValue("ROUTED_SOURCES")
	data["RoutedProblems"] = t.RoutedProblems()
	data["SourceRoutes"] = t.SourceRoutes()
	data["LANRoutes"] = t.LANRoutes(a.Hooks.HostSource)
	_, data["ACLFixed"] = a.Cfg.EnvValue("TUNNEL_EXPORT_ACL")
	if gw := a.Cfg.Str("TUNNEL_TRANSIT_GATEWAY"); gw != "" {
		data["TransitGatewayInfo"] = a.gatewayInfo(gw)
	}
	var public []string
	for _, e := range t.PublicEndpoints() {
		public = append(public, e.String())
	}
	data["PublicEndpoints"] = public
	if form == nil {
		form = &peerForm{PublicKey: strings.TrimSpace(r.URL.Query().Get("key"))}
		if name := r.URL.Query().Get("edit"); name != "" {
			for _, p := range st.Peers {
				if strings.EqualFold(p.Name, name) && p.Source == "admin" {
					form = &peerForm{Edit: true, Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, Transport: p.Transport,
						Keepalive: strconv.Itoa(p.Keepalive), Disabled: p.Disabled}
				}
			}
		}
	}
	data["Form"] = form
	data["CanInvite"], data["Invites"] = t.CanInvite(), t.Invites()
	data["InviteTTLs"] = inviteTTLs
	for k, v := range extra {
		data[k] = v
	}
	if formErr != "" {
		data["FormError"] = formErr
	}
	if name := r.URL.Query().Get("config"); name != "" {
		for _, p := range st.Peers {
			if strings.EqualFold(p.Name, name) {
				data["ConfigPeer"] = p.Name
				data["RemoteConfig"] = t.RemoteConfig(p.Peer)
			}
		}
	}
	a.Render(w, r, status, "admin_tunnels", &portal.Page{Title: "Tunnels", Nav: "tunnels", Data: data})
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

func (a *Admin) tunnelSave(w http.ResponseWriter, r *http.Request) {
	t := a.Hooks.Tunnels
	f := formFromRequest(r)
	fail := func(msg string) {
		a.renderTunnels(w, r, http.StatusUnprocessableEntity, &f, msg, nil)
	}
	p := tunnels.Peer{Name: f.Name, PublicKey: f.PublicKey, Endpoint: f.Endpoint, Transport: f.Transport, PSK: f.PSK,
		Disabled: f.Disabled, Source: "admin"}
	if f.Keepalive != "" {
		n, err := strconv.Atoi(f.Keepalive)
		if err != nil || n < 0 {
			fail("Keepalive must be a number of seconds.")
			return
		}
		p.Keepalive = n
	}
	if p.PSK == "" && f.Edit {
		if old, ok := findPeer(t, p.Name); ok {
			p.PSK = old.PSK
		}
	}
	if err := t.Validate(p); err != nil {
		fail("Site not saved: " + err.Error())
		return
	}
	if err := t.Save(p); err != nil {
		fail(err.Error())
		return
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r),
		fmt.Sprintf("tunnel peer %s saved: endpoint %q", p.Name, p.Endpoint))
	portal.Flash(w, "ok", "Site "+p.Name+" saved and applied.")
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

// inviteTTLs are the validities offered for a join string.
var inviteTTLs = []struct{ Value, Label string }{{"1h", "1 hour"}, {"24h", "1 day"}, {"168h", "7 days"}}

// tunnelInvite creates an invitation and shows its join string once.
func (a *Admin) tunnelInvite(w http.ResponseWriter, r *http.Request) {
	ttl, err := time.ParseDuration(r.FormValue("ttl"))
	if err != nil {
		ttl = tunnels.DefaultInviteTTL
	}
	s, exp, err := a.Hooks.Tunnels.Invite(ttl, a.actor(r))
	if err != nil {
		portal.Flash(w, "bad", "No invitation: "+err.Error())
		http.Redirect(w, r, "/admin/tunnels#invite", http.StatusSeeOther)
		return
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r),
		"created a mesh invitation valid until "+exp.UTC().Format(time.RFC3339))
	a.renderTunnels(w, r, http.StatusOK, nil, "", map[string]any{"NewInvite": s, "NewInviteExpires": exp})
}

func (a *Admin) tunnelRevokeInvite(w http.ResponseWriter, r *http.Request) {
	key := r.FormValue("key")
	if err := a.Hooks.Tunnels.RevokeInvite(key); err != nil {
		portal.Flash(w, "bad", "Not revoked: "+err.Error())
	} else {
		a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "revoked the mesh invitation with join key "+key)
		portal.Flash(w, "ok", "Invitation revoked.")
	}
	http.Redirect(w, r, "/admin/tunnels#invite", http.StatusSeeOther)
}

// tunnelJoin links this node with the node of a join string.
func (a *Admin) tunnelJoin(w http.ResponseWriter, r *http.Request) {
	s := strings.TrimSpace(r.FormValue("string"))
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	name, err := a.Hooks.Tunnels.Join(ctx, s)
	if err != nil {
		a.renderTunnels(w, r, http.StatusUnprocessableEntity, nil, "", map[string]any{"JoinError": err.Error(), "JoinString": s})
		return
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "joined the mesh through node "+name)
	portal.Flash(w, "ok", "Linked with "+name+": this node is part of its mesh now.")
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

// tunnelExports sets what this node offers to the mesh (TUNNEL_EXPORTS)
// and who may use it (TUNNEL_EXPORT_ACL).
func (a *Admin) tunnelExports(w http.ResponseWriter, r *http.Request) {
	back := func(kind, msg string) {
		portal.Flash(w, kind, msg)
		http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
	}
	exports := strings.Join(config.SplitList(r.FormValue("exports")), " ")
	acl := strings.Join(config.SplitList(r.FormValue("acl")), " ")
	routed := strings.Join(config.SplitList(r.FormValue("routed")), " ")
	if _, err := tunnels.ParseExports(exports, a.pools()); err != nil {
		back("bad", "Networks not saved: "+err.Error())
		return
	}
	if err := config.ValidateSetting("ROUTED_SOURCES", routed); err != nil {
		back("bad", "Routed sources not saved: "+err.Error())
		return
	}
	changes := map[string]*string{}
	if _, env := a.Cfg.EnvValue("TUNNEL_EXPORTS"); !env {
		changes["TUNNEL_EXPORTS"] = &exports
	}
	if _, env := a.Cfg.EnvValue("TUNNEL_EXPORT_ACL"); !env {
		changes["TUNNEL_EXPORT_ACL"] = &acl
	}
	if _, env := a.Cfg.EnvValue("ROUTED_SOURCES"); !env && r.Form.Has("routed") {
		changes["ROUTED_SOURCES"] = &routed
	}
	for k, v := range changes {
		if err := a.Store.SetSetting(k, v, a.actor(r)); err != nil {
			a.Error(w, r, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := a.Cfg.Apply(changes); err != nil {
		back("bad", err.Error())
		return
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), fmt.Sprintf("exports %q, for %q, routed sources %q", exports, acl, routed))
	back("ok", "The mesh is told what this node offers.")
}

// tunnelRegenerateKey replaces this node's generated key pair.
func (a *Admin) tunnelRegenerateKey(w http.ResponseWriter, r *http.Request) {
	pub, err := a.Hooks.Tunnels.RegenerateKey()
	if err != nil {
		portal.Flash(w, "bad", "Key not regenerated: "+err.Error())
		http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
		return
	}
	a.Core.Audit("warn", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "regenerated the tunnel node key, new public key "+pub)
	portal.Flash(w, "warn", "New public key "+pub+". Tunnels stay down until every site has it (Edit site → Public key, or TUNNEL_PEER_<NAME>_PUBLIC_KEY).")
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
	if err := t.Validate(p); err != nil {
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

// tunnelTransitGateway sets TUNNEL_TRANSIT_GATEWAY: the internet exit for
// hosts that route through this node.
func (a *Admin) tunnelTransitGateway(w http.ResponseWriter, r *http.Request) {
	gw := strings.TrimSpace(r.FormValue("gateway"))
	if _, env := a.Cfg.EnvValue("TUNNEL_TRANSIT_GATEWAY"); env {
		portal.Flash(w, "bad", "TUNNEL_TRANSIT_GATEWAY is set in the environment and cannot be changed here.")
		http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
		return
	}
	if gw != "" {
		if p, ok := a.Hooks.Tunnels.Find(gw); !ok || !p.Exit {
			portal.Flash(w, "bad", "Choose a node that is an internet exit (it exports 0.0.0.0/0).")
			http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
			return
		}
	}
	if err := a.Store.SetSetting("TUNNEL_TRANSIT_GATEWAY", &gw, a.actor(r)); err != nil {
		a.Error(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.Cfg.Apply(map[string]*string{"TUNNEL_TRANSIT_GATEWAY": &gw}); err != nil {
		portal.Flash(w, "bad", err.Error())
		http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
		return
	}
	desc := "the host's default gateway"
	if gw != "" {
		desc = "site " + gw
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), "internet of routed hosts via "+desc)
	portal.Flash(w, "ok", "Routed hosts now reach the internet via "+desc+".")
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
}

func (a *Admin) tunnelRestart(w http.ResponseWriter, r *http.Request) {
	a.Hooks.Tunnels.Restart()
	a.Core.Audit("info", "admin.restart", a.actor(r), "", "", portal.ClientIP(r), "restarted the tunnel node")
	portal.Flash(w, "ok", "Tunnel node is restarting; tunnels reconnect in a few seconds.")
	http.Redirect(w, r, "/admin/tunnels", http.StatusSeeOther)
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

// tunnelPolicy sets the gateway rules (TUNNEL_POLICY).
func (a *Admin) tunnelPolicy(w http.ResponseWriter, r *http.Request) {
	back := func(kind, msg string) {
		portal.Flash(w, kind, msg)
		http.Redirect(w, r, "/admin/tunnels#exits", http.StatusSeeOther)
	}
	if _, env := a.Cfg.EnvValue("TUNNEL_POLICY"); env {
		back("bad", "TUNNEL_POLICY is set in the environment and cannot be changed here.")
		return
	}
	rules, err := policy.ParseRules(r.FormValue("policy"))
	if err != nil {
		back("bad", "Rules not saved: "+err.Error())
		return
	}
	text := policy.FormatRules(rules)
	if err := a.Store.SetSetting("TUNNEL_POLICY", &text, a.actor(r)); err != nil {
		a.Error(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.Cfg.Apply(map[string]*string{"TUNNEL_POLICY": &text}); err != nil {
		back("bad", err.Error())
		return
	}
	a.Core.Audit("info", "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), fmt.Sprintf("exit rules %q", text))
	back("ok", "Exit rules applied: clients move to their new exits now.")
}
