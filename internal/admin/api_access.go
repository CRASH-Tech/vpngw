package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/geoip"
	"vpngw/internal/policy"
	"vpngw/internal/portal"
	"vpngw/internal/store"
	"vpngw/internal/tunnels"
)

// Access in the JSON API: sessions, users, the journal, this node's traffic.

func (a *Admin) registerAccessAPI() {
	m := a.Mux
	m.HandleFunc("GET /api/sessions", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.liveSessions()) }))
	m.HandleFunc("GET /api/sessions/stream", a.api(func(w http.ResponseWriter, r *http.Request) {
		stream(w, r, 5*time.Second, "sessions", func() (any, error) { return a.liveSessions(), nil })
	}))
	m.HandleFunc("GET /api/sessions/{ip}", a.api(a.apiSessionCheck))
	m.HandleFunc("POST /api/sessions/{ip}/disconnect", a.api(a.apiDisconnect))
	m.HandleFunc("GET /api/mesh/sessions", a.api(a.apiMeshSessions))
	m.HandleFunc("GET /api/users", a.api(a.apiUsers))
	m.HandleFunc("POST /api/users/revalidate", a.api(a.apiRevalidate))
	m.HandleFunc("GET /api/users/{name}", a.api(a.apiUser))
	m.HandleFunc("GET /api/users/{name}/traffic", a.api(a.apiUserTraffic))
	m.HandleFunc("GET /api/users/{name}/sessions", a.api(a.apiUserSessions))
	m.HandleFunc("GET /api/users/{name}/download/{kind}", a.api(a.apiUserDownload))
	m.HandleFunc("POST /api/users/{name}/revoke", a.api(a.apiRevoke))
	m.HandleFunc("DELETE /api/users/{name}/rules", a.api(a.apiResetRules))
	m.HandleFunc("GET /api/journal", a.api(a.apiJournal))
	m.HandleFunc("GET /api/journal.csv", a.api(a.auditCSV))
	m.HandleFunc("GET /api/traffic", a.api(a.apiTraffic))
}

// --- sessions ---

// LiveSession is a VPN session of this node.
type LiveSession struct {
	User       string    `json:"user"`
	Email      string    `json:"email,omitempty"`
	Login      string    `json:"login"`
	Group      string    `json:"group,omitempty"`
	Emergency  bool      `json:"emergency,omitempty"`
	Protocol   string    `json:"proto"`
	Addr       string    `json:"addr"`
	From       string    `json:"from"`
	Country    string    `json:"cc,omitempty"` // the country of from
	State      string    `json:"state"`        // active, or pending while the client connects
	Since      time.Time `json:"since,omitzero"`
	Created    time.Time `json:"created"`
	In         uint64    `json:"in"` // from the client
	Out        uint64    `json:"out"`
	RateIn     float64   `json:"rate_in"`
	RateOut    float64   `json:"rate_out"`
	Profile    string    `json:"profile,omitempty"`
	Gateway    string    `json:"gateway,omitempty"`
	Networks   []string  `json:"networks"`
	FullTunnel bool      `json:"full_tunnel,omitempty"`
	Widened    bool      `json:"widened,omitempty"` // the profile changed: new routes after a reconnect
	// Exit: where its internet leaves now (this node without the
	// internet); ExitCC: that node's country.
	Exit   string `json:"exit,omitempty"`
	ExitCC string `json:"exit_cc,omitempty"`
	// Current: the profile now (firewall, DNS); Routed: the one the client
	// got its routes with, when they differ.
	Current *apiProfile `json:"current,omitempty"`
	Routed  *apiProfile `json:"routed,omitempty"`
}

// exitOf names a profile's exit node and its country (tunnels.ExitNamer):
// one snapshot of the mesh for a whole list.
type exitOf func(*policy.Profile) (string, string)

func (a *Admin) exits() exitOf {
	name := func(*policy.Profile) string { return a.Cfg.SiteName() }
	if a.Hooks.Tunnels != nil {
		name = a.Hooks.Tunnels.ExitNamer()
	}
	return func(p *policy.Profile) (string, string) {
		e := name(p)
		return e, a.countryOfNode(e)
	}
}

// countryOfNode is a mesh node's country ("" unknown or no node).
func (a *Admin) countryOfNode(name string) string {
	if name == "" || a.NodeCountry == nil {
		return ""
	}
	return a.NodeCountry(name)
}

func liveSession(s core.Session, exit exitOf) LiveSession {
	out := LiveSession{User: s.Username, Email: s.Email, Login: s.Login, Group: s.Group, Emergency: s.Emergency, Protocol: s.Protocol,
		Addr: s.VPNIP.String(), From: s.ClientIP, State: s.State, Created: s.CreatedAt, In: s.BytesIn, Out: s.BytesOut,
		RateIn: s.RateIn, RateOut: s.RateOut, Networks: []string{}, Widened: s.RoutesWidened}
	if s.State == "active" {
		out.Since = s.StartedAt
	}
	if p := s.Profile; p != nil {
		out.Profile, out.Gateway, out.FullTunnel = p.ID, p.Gateway, p.FullTunnel
		out.Networks = prefixStrings(p.Networks())
		out.Current = profileView(p)
		out.Exit, out.ExitCC = exit(p)
		if s.Routed != nil && s.Routed.ID != p.ID {
			out.Routed = profileView(s.Routed)
		}
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// Totals of a list of sessions.
type Totals struct {
	Count   int     `json:"count"`
	In      uint64  `json:"in"`
	Out     uint64  `json:"out"`
	RateIn  float64 `json:"rate_in"`
	RateOut float64 `json:"rate_out"`
}

type liveSessions struct {
	Sessions []LiveSession `json:"sessions"`
	Totals   Totals        `json:"totals"`
	Geo      string        `json:"geo,omitempty"` // where the countries come from (geoip.Status.Source)
}

// geo is the country database of the mesh; nil without one.
func (a *Admin) geo() *geoip.DB {
	if a.Hooks.Tunnels == nil {
		return nil
	}
	return a.Hooks.Tunnels.Geo
}

// geoSource is where the countries come from, when there is a database.
func (a *Admin) geoSource() string {
	if g := a.geo(); g != nil {
		return g.Status().Source
	}
	return ""
}

func (a *Admin) liveSessions() liveSessions {
	out := liveSessions{Sessions: []LiveSession{}}
	if a.Core == nil {
		return out
	}
	geo, exit := a.geo(), a.exits()
	for _, s := range a.Core.Sessions() {
		ls := liveSession(s, exit)
		ls.Country = geo.CountryOf(ls.From)
		out.Sessions = append(out.Sessions, ls)
		out.Totals.Count++
		out.Totals.In += s.BytesIn
		out.Totals.Out += s.BytesOut
		out.Totals.RateIn += s.RateIn
		out.Totals.RateOut += s.RateOut
	}
	out.Geo = a.geoSource()
	return out
}

type apiCheck struct {
	Session  LiveSession     `json:"session"`
	Firewall apiFirewall     `json:"firewall"`
	Dests    []destCheck     `json:"dests"`
	Gateway  string          `json:"gateway"` // where the internet goes
	Counters []apiCounter    `json:"counters"`
	DNS      []string        `json:"dns"`
	Domains  *apiDomainNames `json:"domains,omitempty"`
}

type apiFirewall struct {
	Present  bool   `json:"present"`
	Chain    string `json:"chain,omitempty"`
	Mark     string `json:"mark,omitempty"`
	Accepted string `json:"accepted,omitempty"` // all sessions of the profile
	Error    string `json:"error,omitempty"`
}

type apiCounter struct {
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
}

type apiDomainNames struct {
	Include  []string `json:"include"`
	Except   []string `json:"except,omitempty"`
	Upstream []string `json:"upstream,omitempty"` // empty: this gateway's resolvers
}

func (a *Admin) apiSessionCheck(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "not an address: "+r.PathValue("ip"))
		return
	}
	s, ok := a.Core.SessionByIP(ip)
	if !ok {
		apiError(w, http.StatusNotFound, "no session with the address "+ip.String()+" on this node")
		return
	}
	c := a.checkSession(s, r.URL.Query().Get("dst"))
	a.destSeen(r.Context(), s, c.Dests)
	out := apiCheck{Session: liveSession(s, a.exits()), Dests: c.Dests, Gateway: c.Gateway, Counters: []apiCounter{}, DNS: []string{},
		Firewall: apiFirewall{c.FW.InFirewall, c.FW.Chain, c.FW.Mark, c.FW.Accepted, c.FW.Error}}
	if out.Dests == nil {
		out.Dests = []destCheck{}
	}
	for k, v := range c.Counters {
		out.Counters = append(out.Counters, apiCounter{k, v[0]})
	}
	sort.Slice(out.Counters, func(i, j int) bool { return out.Counters[i].Name < out.Counters[j].Name })
	if p := s.Profile; p != nil {
		for _, d := range p.DNS {
			out.DNS = append(out.DNS, d.String())
		}
		if len(p.Domains) > 0 {
			out.Domains = &apiDomainNames{Include: p.DomainLabels(), Except: p.ExceptLabels()}
			for _, u := range p.Upstream {
				out.Domains.Upstream = append(out.Domains.Upstream, u.String())
			}
		}
	}
	writeJSON(w, out)
}

func (a *Admin) apiDisconnect(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "not an address: "+r.PathValue("ip"))
		return
	}
	if err := a.Core.Disconnect(ip, "disconnected by administrator", a.actor(r)); err != nil {
		apiError(w, http.StatusNotFound, "disconnect "+ip.String()+": "+err.Error())
		return
	}
	writeJSON(w, map[string]string{"message": "Session " + ip.String() + " disconnected."})
}

type meshSessions struct {
	Sessions []tunnels.MeshSession `json:"sessions"`
	Errors   map[string]string     `json:"errors"`        // node: why it did not answer
	Geo      string                `json:"geo,omitempty"` // where the countries come from
}

func (a *Admin) apiMeshSessions(w http.ResponseWriter, r *http.Request) {
	out := meshSessions{Sessions: []tunnels.MeshSession{}, Errors: map[string]string{}, Geo: a.geoSource()}
	if a.Hooks.Tunnels != nil {
		list, errs := a.Hooks.Tunnels.MeshSessions(r.Context())
		if list != nil {
			out.Sessions = list
		}
		for i := range out.Sessions {
			out.Sessions[i].ExitCC = a.countryOfNode(out.Sessions[i].Exit)
		}
		if errs != nil {
			out.Errors = errs
		}
	}
	writeJSON(w, out)
}

// --- users ---

// APIUser is a user as the list shows it.
type APIUser struct {
	Name           string    `json:"name"`
	Email          string    `json:"email,omitempty"`
	FullName       string    `json:"full_name,omitempty"`
	Admin          bool      `json:"admin,omitempty"`
	Permanent      bool      `json:"permanent,omitempty"` // the password never ends, no IdP checks
	Status         string    `json:"status"`              // active, revoked, expired, or none (no password yet)
	Groups         []string  `json:"groups"`              // VPN groups
	LastCheck      time.Time `json:"last_check,omitzero"`
	LastCheckOK    time.Time `json:"last_check_ok,omitzero"`
	LastCheckError string    `json:"last_check_error,omitempty"`
	IdPFailSince   time.Time `json:"idp_fail_since,omitzero"`
	LastLogin      time.Time `json:"last_login,omitzero"`
	// BlockedUntil: the VPN refuses the user's sign-ins until then, after
	// wrong passwords (the user's block or an address's).
	BlockedUntil time.Time `json:"blocked_until,omitzero"`
	Sessions     int       `json:"sessions"`
	Day          [2]int64  `json:"day"`   // received, sent in 24 hours
	Month        [2]int64  `json:"month"` // in 30 days
}

func (a *Admin) apiUserOf(u *store.User) APIUser {
	status := u.Status
	if status != store.StatusActive && status != store.StatusRevoked && status != store.StatusExpired {
		status = "none"
	}
	groups := a.Core.VPNGroups(u)
	if groups == nil {
		groups = []string{}
	}
	out := APIUser{Name: u.Username, Email: u.Email, FullName: u.Name, Admin: u.IsAdmin, Permanent: u.PwPermanent && u.HasPassword(), Status: status, Groups: groups,
		LastCheck: u.LastCheckAt, LastCheckOK: u.LastCheckOKAt, LastCheckError: u.LastCheckError, IdPFailSince: u.IdPFailSince,
		LastLogin: u.LastLoginAt}
	for _, b := range a.Core.UserBlocks(u.Username) {
		if b.Until.After(out.BlockedUntil) {
			out.BlockedUntil = b.Until
		}
	}
	return out
}

func (a *Admin) apiUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.Store.Users()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	day, _ := a.Store.TrafficTotals(now.Add(-24 * time.Hour))
	month, _ := a.Store.TrafficTotals(now.Add(-30 * 24 * time.Hour))
	active := map[int64]int{}
	for _, s := range a.Core.Sessions() {
		active[s.UserID]++
	}
	out := []APIUser{}
	for _, u := range users {
		au := a.apiUserOf(u)
		au.Sessions, au.Day, au.Month = active[u.ID], day[u.ID], month[u.ID]
		out = append(out, au)
	}
	writeJSON(w, map[string]any{"users": out})
}

// userByName finds the user of the path, or answers 404.
// apiUserDownload sends a profile of the user's login, as the portal
// would: the administrator tries what the user gets.
func (a *Admin) apiUserDownload(w http.ResponseWriter, r *http.Request) {
	u := a.userByName(w, r)
	if u == nil {
		return
	}
	if user, _ := policy.SplitLogin(r.URL.Query().Get("login")); !strings.EqualFold(user, u.Username) {
		apiError(w, http.StatusBadRequest, "the login is not "+u.Username+"'s")
		return
	}
	a.WriteProfile(w, r, u, u.Username, "admin.download", a.CurrentSession(r).Username)
}

func (a *Admin) userByName(w http.ResponseWriter, r *http.Request) *store.User {
	u, err := a.Store.UserByUsername(r.PathValue("name"))
	if err != nil {
		if store.IsNotFound(err) {
			apiError(w, http.StatusNotFound, "nobody named "+r.PathValue("name")+" has signed in to the portal of this node")
		} else {
			apiError(w, http.StatusInternalServerError, err.Error())
		}
		return nil
	}
	return u
}

// APIUserDetail is one user: identity, logins, live sessions.
type APIUserDetail struct {
	APIUser
	Sub         string        `json:"sub"`
	PwIssued    time.Time     `json:"password_issued,omitzero"`
	PwExpires   time.Time     `json:"password_expires,omitzero"` // PASSWORD_LIFETIME after it was issued
	SessionEnds time.Time     `json:"session_ends,omitzero"`     // the IdP session (refresh token)
	IdPGroups   []string      `json:"idp_groups"`
	Logins      []APILogin    `json:"logins"`
	Live        []LiveSession `json:"live"`
	Claim       string        `json:"claim,omitempty"` // the routes claim, indented
	// Rules: the user's own (portal); RuleNotes what they do not do as
	// written.
	Rules     policy.Rules  `json:"rules"`
	RuleNotes []policy.Note `json:"rule_notes"`
	// Blocks keep the user out of the VPN: the user's own, then those of
	// addresses the user's logins failed from.
	Blocks []fwBlock `json:"blocks"`
}

// APILogin is a VPN login of a user and where its traffic goes.
type APILogin struct {
	Login   string        `json:"login"`
	Group   string        `json:"group,omitempty"`
	Plain   bool          `json:"plain,omitempty"` // without @group
	Error   string        `json:"error,omitempty"`
	Profile *apiProfile   `json:"profile,omitempty"`
	Notes   []policy.Note `json:"notes,omitempty"` // of the user's rules
	Via     []string      `json:"via"`             // its networks behind mesh nodes
	Default string        `json:"default"`         // where everything else goes
	// Widened: routes (or IKEv2 selectors) per protocol after widening, when
	// the protocol's limit is exceeded.
	Widened map[string]int `json:"widened,omitempty"`
	// Bypass: addresses of excluded names its live sessions here send
	// around the exit now; Reconnect: protocols of live sessions whose
	// routes are older than the rules.
	Bypass    []string `json:"bypass,omitempty"`
	Reconnect []string `json:"reconnect,omitempty"`
	// Exit: where its internet leaves now (this node without the
	// internet); ExitCC: that node's country. Downloads: the profiles
	// GET /api/users/{name}/download/{kind}?login= makes (none without a
	// VPN password).
	Exit      string   `json:"exit,omitempty"`
	ExitCC    string   `json:"exit_cc,omitempty"`
	Downloads []string `json:"downloads"`
}

type apiProfile struct {
	ID         string   `json:"id"`
	Networks   []string `json:"networks"`
	FullTunnel bool     `json:"full_tunnel,omitempty"`
	Gateway    string   `json:"gateway,omitempty"`
	DNS        []string `json:"dns"`
	Domain     string   `json:"domain,omitempty"` // DNS search domain
	Domains    []string `json:"domains,omitempty"`
	Except     []string `json:"except,omitempty"`
	Upstream   []string `json:"upstream,omitempty"`
	DomainPool string   `json:"domain_pool,omitempty"`
	ClientPool string   `json:"client_pool,omitempty"` // vpnPool; empty: the site's pools
	Warnings   []string `json:"warnings,omitempty"`
	// The user's rules: see the portal's meLogin.
	Internet bool     `json:"internet,omitempty"`
	Only     bool     `json:"only,omitempty"`
	Excluded []string `json:"excluded,omitempty"`
	Names    []string `json:"names,omitempty"`
	OwnDNS   bool     `json:"own_dns,omitempty"`
	// DNSGateway: the client asks this gateway's DNS server; Resolvers
	// answer it the names it does not decide.
	DNSGateway bool     `json:"dns_gateway,omitempty"`
	Resolvers  []string `json:"resolvers,omitempty"`
}

func profileView(p *policy.Profile) *apiProfile {
	out := &apiProfile{ID: p.ID, Networks: prefixStrings(p.Networks()), FullTunnel: p.FullTunnel, Gateway: p.Gateway, DNS: []string{},
		Domain: p.Domain, Domains: p.DomainLabels(), Except: p.ExceptLabels(), Warnings: p.Warnings}
	for _, d := range p.DNS {
		out.DNS = append(out.DNS, d.String())
	}
	for _, d := range p.Upstream {
		out.Upstream = append(out.Upstream, d.String())
	}
	if p.Pool.IsValid() {
		out.DomainPool = p.Pool.String()
	}
	if p.ClientPool.IsValid() {
		out.ClientPool = p.ClientPool.String()
	}
	out.Internet, out.Only, out.Names, out.OwnDNS = p.Internet, p.Only, p.Names, p.OwnDNS
	out.DNSGateway = p.Proxied() || p.ExcludesNames()
	for _, d := range p.Resolvers {
		out.Resolvers = append(out.Resolvers, d.String())
	}
	if ex := policy.Intersect(p.Keep, p.Reach); len(ex) > 0 {
		out.Excluded = prefixStrings(ex)
	}
	return out
}

func (a *Admin) apiUser(w http.ResponseWriter, r *http.Request) {
	u := a.userByName(w, r)
	if u == nil {
		return
	}
	now := time.Now()
	out := APIUserDetail{APIUser: a.apiUserOf(u), Sub: u.Sub, PwIssued: u.PwIssuedAt, PwExpires: a.Core.PasswordExpires(u), SessionEnds: u.SessionExpiresAt,
		IdPGroups: u.Groups, Logins: []APILogin{}, Live: []LiveSession{}, Claim: core.ClaimJSON(u.VPNClaim), RuleNotes: []policy.Note{}, Blocks: []fwBlock{}}
	if out.Permanent {
		out.SessionEnds = time.Time{} // the password does not end with it
	}
	for _, b := range a.Core.UserBlocks(u.Username) {
		out.Blocks = append(out.Blocks, blockView(b.Key, b.Block))
	}
	if out.IdPGroups == nil {
		out.IdPGroups = []string{}
	}
	if day, err := a.Store.TrafficTotals(now.Add(-24 * time.Hour)); err == nil {
		out.Day = day[u.ID]
	}
	if month, err := a.Store.TrafficTotals(now.Add(-30 * 24 * time.Hour)); err == nil {
		out.Month = month[u.ID]
	}
	live, exit := a.Core.UserSessions(u.ID, false), a.exits()
	for _, s := range live {
		out.Live = append(out.Live, liveSession(s, exit))
	}
	out.Sessions = len(out.Live)
	chk := a.Core.CheckRules(u, core.UserRules(u))
	out.Rules = chk.Rules
	out.RuleNotes = append(out.RuleNotes, chk.Notes...)
	for _, o := range chk.Logins {
		l := APILogin{Login: o.Login, Group: o.Group, Plain: o.Plain, Error: o.Error, Via: []string{}, Notes: o.Notes, Downloads: []string{}}
		if p := o.Profile; p != nil {
			l.Profile = profileView(p)
			l.Exit, l.ExitCC = exit(p)
			if u.HasPassword() {
				l.Downloads = a.DownloadKinds()
			}
			via, def := a.profileTunnels(u.Username, p)
			if via != nil {
				l.Via = via
			}
			l.Default = def
			widened := map[string]int{}
			if routes, w, ok := config.AnyConnectRoutes(p); w && ok {
				widened[config.AnyConnect] = len(routes)
			}
			if routes, w, _ := policy.Fit(p.Routes(), config.OpenVPNRouteLimit, 0, p.Keep); w && !p.Internet {
				widened[config.OpenVPN] = len(routes)
			}
			if ts, w, ok := config.IKEv2Selectors(p); w && ok {
				widened[config.IKEv2] = len(ts)
			}
			if len(widened) > 0 {
				l.Widened = widened
			}
		}
		for _, s := range live {
			if !strings.EqualFold(s.Login, l.Login) {
				continue
			}
			if s.Routed != nil && s.Profile != nil && s.Routed.ID != s.Profile.ID && !slices.Contains(l.Reconnect, s.Protocol) {
				l.Reconnect = append(l.Reconnect, s.Protocol)
			}
			if a.Core.FW != nil {
				for _, b := range a.Core.FW.Bypassed(s.VPNIP) {
					if !slices.Contains(l.Bypass, b.String()) {
						l.Bypass = append(l.Bypass, b.String())
					}
				}
			}
		}
		out.Logins = append(out.Logins, l)
	}
	writeJSON(w, out)
}

// TrafficSeries is traffic by minute, hour and day (store.TrafficSeries).
type TrafficSeries = store.TrafficSeries

// UserTraffic is a user's traffic over every node that counted some: the
// sum, and each node's own (where their sessions ran).
type UserTraffic struct {
	TrafficSeries
	Nodes  []tunnels.NodeTraffic `json:"nodes"`
	Errors map[string]string     `json:"errors"` // nodes that could not tell
}

// apiUserTraffic is a user's traffic history. Every node keeps the traffic
// of its own sessions; with the mesh running, the nodes are asked, so a
// user who only used other nodes is found too.
func (a *Admin) apiUserTraffic(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	out := UserTraffic{Nodes: []tunnels.NodeTraffic{}, Errors: map[string]string{}}
	if a.Hooks.Tunnels != nil {
		out.Nodes, out.Errors = a.Hooks.Tunnels.UserTraffic(r.Context(), name)
		if out.Nodes == nil {
			out.Nodes = []tunnels.NodeTraffic{}
		}
	} else {
		u := a.userByName(w, r)
		if u == nil {
			return
		}
		ts, err := a.Store.TrafficSeriesOf(u.ID, time.Now())
		if err != nil {
			apiError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out.Nodes = append(out.Nodes, tunnels.NodeTraffic{Node: a.Cfg.NodeName(), TrafficSeries: ts})
	}
	if len(out.Nodes) == 0 && len(out.Errors) == 0 {
		apiError(w, http.StatusNotFound, "nobody named "+name+" has signed in to any node of the mesh")
		return
	}
	for _, n := range out.Nodes {
		out.TrafficSeries = store.AddSeries(out.TrafficSeries, n.TrafficSeries)
	}
	if len(out.Nodes) == 0 { // every node failed: empty series all the same
		out.TrafficSeries, _ = a.Store.TrafficSeriesOf(-1, time.Now())
	}
	writeJSON(w, out)
}

// apiTraffic is the traffic of every VPN client of this node.
func (a *Admin) apiTraffic(w http.ResponseWriter, r *http.Request) {
	ts, err := a.Store.TrafficSeriesOf(0, time.Now())
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, ts)
}

// PastSession is a session of a user's history.
type PastSession struct {
	Protocol string    `json:"proto"`
	Login    string    `json:"login"`
	Addr     string    `json:"addr"`
	From     string    `json:"from"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end,omitzero"` // zero: still on
	In       int64     `json:"in"`
	Out      int64     `json:"out"`
	Reason   string    `json:"reason,omitempty"`
}

func (a *Admin) apiUserSessions(w http.ResponseWriter, r *http.Request) {
	u := a.userByName(w, r)
	if u == nil {
		return
	}
	hist, err := a.Store.RecentSessions(u.ID, 100)
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []PastSession{}
	for _, h := range hist {
		out = append(out, PastSession{h.Protocol, h.Login, h.VPNIP, h.ClientIP, h.StartedAt, h.EndedAt, h.BytesIn, h.BytesOut, h.EndReason})
	}
	writeJSON(w, map[string]any{"sessions": out})
}

func (a *Admin) apiRevoke(w http.ResponseWriter, r *http.Request) {
	u := a.userByName(w, r)
	if u == nil {
		return
	}
	if err := a.Core.RevokeUser(u.ID, "disconnected by administrator "+a.actor(r), a.actor(r)); err != nil {
		apiError(w, http.StatusInternalServerError, "revoke "+u.Username+": "+err.Error())
		return
	}
	writeJSON(w, map[string]string{"message": u.Username + " is disconnected and the VPN password revoked; a new one comes with the next portal sign-in."})
}

// apiResetRules removes a user's own rules: their logins get what their
// groups give again.
func (a *Admin) apiResetRules(w http.ResponseWriter, r *http.Request) {
	u := a.userByName(w, r)
	if u == nil {
		return
	}
	if _, err := a.Core.SaveRules(u, policy.Rules{}, a.actor(r), "rules.reset", portal.ClientIP(r)); err != nil {
		apiError(w, http.StatusInternalServerError, "reset the rules of "+u.Username+": "+err.Error())
		return
	}
	writeJSON(w, map[string]string{"message": u.Username + "'s own rules are removed: their logins get what their groups give; new routes after a reconnect."})
}

func (a *Admin) apiRevalidate(w http.ResponseWriter, r *http.Request) {
	a.Core.RevalidateNow()
	a.Core.Audit("info", "admin.revalidate", a.actor(r), "", "", portal.ClientIP(r), "checking every session with the identity provider")
	writeJSON(w, map[string]string{"message": "Every session is being checked with the identity provider."})
}

// --- journal ---

// journalEvents are the event prefixes the journal filters by.
var journalEvents = []string{"portal.", "password.", "vpn.connect", "vpn.disconnect", "vpn.denied", "vpn.kill", "user.revoked", "oidc.", "auth.", "policy.", "rules.", "admin."}

// JournalEntry is a record of the journal.
type JournalEntry struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Level    string    `json:"level"`
	Event    string    `json:"event"`
	Actor    string    `json:"actor,omitempty"`
	User     string    `json:"user,omitempty"`
	Protocol string    `json:"proto,omitempty"`
	IP       string    `json:"ip,omitempty"`
	Message  string    `json:"message"`
}

type journalPage struct {
	Entries   []JournalEntry `json:"entries"`
	Before    int64          `json:"before,omitempty"` // the next (older) page; 0: none
	Events    []string       `json:"events"`
	Protocols []string       `json:"protocols"`
}

const journalPageSize = 50

func (a *Admin) apiJournal(w http.ResponseWriter, r *http.Request) {
	f := a.auditFilter(r)
	f.Limit = journalPageSize
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 500 {
		f.Limit = n
	}
	entries, err := a.Store.Audit(f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := journalPage{Entries: []JournalEntry{}, Events: journalEvents, Protocols: config.Protocols}
	for _, e := range entries {
		out.Entries = append(out.Entries, JournalEntry{e.ID, e.TS, e.Level, e.Event, e.Actor, e.Username, e.Protocol, e.IP, e.Message})
	}
	if len(entries) == f.Limit {
		out.Before = entries[len(entries)-1].ID
	}
	writeJSON(w, out)
}

// --- problems of users ---

// userProblems are users whose identity provider checks fail and logins
// with warnings; they are looked up at most every 30 seconds.
func (a *Admin) userProblems() []Problem {
	a.upMu.Lock()
	defer a.upMu.Unlock()
	if time.Since(a.upAt) < 30*time.Second {
		return a.upList
	}
	a.upAt = time.Now()
	a.upList = nil
	if a.Store == nil || a.Core == nil {
		return nil
	}
	users, err := a.Store.UsersWithPassword()
	if err != nil {
		return nil
	}
	for _, u := range users {
		if !u.IdPFailSince.IsZero() && !u.PwPermanent {
			detail := "since " + u.IdPFailSince.UTC().Format("2006-01-02 15:04 UTC")
			if u.LastCheckError != "" {
				detail += ": " + u.LastCheckError
			}
			a.upList = append(a.upList, Problem{Page: "users", Severity: "warning", Title: "Identity provider checks of " + u.Username + " fail", Detail: detail})
		}
		var warns []string
		for _, o := range a.Core.AvailableLogins(u) {
			switch {
			case o.Error != "":
				warns = append(warns, o.Login+": "+o.Error)
			case o.Profile != nil:
				for _, w := range o.Profile.Warnings {
					warns = append(warns, o.Login+": "+w)
				}
			}
		}
		if len(warns) > 0 {
			a.upList = append(a.upList, Problem{Page: "users", Severity: "warning",
				Title: fmt.Sprintf("Logins of %s have %s", u.Username, plural(len(warns), "problem")), Detail: strings.Join(warns, "; ")})
		}
	}
	// The groups' internet exits (vpnGateway) come from the same users.
	if a.Hooks.Tunnels != nil {
		for _, g := range a.groupGateways() {
			for _, p := range g.Problems {
				a.upList = append(a.upList, Problem{Page: "networks", Severity: "warning",
					Title: "vpnGateway " + g.Gateway + " of " + strings.Join(g.Groups, ", "), Detail: p})
			}
		}
	}
	return a.upList
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}
