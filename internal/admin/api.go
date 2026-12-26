package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/geoip"
	"vpngw/internal/secret"
	"vpngw/internal/tunnels"
	"vpngw/internal/ui"
)

// The JSON API of the admin panel (web/, served at /admin/): /api/..., the session
// cookie of the portal, the CSRF token in the X-CSRF-Token header. Errors are
// {"error": "..."}; 401 with "login" means sign in, with "reauth" that an
// admin action needs a recent sign-in.

func (a *Admin) registerAPI() {
	m := a.Mux
	m.HandleFunc("GET /api/session", a.apiSession)
	m.HandleFunc("GET /api/summary", a.api(a.apiSummary))
	m.HandleFunc("GET /api/summary/stream", a.api(func(w http.ResponseWriter, r *http.Request) {
		stream(w, r, 5*time.Second, "summary", func() (any, error) { return a.summary(r.Context()), nil })
	}))
	a.registerAccessAPI()
	a.registerGroupsAPI()
	a.registerMeshAPI()
	a.registerGatewayAPI()
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "no such API call: "+r.Method+" "+r.URL.Path)
	})
	ui.Register(m)
}

type apiErr struct {
	Error  string `json:"error"`
	Login  string `json:"login,omitempty"`  // sign in there, then come back
	Reauth bool   `json:"reauth,omitempty"` // the action needs a recent sign-in
}

func apiError(w http.ResponseWriter, code int, msg string) {
	writeJSONStatus(w, code, apiErr{Error: msg})
}

// api lets an admin through: a session, the CSRF header on anything but
// GET, and a recent sign-in for changes.
func (a *Admin) api(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := a.CurrentSession(r)
		if sess == nil {
			writeJSONStatus(w, http.StatusUnauthorized, apiErr{Error: "not signed in", Login: "/login"})
			return
		}
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead
		if !safe && !secret.Equal(r.Header.Get("X-CSRF-Token"), sess.Web.CSRF) {
			apiError(w, http.StatusForbidden, "invalid or missing CSRF token: reload the page")
			return
		}
		if !sess.IsAdmin {
			apiError(w, http.StatusForbidden, "the admin panel is for members of the "+a.Cfg.Str("ADMIN_GROUP")+" group")
			return
		}
		if !safe && !sess.FreshAdmin(config.AdminMaxAuthAge) {
			writeJSONStatus(w, http.StatusUnauthorized, apiErr{Error: "admin actions need a recent sign-in", Login: "/login?prompt=login", Reauth: true})
			return
		}
		next(w, r)
	}
}

type apiSessionInfo struct {
	SignedIn  bool   `json:"signed_in"`
	Username  string `json:"username,omitempty"`
	Admin     bool   `json:"admin"`
	Emergency bool   `json:"emergency,omitempty"`
	CSRF      string `json:"csrf,omitempty"`
	// FreshUntil: admin actions work without signing in again until then.
	FreshUntil *time.Time `json:"fresh_until,omitempty"`
	Node       string     `json:"node"`
	Site       string     `json:"site"` // this node's name in the mesh
	Version    string     `json:"version"`
	PortalURL  string     `json:"portal_url"`
	VPN        bool       `json:"vpn"`  // user VPN (OIDC) is on
	Mesh       bool       `json:"mesh"` // the mesh node runs here
}

// apiSession says who is signed in; it answers without a session too, so
// the UI can send the person to sign in.
func (a *Admin) apiSession(w http.ResponseWriter, r *http.Request) {
	out := apiSessionInfo{Node: a.Cfg.NodeName(), Site: a.Cfg.SiteName(), Version: a.Version, PortalURL: a.Cfg.PortalURL(), VPN: a.Cfg.VPNEnabled(),
		Mesh: a.Hooks.Tunnels != nil}
	if sess := a.CurrentSession(r); sess != nil {
		out.SignedIn, out.Username, out.Admin, out.Emergency = true, sess.Username, sess.IsAdmin, sess.Emergency
		out.CSRF = sess.Web.CSRF
		if sess.IsAdmin {
			t := sess.Web.AuthTime.Add(config.AdminMaxAuthAge)
			out.FreshUntil = &t
		}
	}
	writeJSON(w, out)
}

// Problem is something an operator should look at. Page names the UI page
// it belongs to (the sidebar counts them there).
type Problem struct {
	Page     string `json:"page"`
	Severity string `json:"severity"` // error, warning
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Link     string `json:"link,omitempty"` // a panel path more exact than Page
}

// Summary is the state of this node the UI shows everywhere: the header,
// the sidebar's counters, Home.
type Summary struct {
	Node     string       `json:"node"`
	Version  string       `json:"version"`
	Time     time.Time    `json:"time"`
	Sessions int          `json:"sessions"`
	RateIn   float64      `json:"rate_in"` // bytes/s from this node's VPN clients
	RateOut  float64      `json:"rate_out"`
	Nodes    countUp      `json:"nodes"`     // the mesh, this node included
	NodeList []nodeBrief  `json:"node_list"` // the same, one by one
	Links    linkCounts   `json:"links"`     // this node's links
	Pools    []poolStatus `json:"pools"`
	Problems []Problem    `json:"problems"`
}

// nodeBrief is a node of the mesh as Home lists it.
type nodeBrief struct {
	Name      string `json:"name"`
	Self      bool   `json:"self,omitempty"`
	Reachable bool   `json:"reachable"`
	Sessions  int    `json:"sessions"`
	Version   string `json:"version,omitempty"`
	Hops      int    `json:"hops,omitempty"`
}

type countUp struct {
	Total int `json:"total"`
	Up    int `json:"up"`
}

type linkCounts struct {
	Up       int `json:"up"`
	Degraded int `json:"degraded"`
	Down     int `json:"down"`
}

func (a *Admin) apiSummary(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.summary(r.Context()))
}

// blockProblems: users the VPN refuses after wrong passwords, by their
// own block or one of an address they failed from. Blocks of names nobody
// has (scanners trying admin) are only on the Firewall page.
func (a *Admin) blockProblems() []Problem {
	all := a.Core.Limiter().BlockedKeys()
	if len(all) == 0 {
		return nil
	}
	users, err := a.Store.Users()
	if err != nil {
		return nil
	}
	var out []Problem
	for _, u := range users {
		bs := a.Core.UserBlocks(u.Username)
		if len(bs) == 0 {
			continue
		}
		var until time.Time
		var addrs []string
		for _, b := range bs {
			if b.Until.After(until) {
				until = b.Until
			}
			for _, x := range b.Addrs {
				if !slices.Contains(addrs, x) {
					addrs = append(addrs, x)
				}
			}
		}
		detail := fmt.Sprintf("Wrong passwords; until %s UTC.", until.UTC().Format("15:04"))
		if len(addrs) > 0 {
			detail = fmt.Sprintf("Wrong passwords from %s; until %s UTC.", strings.Join(addrs, ", "), until.UTC().Format("15:04"))
		}
		out = append(out, Problem{Page: "users", Severity: "warning", Title: u.Username + " is blocked from the VPN", Detail: detail,
			Link: "/admin/access/users/" + url.PathEscape(u.Username)})
	}
	return out
}

func (a *Admin) summary(ctx context.Context) Summary {
	s := Summary{Node: a.Cfg.NodeName(), Version: a.Version, Time: time.Now(), Pools: []poolStatus{}, Problems: []Problem{}, NodeList: []nodeBrief{}}
	add := func(page, sev, title, detail string) {
		s.Problems = append(s.Problems, Problem{Page: page, Severity: sev, Title: title, Detail: detail})
	}
	if a.Core != nil {
		for _, x := range a.Core.Sessions() {
			s.Sessions++
			s.RateIn += x.RateIn
			s.RateOut += x.RateOut
		}
		for _, u := range a.Core.IPAM.Usage() {
			label := "Group pool"
			if len(u.Protocols) > 0 {
				names := make([]string, len(u.Protocols))
				for i, p := range u.Protocols {
					names[i] = config.ProtocolTitle(p)
				}
				label = strings.Join(names, ", ")
			}
			s.Pools = append(s.Pools, poolStatus{label, u.Prefix.String(), u.Used, u.Size})
			if u.Size > 0 && u.Used >= u.Size {
				add("home", "error", "Pool "+u.Prefix.String()+" is full", fmt.Sprintf("%s: %d of %d addresses in use; new sessions are refused", label, u.Used, u.Size))
			}
		}
	}
	for _, k := range a.Cfg.CheckRequired() {
		add("settings", "error", "Setting "+k+" is missing", "")
	}
	for _, c := range a.staleConfigs() {
		add("settings", "warning", "The override of "+c.Name+" is older than the generated config",
			"A setting or a new version changed the generated "+c.Name+" since the override was saved; the daemon still runs the override. See the difference under Settings → Advanced → Configs, then edit, keep or drop the override.")
	}
	for _, p := range a.Processes {
		if st := p.Status(); !st.Running {
			add("services", "error", st.Name+" is not running", st.LastExit)
		}
	}
	if a.Store != nil {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := a.Store.Ping(c); err != nil {
			add("services", "error", "Database unavailable", err.Error())
		}
		cancel()
	}
	if a.Cfg.VPNEnabled() && a.OIDC != nil {
		if _, err := a.OIDC.Health(); err != nil {
			add("services", "error", "Identity provider unreachable", err.Error())
		}
	}
	if a.Cfg.VPNEnabled() && a.Store != nil {
		// A password cannot outlive the IdP session it is checked against:
		// warn when the IdP's refresh tokens live shorter than
		// PASSWORD_LIFETIME from the sign-in (not when a password renewed
		// later simply ends with the session).
		if users, err := a.Store.UsersWithPassword(); err == nil {
			life, short := a.Cfg.Dur("PASSWORD_LIFETIME"), 0
			for _, u := range users {
				if !u.PwPermanent && !u.SessionExpiresAt.IsZero() && !u.LastLoginAt.IsZero() && u.SessionExpiresAt.Sub(u.LastLoginAt) < life-time.Hour {
					short++
				}
			}
			if short > 0 {
				add("settings", "warning", fmt.Sprintf("The IdP session of %d user(s) ends before the VPN password", short),
					"Their passwords end with it. Give the IdP's refresh tokens at least PASSWORD_LIFETIME ("+a.Cfg.Str("PASSWORD_LIFETIME")+").")
			}
		}
		s.Problems = append(s.Problems, a.blockProblems()...)
	}
	if a.TLS != nil {
		// Renewal is the deployment's job: only a certificate that does not work counts.
		if info := a.TLS.Info(); info.Error != "" {
			add("services", "error", "Certificate problem", info.Error)
		}
		for _, e := range a.TLS.Uncovered() {
			add("services", "warning", "The certificate does not cover "+e, "Clients connecting to this name see a certificate error.")
		}
	}
	if t := a.Hooks.Tunnels; t != nil && t.Geo != nil {
		// A file of one's own that does not open; a failed download is only journalled.
		if st := t.Geo.Status(); st.Source == geoip.SourceFile && st.Error != "" {
			add("settings", "warning", "The country database does not open", st.Error+"; the map shows no countries.")
		}
	}
	if t := a.Hooks.Tunnels; t != nil {
		mm := t.Map()
		names := map[string]string{}
		byKey := map[string]tunnels.MapNode{}
		for _, n := range mm.Nodes {
			names[n.Key] = n.Name
			byKey[n.Key] = n
			s.NodeList = append(s.NodeList, nodeBrief{n.Name, n.Self, n.Reachable, n.Sessions, n.Version, n.Hops})
			s.Nodes.Total++
			if n.Reachable {
				s.Nodes.Up++
			} else if !n.Self {
				add("nodes", "warning", "Node "+n.Name+" is unreachable", "")
			}
		}
		for _, l := range mm.Links {
			if !l.Own {
				continue
			}
			otherKey := l.B
			if l.B == mm.Self {
				otherKey = l.A
			}
			other := names[otherKey]
			switch l.State {
			case "up":
				s.Links.Up++
			case "degraded":
				s.Links.Degraded++
				add("links", "warning", "Link to "+other+" is degraded", fmt.Sprintf("loss %.0f%%, rtt %.0f ms", l.Loss*100, l.RTT))
			case "disabled":
			default:
				s.Links.Down++
				if n := byKey[otherKey]; n.Reachable && len(n.Path) > 1 {
					// The mesh goes around it: worth a look, nothing is cut off.
					add("links", "warning", "Link to "+other+" is down", "Traffic to "+other+" goes through "+strings.Join(n.Path[:len(n.Path)-1], " → ")+".")
				} else {
					add("links", "error", "Link to "+other+" is down", "")
				}
			}
		}
		for _, p := range t.RoutedProblems() {
			add("networks", "warning", p, "")
		}
		for _, p := range t.ReturnProblems() {
			add("networks", "warning", "A routed source has no way back", p)
		}
		st := t.Status()
		if st.Error != "" {
			add("nodes", "error", "The tunnel node does not run", st.Error)
		}
		if st.JoinError != "" {
			add("links", "error", "Joining the mesh failed", st.JoinError)
		}
		for _, p := range t.AddressClashes() {
			add("nodes", "error", "Several nodes have the same overlay address", p)
		}
		for _, f := range st.Info.ListenFailed {
			add("nodes", "warning", "This node does not accept other nodes there", f+". Free the port, or set TUNNEL_LISTEN to another port (or off).")
		}
		if gw := a.Cfg.TransitGateway(); gw != "" {
			if gi := a.gatewayInfo(gw); gi.Missing {
				add("networks", "error", "Transit hosts have no internet exit (TUNNEL_EXPORTS ... transit via)", gi.Desc)
			}
		}
	}
	s.Problems = append(s.Problems, a.userProblems()...)
	return s
}

// stream sends fn's value as the SSE event name every interval until the
// client goes away.
func stream(w http.ResponseWriter, r *http.Request, every time.Duration, event string, fn func() (any, error)) {
	fl, ok := w.(http.Flusher)
	if !ok {
		apiError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx (an Ingress) must not buffer it
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		v, err := fn()
		if err != nil {
			slog.Error("stream", "event", event, "err", err)
			return
		}
		b, err := json.Marshal(v)
		if err != nil {
			slog.Error("stream", "event", event, "err", err)
			return
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	}
}
