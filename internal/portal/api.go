package portal

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/policy"
	"vpngw/internal/secret"
)

// The portal's part of the JSON API: the sign-in page (/api/login) and the
// signed-in user's own VPN (/api/me). The admin panel's API is in
// internal/admin.

func (s *Server) registerAPI() {
	m := s.Mux
	m.HandleFunc("GET /api/login", s.apiLoginState)
	m.HandleFunc("POST /api/login", s.handleLocalLogin)
	m.HandleFunc("GET /api/me", s.userAPI(s.apiMe))
	m.HandleFunc("GET /api/me/password", s.userAPI(s.apiPassword))
	m.HandleFunc("POST /api/me/password", s.userAPI(s.apiReissue))
	m.HandleFunc("PUT /api/me/password", s.userAPI(s.apiPasswordPermanent))
	m.HandleFunc("POST /api/me/sessions/{ip}/disconnect", s.userAPI(s.apiDisconnect))
	m.HandleFunc("GET /api/me/rules", s.userAPI(s.apiRules))
	m.HandleFunc("PUT /api/me/rules", s.userAPI(s.apiSaveRules))
	m.HandleFunc("POST /api/me/rules/preview", s.userAPI(s.apiPreviewRules))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// userAPI lets a signed-in user through, with the CSRF header on anything
// but GET; it answers JSON (401 with "login" means sign in).
func (s *Server) userAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.CurrentSession(r)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in", "login": "/login"})
			return
		}
		if r.Method != http.MethodGet && !secret.Equal(r.Header.Get("X-CSRF-Token"), sess.Web.CSRF) {
			jsonError(w, http.StatusForbidden, "invalid or missing CSRF token: reload the page")
			return
		}
		next(w, r.WithContext(withSession(r.Context(), sess)))
	}
}

// LoginState is what the sign-in page shows.
type LoginState struct {
	VPN      bool   `json:"vpn"`    // single sign-on is set up
	IdPOK    bool   `json:"idp_ok"` // the identity provider answered lately
	Node     string `json:"node"`
	SignedIn bool   `json:"signed_in"`
	Error    string `json:"error,omitempty"` // why the last sign-in failed
}

func (s *Server) apiLoginState(w http.ResponseWriter, r *http.Request) {
	st := LoginState{VPN: s.Cfg.VPNEnabled(), Node: s.Cfg.NodeName(), SignedIn: s.CurrentSession(r) != nil, Error: takeLoginError(w, r)}
	if st.VPN && s.OIDC != nil {
		_, err := s.OIDC.Health()
		st.IdPOK = err == nil
	}
	writeJSON(w, http.StatusOK, st)
}

// Me is the portal page of the signed-in user.
type Me struct {
	Username  string   `json:"username"`
	Email     string   `json:"email,omitempty"`
	Emergency bool     `json:"emergency,omitempty"`
	Admin     bool     `json:"admin"`
	Groups    []string `json:"groups"` // VPN groups
	// Password is the state of the VPN password (none for the local
	// administrator); its value comes from GET /api/me/password.
	Password      *mePassword     `json:"password,omitempty"`
	SelfSigned    bool            `json:"self_signed,omitempty"`
	RoutesWidened bool            `json:"routes_widened,omitempty"` // reconnect for new routes
	NoRoutes      bool            `json:"no_routes,omitempty"`
	SessionLimit  int             `json:"session_limit"`
	Protocols     map[string]bool `json:"protocols"` // enabled
	Endpoints     []meEndpoint    `json:"endpoints"` // the first is the default
	IKEID         string          `json:"ike_id"`
	OpenVPNPort   int             `json:"openvpn_port"`
	Logins        []meLogin       `json:"logins"`
	LoginNames    []string        `json:"login_names"`
	Sessions      []meSession     `json:"sessions"`
	Clients       []meClients     `json:"clients"`
	// Blocked: the VPN refuses the user's sign-ins after wrong passwords;
	// a new password lifts the user's own block.
	Blocked *meBlocked `json:"blocked,omitempty"`
	// ProfileLink opens the .mobileconfig without a session (t=, see
	// profilelink.go); renewed with every GET /api/me.
	ProfileLink string `json:"profile_link,omitempty"`
}

type meBlocked struct {
	Until time.Time `json:"until"`
	Addrs []string  `json:"addrs"` // the wrong passwords came from
	Own   bool      `json:"own"`   // the user's block (a new password lifts it), not only addresses'
}

type mePassword struct {
	Active      bool      `json:"active"`
	Issued      time.Time `json:"issued,omitzero"`
	Expires     time.Time `json:"expires,omitzero"`      // PASSWORD_LIFETIME after it was issued
	SessionEnds time.Time `json:"session_ends,omitzero"` // end of the IdP session; zero: unknown
	LastOK      time.Time `json:"last_ok,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	NextCheck   time.Time `json:"next_check,omitzero"`
	// Permanent: never ends, not checked with the IdP (admins only);
	// TemporaryEnds is when it would end if it stopped being permanent.
	Permanent     bool      `json:"permanent,omitempty"`
	TemporaryEnds time.Time `json:"temporary_ends,omitzero"`
}

type meEndpoint struct {
	Host  string `json:"host"`
	Label string `json:"label,omitempty"`
}

// meLogin is a VPN login (user@group) with what it reaches and its
// profiles: Downloads are the kinds GET /download/{kind}?login= gives.
type meLogin struct {
	Login      string   `json:"login"`
	Group      string   `json:"group"` // "" for the login without a group
	Error      string   `json:"error,omitempty"`
	Networks   []string `json:"networks"`
	Domains    []string `json:"domains,omitempty"`
	Except     []string `json:"except,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	FullTunnel bool     `json:"full_tunnel,omitempty"`
	// Internet: the internet goes through the VPN (perhaps less some
	// networks). Only: the user's rules list what goes through the VPN.
	// Excluded: networks the user's rules keep outside the VPN. Names: the
	// user's names ("!name" excluded, "*" every name). OwnDNS: an excluded
	// network has its own DNS.
	Internet  bool          `json:"internet,omitempty"`
	Only      bool          `json:"only,omitempty"`
	Excluded  []string      `json:"excluded,omitempty"`
	Names     []string      `json:"names,omitempty"`
	OwnDNS    bool          `json:"own_dns,omitempty"`
	Notes     []policy.Note `json:"notes,omitempty"`
	Warnings  []string      `json:"warnings,omitempty"`
	Downloads []string      `json:"downloads"`
	// Exit: where its internet goes (vpnGateway, or the nearest exit);
	// without the internet, the node the portal runs on. ExitCC: that
	// node's country. DNSGateway: the client asks this gateway's DNS server. Bypass:
	// addresses of excluded names that leave from here now (live
	// sessions). Reconnect: protocols of live sessions whose routes are
	// older than the rules.
	Exit       string   `json:"exit,omitempty"`
	ExitCC     string   `json:"exit_cc,omitempty"`
	DNSGateway bool     `json:"dns_gateway,omitempty"`
	Bypass     []string `json:"bypass,omitempty"`
	Reconnect  []string `json:"reconnect,omitempty"`
}

type meSession struct {
	Proto string    `json:"proto"`
	Login string    `json:"login"`
	From  string    `json:"from"`
	Addr  string    `json:"addr"`
	Since time.Time `json:"since,omitzero"` // zero while connecting
	In    uint64    `json:"in"`
	Out   uint64    `json:"out"`
}

type meClients struct {
	Protocol string     `json:"protocol"`
	Items    []meClient `json:"items"`
}

type meClient struct {
	Description string `json:"description"`
	OS          string `json:"os"`
	File        string `json:"file,omitempty"` // under /clients/
	Name        string `json:"name,omitempty"`
	Size        uint64 `json:"size,omitempty"`
	Link        string `json:"link,omitempty"`
	Store       string `json:"store,omitempty"`
}

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.me(s.CurrentSession(r)))
}

func (s *Server) me(sess *Session) Me {
	d := Me{
		Username: sess.Username, Emergency: sess.Emergency, Admin: sess.IsAdmin, Groups: []string{},
		SessionLimit: s.Cfg.Int("SESSION_LIMIT"), OpenVPNPort: s.Cfg.Int("OPENVPN_PORT"),
		Protocols: map[string]bool{
			config.AnyConnect: s.Cfg.Bool("ENABLE_ANYCONNECT"),
			config.OpenVPN:    s.Cfg.Bool("ENABLE_OPENVPN"),
			config.IKEv2:      s.Cfg.Bool("ENABLE_IKEV2"),
		},
		Logins: []meLogin{}, LoginNames: []string{}, Sessions: []meSession{}, Clients: []meClients{}, Endpoints: []meEndpoint{},
	}
	if s.TLS != nil {
		d.SelfSigned, d.IKEID = s.TLS.IsSelfSigned(), s.TLS.IKEIdentity()
	}
	if !sess.Emergency && sess.User != nil && sess.User.HasPassword() {
		d.ProfileLink = s.profileLinkFor(sess.User)
	}
	if !sess.Emergency {
		for _, b := range s.Core.UserBlocks(sess.Username) {
			if d.Blocked == nil {
				d.Blocked = &meBlocked{Addrs: []string{}}
			}
			if b.Until.After(d.Blocked.Until) {
				d.Blocked.Until = b.Until
			}
			d.Blocked.Own = d.Blocked.Own || strings.HasPrefix(b.Key, "user:")
			for _, x := range b.Addrs {
				if !slices.Contains(d.Blocked.Addrs, x) {
					d.Blocked.Addrs = append(d.Blocked.Addrs, x)
				}
			}
		}
	}
	for _, e := range s.Cfg.Endpoints() {
		d.Endpoints = append(d.Endpoints, meEndpoint{e.Host, e.Label})
	}
	var opts []core.LoginOption
	var sessions []core.Session
	if sess.Emergency {
		sessions = s.Core.UserSessions(0, true)
		if p, err := s.Core.ProfileFor(nil, ""); err == nil {
			opts = append(opts, core.LoginOption{Login: sess.Username, Profile: p})
		}
	} else {
		u := sess.User
		d.Email, d.Groups = u.Email, s.Core.VPNGroups(u)
		if d.Groups == nil {
			d.Groups = []string{}
		}
		pw := &mePassword{Active: u.HasPassword(), Issued: u.PwIssuedAt, Expires: s.Core.PasswordExpires(u), SessionEnds: u.SessionExpiresAt, LastOK: u.LastCheckOKAt, LastError: u.LastCheckError}
		if u.PwPermanent {
			pw.Permanent, pw.TemporaryEnds = true, s.Core.TemporaryEnds(u)
			pw.SessionEnds, pw.LastError = time.Time{}, ""
		} else if !u.LastCheckAt.IsZero() {
			pw.NextCheck = u.LastCheckAt.Add(config.RevalidateInterval)
		}
		d.Password = pw
		sessions = s.Core.UserSessions(u.ID, false)
		opts = s.Core.AvailableLogins(u)
		d.NoRoutes = len(opts) == 0
	}
	for _, o := range opts {
		l := loginView(o, d.Protocols, sess.Emergency)
		s.liveView(&l, sessions)
		s.exitView(&l)
		d.Logins = append(d.Logins, l)
		d.LoginNames = append(d.LoginNames, o.Login)
	}
	if len(d.LoginNames) == 0 {
		d.LoginNames = []string{d.Username}
	}
	for _, x := range sessions {
		ms := meSession{Proto: x.Protocol, Login: x.Login, From: x.ClientIP, Addr: x.VPNIP.String(), In: x.BytesIn, Out: x.BytesOut}
		if x.State == "active" {
			ms.Since = x.StartedAt
		}
		d.Sessions = append(d.Sessions, ms)
		d.RoutesWidened = d.RoutesWidened || x.RoutesWidened
	}
	for _, g := range s.clientGroups(d.Protocols) {
		mc := meClients{Protocol: g.Protocol, Items: []meClient{}}
		for _, it := range g.Items {
			c := meClient{Description: it.Description, OS: it.OS, Link: it.Link, Store: it.Store()}
			if it.File != "" {
				c.File, c.Name, c.Size = it.File, it.Name(), it.Size
			}
			mc.Items = append(mc.Items, c)
		}
		d.Clients = append(d.Clients, mc)
	}
	return d
}

// loginView is a login as the portal shows it.
func loginView(o core.LoginOption, protocols map[string]bool, emergency bool) meLogin {
	l := meLogin{Login: o.Login, Group: o.Group, Error: o.Error, Networks: []string{}, Downloads: []string{}, Notes: o.Notes}
	p := o.Profile
	if p == nil {
		return l
	}
	for _, n := range p.Networks() {
		l.Networks = append(l.Networks, n.String())
	}
	if len(p.Domains) > 0 {
		l.Domains, l.Except = p.DomainLabels(), p.ExceptLabels()
	}
	for _, a := range p.DNS {
		l.DNS = append(l.DNS, a.String())
	}
	l.Domain, l.FullTunnel, l.Warnings = p.Domain, p.FullTunnel, p.Warnings
	l.DNSGateway = p.Proxied() || p.ExcludesNames()
	// The exit matters for the internet and for names through the gateway.
	switch {
	case !p.Internet && !p.Proxied():
	case p.Gateway != "":
		l.Exit = p.Gateway
	default:
		l.Exit = "nearest"
	}
	l.Internet, l.Only, l.Names, l.OwnDNS = p.Internet, p.Only, p.Names, p.OwnDNS
	// The excluded networks this login would otherwise reach.
	for _, k := range policy.Intersect(p.Keep, p.Reach) {
		l.Excluded = append(l.Excluded, k.String())
	}
	if !emergency && protocols[config.OpenVPN] {
		l.Downloads = append(l.Downloads, "ovpn", "mikrotik") // the login and password saved in them
	}
	if protocols[config.IKEv2] {
		l.Downloads = append(l.Downloads, "ps1", "mobileconfig", "sswan", "swanctl")
	}
	return l
}

// DownloadKinds are the profiles WriteProfile makes for a user's login
// (the local administrator has no OpenVPN profile with a saved password).
func (s *Server) DownloadKinds() []string {
	out := []string{}
	if s.Cfg.Bool("ENABLE_OPENVPN") {
		out = append(out, "ovpn", "mikrotik")
	}
	if s.Cfg.Bool("ENABLE_IKEV2") {
		out = append(out, "ps1", "mobileconfig", "sswan", "swanctl")
	}
	return out
}

// exitView names the node of a login without the internet (this one)
// and the exit's country.
func (s *Server) exitView(l *meLogin) {
	if l.Error != "" {
		return
	}
	if l.Exit == "" {
		l.Exit = s.Cfg.SiteName()
	}
	if s.NodeCountry != nil {
		l.ExitCC = s.NodeCountry(l.Exit)
	}
}

// liveView adds what the login's live sessions show: addresses that
// bypass the exit now, and routes older than the profile.
func (s *Server) liveView(l *meLogin, sessions []core.Session) {
	seen := map[string]bool{}
	for _, x := range sessions {
		if !strings.EqualFold(x.Login, l.Login) {
			continue
		}
		if x.Routed != nil && x.Profile != nil && x.Routed.ID != x.Profile.ID && !slices.Contains(l.Reconnect, x.Protocol) {
			l.Reconnect = append(l.Reconnect, x.Protocol)
		}
		if s.Core.FW == nil {
			continue
		}
		for _, a := range s.Core.FW.Bypassed(x.VPNIP) {
			if !seen[a.String()] {
				seen[a.String()] = true
				l.Bypass = append(l.Bypass, a.String())
			}
		}
	}
}

// meRules is a user's own rules with what they do.
type meRules struct {
	Rules   policy.Rules  `json:"rules"`
	Notes   []policy.Note `json:"notes"`
	Logins  []meLogin     `json:"logins"`
	Message string        `json:"message,omitempty"`
	Error   string        `json:"error,omitempty"`
}

func (s *Server) rulesView(sess *Session, chk core.RulesCheck) meRules {
	out := meRules{Rules: chk.Rules, Notes: chk.Notes, Logins: []meLogin{}}
	if out.Notes == nil {
		out.Notes = []policy.Note{}
	}
	protos := map[string]bool{
		config.AnyConnect: s.Cfg.Bool("ENABLE_ANYCONNECT"),
		config.OpenVPN:    s.Cfg.Bool("ENABLE_OPENVPN"),
		config.IKEv2:      s.Cfg.Bool("ENABLE_IKEV2"),
	}
	var live []core.Session
	if sess.User != nil {
		live = s.Core.UserSessions(sess.User.ID, false)
	}
	for _, o := range chk.Logins {
		l := loginView(o, protos, sess.Emergency)
		s.liveView(&l, live)
		s.exitView(&l)
		out.Logins = append(out.Logins, l)
	}
	return out
}

// readRules reads the rules of a request; false: answered already.
func readRules(w http.ResponseWriter, r *http.Request) (policy.Rules, bool) {
	var rules policy.Rules
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rules); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid rules: "+err.Error())
		return rules, false
	}
	return rules, true
}

// apiRules: the user's rules as saved, with what they do.
func (s *Server) apiRules(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusNotFound, "the local administrator reaches everything and has no rules")
		return
	}
	writeJSON(w, http.StatusOK, s.rulesView(sess, s.Core.CheckRules(sess.User, core.UserRules(sess.User))))
}

// apiPreviewRules: what rules would do, without saving them.
func (s *Server) apiPreviewRules(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusNotFound, "the local administrator reaches everything and has no rules")
		return
	}
	rules, ok := readRules(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.rulesView(sess, s.Core.CheckRules(sess.User, rules)))
}

// apiSaveRules saves the user's rules: 422 with the notes when they have
// errors.
func (s *Server) apiSaveRules(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusNotFound, "the local administrator reaches everything and has no rules")
		return
	}
	rules, ok := readRules(w, r)
	if !ok {
		return
	}
	chk, err := s.Core.SaveRules(sess.User, rules, sess.Username, "rules.changed", ClientIP(r))
	out := s.rulesView(sess, chk)
	switch {
	case errors.Is(err, core.ErrRulesInvalid):
		out.Error = "The rules have errors and were not saved."
		writeJSON(w, http.StatusUnprocessableEntity, out)
	case err != nil:
		slog.Error("save rules", "user", sess.Username, "err", err)
		jsonError(w, http.StatusInternalServerError, "the rules could not be saved")
	default:
		out.Message = "Saved. Sites and networks follow the rules now; reconnect for the new routes."
		writeJSON(w, http.StatusOK, out)
	}
}

// apiPassword shows the user's VPN password (on Show or Copy only).
func (s *Server) apiPassword(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusNotFound, "the local administrator's password is EMERGENCY_PASS")
		return
	}
	pw, err := s.Core.RevealPassword(sess.User)
	if err != nil {
		jsonError(w, http.StatusNotFound, "no active VPN password: sign out and in again to get one")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"password": pw})
}

func (s *Server) apiReissue(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusBadRequest, "the local administrator's password is set with EMERGENCY_PASS")
		return
	}
	if _, err := s.Core.ReissuePassword(sess.User.ID, sess.Username, ClientIP(r)); err != nil {
		slog.Error("reissue password", "err", err)
		jsonError(w, http.StatusInternalServerError, "the password could not be reissued")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "A new VPN password is issued. Your VPN sessions were disconnected; download fresh OpenVPN profiles."})
}

// apiPasswordPermanent makes an admin's current password permanent or
// temporary again ({"permanent": bool}); the password stays the same.
func (s *Server) apiPasswordPermanent(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		jsonError(w, http.StatusBadRequest, "the local administrator's password is set with EMERGENCY_PASS")
		return
	}
	var req struct {
		Permanent bool `json:"permanent"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := s.Core.SetPasswordPermanent(sess.User.ID, req.Permanent, sess.Username, ClientIP(r)); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	msg := "The password is permanent."
	if !req.Permanent {
		msg = "The password is temporary again."
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

func (s *Server) apiDisconnect(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	ip := core.AddrFromString(r.PathValue("ip"))
	live, ok := s.Core.SessionByIP(ip)
	if !ok || !ownSession(sess, live) {
		jsonError(w, http.StatusNotFound, "no such session of yours")
		return
	}
	if err := s.Core.Disconnect(ip, "disconnected by user from portal", sess.Username); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "Session " + ip.String() + " disconnected."})
}

// ownSession: a session of the signed-in user (the local administrator's
// sessions are the emergency ones).
func ownSession(sess *Session, live core.Session) bool {
	if sess.Emergency {
		return live.Emergency
	}
	return !live.Emergency && live.UserID == sess.User.ID
}
