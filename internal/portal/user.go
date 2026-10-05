package portal

import (
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/policy"
	"vpngw/internal/secret"
	"vpngw/internal/store"
)

const downloadTTL = 10 * time.Minute

// LoginView is a VPN login with its download links.
type LoginView struct {
	core.LoginOption
	Downloads map[string]string
}

type portalData struct {
	Emergency      bool
	Username       string
	Email          string
	Password       string
	PasswordIssued time.Time
	SessionExpires time.Time // end of the IdP session; zero = unknown
	Logins         []LoginView
	LoginNames     []string
	Sessions       []core.Session
	LastCheckOK    time.Time
	LastCheckErr   string
	NextCheck      time.Time
	RoutesWidened  bool
	Host           string // the selected endpoint
	Endpoints      []config.Endpoint
	EP             int // index of the selected endpoint
	IKEID          string
	OpenVPNPort    int
	OVPNDownload   string
	Enabled        map[string]bool
	SelfSigned     bool
	SessionLimit   int
	IsAdmin        bool
	Groups         []string
	NoRoutes       bool
}

func (s *Server) newDownload(userID int64, kind string) string {
	id := secret.RandomToken(24)
	if err := s.Store.CreateDownload(id, userID, kind, downloadTTL); err != nil {
		slog.Error("create download", "err", err)
		return ""
	}
	return "/dl/" + id
}

func (s *Server) handlePortal(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	eps := s.Cfg.Endpoints()
	ep, _ := strconv.Atoi(r.URL.Query().Get("ep"))
	if ep < 0 || ep >= len(eps) {
		ep = 0
	}
	d := &portalData{
		Emergency:    sess.Emergency,
		Username:     sess.Username,
		Host:         eps[ep].Host,
		Endpoints:    eps,
		EP:           ep,
		IKEID:        s.TLS.IKEIdentity(),
		OpenVPNPort:  s.Cfg.Int("OPENVPN_PORT"),
		SelfSigned:   s.TLS.IsSelfSigned(),
		SessionLimit: s.Cfg.Int("SESSION_LIMIT"),
		IsAdmin:      sess.IsAdmin,
		Enabled: map[string]bool{
			config.AnyConnect: s.Cfg.Bool("ENABLE_ANYCONNECT"),
			config.OpenVPN:    s.Cfg.Bool("ENABLE_OPENVPN"),
			config.IKEv2:      s.Cfg.Bool("ENABLE_IKEV2"),
		},
	}
	uid := int64(0)
	if sess.Emergency {
		d.Sessions = s.Core.UserSessions(0, true)
		var opts []core.LoginOption
		if p, err := s.Core.ProfileFor(nil, ""); err == nil {
			opts = append(opts, core.LoginOption{Login: sess.Username, Profile: p})
		}
		d.Logins = s.loginViews(0, opts, d.Host)
	} else {
		u := sess.User
		uid = u.ID
		d.Email, d.Groups = u.Email, s.Core.VPNGroups(u)
		if pw, err := s.Core.RevealPassword(u); err == nil {
			d.Password = pw
		}
		d.PasswordIssued = u.PwIssuedAt
		d.SessionExpires = u.SessionExpiresAt
		d.LastCheckOK, d.LastCheckErr = u.LastCheckOKAt, u.LastCheckError
		if !u.LastCheckAt.IsZero() {
			d.NextCheck = u.LastCheckAt.Add(s.Cfg.Dur("OIDC_REVALIDATE_INTERVAL"))
		}
		d.Sessions = s.Core.UserSessions(u.ID, false)
		d.Logins = s.loginViews(u.ID, s.Core.AvailableLogins(u), d.Host)
		d.NoRoutes = len(d.Logins) == 0
	}
	for _, l := range d.Logins {
		if !l.Implicit {
			d.LoginNames = append(d.LoginNames, l.Login)
		}
	}
	if len(d.LoginNames) == 0 {
		d.LoginNames = []string{d.Username}
	}
	for _, x := range d.Sessions {
		if x.RoutesWidened {
			d.RoutesWidened = true
		}
	}
	if d.Enabled[config.OpenVPN] {
		d.OVPNDownload = s.newDownload(uid, "ovpn||"+d.Host)
	}
	s.Render(w, r, http.StatusOK, "portal", &Page{Title: "My VPN", Nav: "portal", Data: d})
}

func (s *Server) loginViews(uid int64, opts []core.LoginOption, host string) []LoginView {
	out := make([]LoginView, 0, len(opts))
	for _, o := range opts {
		v := LoginView{LoginOption: o, Downloads: map[string]string{}}
		if uid != 0 && o.Profile != nil && s.Cfg.Bool("ENABLE_OPENVPN") {
			// Profile with the login and password saved in it.
			v.Downloads["ovpn"] = s.newDownload(uid, "ovpn|"+o.Login+"|"+host+"|saved")
		}
		if o.Profile != nil && s.Cfg.Bool("ENABLE_IKEV2") {
			for _, kind := range []string{"ps1", "mobileconfig", "sswan", "swanctl"} {
				v.Downloads[kind] = s.newDownload(uid, kind+"|"+o.Login+"|"+host)
			}
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) handleReissue(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	if sess.Emergency {
		Flash(w, "warn", "The emergency administrator password is set with EMERGENCY_PASS.")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if _, err := s.Core.ReissuePassword(sess.User.ID, sess.Username, ClientIP(r)); err != nil {
		slog.Error("reissue password", "err", err)
		Flash(w, "bad", "Could not reissue the password.")
	} else {
		Flash(w, "ok", "A new VPN password was issued. All your VPN sessions were disconnected; download fresh OpenVPN profiles.")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUserDisconnect(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	ip := core.AddrFromString(r.FormValue("ip"))
	live, ok := s.Core.SessionByIP(ip)
	own := ok && ((sess.Emergency && live.Emergency) || (!sess.Emergency && !live.Emergency && live.UserID == sess.User.ID))
	if !own {
		s.Error(w, r, http.StatusNotFound, "Session not found.")
		return
	}
	if err := s.Core.Disconnect(ip, "disconnected by user from portal", sess.Username); err != nil {
		slog.Warn("portal disconnect", "err", err)
	}
	Flash(w, "ok", "Session "+ip.String()+" disconnected.")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	uid, kind, err := s.Store.TakeDownload(r.PathValue("token"))
	if err != nil {
		s.Error(w, r, http.StatusGone, "This download link has expired. Reload the portal page to get a new one.")
		return
	}
	if (sess.Emergency && uid != 0) || (!sess.Emergency && (sess.User == nil || sess.User.ID != uid)) {
		s.Error(w, r, http.StatusForbidden, "This download link belongs to another user.")
		return
	}
	parts := strings.SplitN(kind+"||", "|", 4)
	what, login := parts[0], parts[1]
	// The endpoint chosen on the portal; only configured endpoints are accepted.
	eps := s.Cfg.Endpoints()
	host := eps[0].Host
	var remotes []string
	for _, e := range eps {
		if e.Host == parts[2] {
			host = e.Host
		}
	}
	remotes = append(remotes, host)
	for _, e := range eps {
		if e.Host != host {
			remotes = append(remotes, e.Host)
		}
	}
	var u *store.User
	if !sess.Emergency {
		u = sess.User
		if !u.HasPassword() {
			s.Error(w, r, http.StatusForbidden, "You have no active VPN password.")
			return
		}
	}
	var prof *policy.Profile
	if login != "" {
		_, group := policy.SplitLogin(login)
		prof, err = s.Core.ProfileFor(u, group)
		if err != nil {
			s.Error(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	base := FileBase(host, login)
	var body []byte
	var ctype, fname string
	switch what {
	case "ovpn":
		meta := core.TLSMeta(0, s.Core.EmergencyTLSSerial(false))
		if u != nil {
			meta = core.TLSMeta(u.ID, u.TLSKeySerial)
		}
		var saveLogin, savePassword string
		fname = host + ".ovpn"
		if login != "" && strings.HasPrefix(parts[3], "saved") && u != nil {
			pw, err := s.Core.RevealPassword(u)
			if err != nil {
				s.Error(w, r, http.StatusForbidden, "You have no active VPN password.")
				return
			}
			saveLogin, savePassword, fname = login, pw, base+".ovpn"
		}
		txt, err := s.OVPNProfile(sess.Username, meta, remotes, ProfileName(host, login), saveLogin, savePassword)
		if err != nil {
			slog.Error("ovpn profile", "err", err)
			s.Error(w, r, http.StatusInternalServerError, "Cannot generate the profile.")
			return
		}
		body, ctype = []byte(txt), "application/x-openvpn-profile"
	case "ps1":
		body, ctype, fname = WindowsScript(host, login, prof), "text/plain; charset=utf-8", base+".ps1"
	case "mobileconfig":
		body, ctype, fname = MobileConfig(host, s.TLS.IKEIdentity(), login, prof), "application/x-apple-aspen-config", base+".mobileconfig"
	case "sswan":
		body, ctype, fname = SSwan(host, s.TLS.IKEIdentity(), login, prof), "application/vnd.strongswan.profile", base+".sswan"
	case "swanctl":
		body, ctype, fname = LinuxSwanctl(host, s.TLS.IKEIdentity(), login), "text/plain; charset=utf-8", base+".conf"
	default:
		s.Error(w, r, http.StatusNotFound, "Unknown download.")
		return
	}
	s.Core.Audit("info", "portal.download", sess.Username, sess.Username, "", ClientIP(r), fmt.Sprintf("downloaded %s profile %s", what, fname))
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
