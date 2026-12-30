package portal

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/policy"
	"vpngw/internal/store"
)

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	login := r.URL.Query().Get("login")
	if user, _ := policy.SplitLogin(login); login != "" && !strings.EqualFold(user, sess.Username) {
		http.Error(w, "This profile belongs to another user.", http.StatusForbidden)
		return
	}
	var u *store.User
	if !sess.Emergency {
		u = sess.User
	}
	s.WriteProfile(w, r, u, sess.Username, "portal.download", sess.Username)
}

// WriteProfile sends a profile of a user (nil: the local administrator)
// named username: the kind from the path, login, ep (the endpoint) and
// saved (OpenVPN with the login and password) from the query. The journal
// names event and actor.
func (s *Server) WriteProfile(w http.ResponseWriter, r *http.Request, u *store.User, username, event, actor string) {
	q := r.URL.Query()
	what, login, epHost, saved := r.PathValue("kind"), q.Get("login"), q.Get("ep"), q.Get("saved") == "1"
	// The endpoint chosen on the portal; only configured endpoints are accepted.
	eps := s.Cfg.Endpoints()
	host := eps[0].Host
	var remotes []string
	for _, e := range eps {
		if e.Host == epHost {
			host = e.Host
		}
	}
	remotes = append(remotes, host)
	for _, e := range eps {
		if e.Host != host {
			remotes = append(remotes, e.Host)
		}
	}
	if u != nil && !u.HasPassword() {
		http.Error(w, "No active VPN password.", http.StatusForbidden)
		return
	}
	var prof *policy.Profile
	var err error
	if login != "" {
		_, group := policy.SplitLogin(login)
		prof, err = s.Core.ProfileFor(u, group)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if prof != nil && (what == "ps1" || what == "mobileconfig" || what == "sswan" || what == "swanctl") {
		if _, _, ok := config.IKEv2Selectors(prof); !ok {
			http.Error(w, "Cannot make the profile: "+config.TooManyExclusions+".", http.StatusConflict)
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
		if login != "" && saved && u != nil {
			pw, err := s.Core.RevealPassword(u)
			if err != nil {
				http.Error(w, "No active VPN password.", http.StatusForbidden)
				return
			}
			saveLogin, savePassword, fname = login, pw, base+".ovpn"
		}
		txt, err := s.OVPNProfile(username, meta, remotes, ProfileName(host, login), saveLogin, savePassword)
		if err != nil {
			slog.Error("ovpn profile", "err", err)
			http.Error(w, "Cannot generate the profile.", http.StatusInternalServerError)
			return
		}
		body, ctype = []byte(txt), "application/x-openvpn-profile"
	case "mikrotik":
		if u == nil || login == "" {
			http.Error(w, "A MikroTik script needs a user's login.", http.StatusBadRequest)
			return
		}
		pw, err := s.Core.RevealPassword(u)
		if err != nil {
			http.Error(w, "No active VPN password.", http.StatusForbidden)
			return
		}
		txt, err := s.RouterOSScript(core.TLSMeta(u.ID, u.TLSKeySerial), host, ConnName(host, login), login, pw)
		if err != nil {
			slog.Error("mikrotik script", "err", err)
			http.Error(w, "Cannot generate the script.", http.StatusInternalServerError)
			return
		}
		body, ctype, fname = []byte(txt), "application/octet-stream", base+".rsc"
	case "ps1":
		body, ctype, fname = WindowsSetup(host, login, prof), "application/octet-stream", base+".cmd"
	case "mobileconfig":
		body, ctype, fname = MobileConfig(host, s.TLS.IKEIdentity(), login, prof), "application/x-apple-aspen-config", base+".mobileconfig"
	case "sswan":
		body, ctype, fname = SSwan(host, s.TLS.IKEIdentity(), login, prof), "application/vnd.strongswan.profile", base+".sswan"
	case "swanctl":
		body, ctype, fname = LinuxSwanctl(host, s.TLS.IKEIdentity(), login), "text/plain; charset=utf-8", base+".conf"
	default:
		http.Error(w, "Unknown download.", http.StatusNotFound)
		return
	}
	s.Core.Audit("info", event, actor, username, "", ClientIP(r), fmt.Sprintf("downloaded %s profile %s", what, fname))
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
