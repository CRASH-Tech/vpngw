package portal

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vpngw/internal/policy"
	"vpngw/internal/store"
)

// A profile link: GET /download/mobileconfig?…&t=<link> without a session.
// iOS installs a profile only from Safari: a page open in another browser
// (Chrome, an app's own) hands the download to Safari, which has neither
// the portal's session nor the identity provider's, so the user signed in
// twice. The link is sealed for one user and lives linkTTL; it serves only
// the .mobileconfig, which holds no secret (the device asks for the
// password). The portal page gets a fresh one with each GET /api/me.

const linkTTL = 30 * time.Minute

type profileLink struct {
	User    int64 `json:"u"`
	Expires int64 `json:"e"`
}

const linkAD = "profile-link"

// profileLinkFor seals a link for u.
func (s *Server) profileLinkFor(u *store.User) string {
	raw, _ := json.Marshal(profileLink{User: u.ID, Expires: time.Now().Add(linkTTL).Unix()})
	return base64.RawURLEncoding.EncodeToString(s.Core.Box.Seal(raw, linkAD))
}

// linkUser is the user of a link that has not expired.
func (s *Server) linkUser(t string) (*store.User, bool) {
	sealed, err := base64.RawURLEncoding.DecodeString(t)
	if err != nil {
		return nil, false
	}
	raw, err := s.Core.Box.Open(sealed, linkAD)
	if err != nil {
		return nil, false
	}
	var l profileLink
	if json.Unmarshal(raw, &l) != nil || time.Now().Unix() > l.Expires {
		return nil, false
	}
	u, err := s.Store.UserByID(l.User)
	if err != nil {
		return nil, false
	}
	return u, true
}

// handleDownloads serves GET /download/{kind}: with a session, or a
// .mobileconfig by a profile link.
func (s *Server) handleDownloads(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if t == "" || r.PathValue("kind") != "mobileconfig" || s.CurrentSession(r) != nil {
		s.requireLogin(s.handleDownload)(w, r)
		return
	}
	u, ok := s.linkUser(t)
	if !ok {
		// Expired or not ours: sign in as before, and come back without it.
		q := r.URL.Query()
		q.Del("t")
		http.Redirect(w, r, "/login?return="+url.QueryEscape(r.URL.Path+"?"+q.Encode()), http.StatusSeeOther)
		return
	}
	if user, _ := policy.SplitLogin(r.URL.Query().Get("login")); !strings.EqualFold(user, u.Username) {
		http.Error(w, "This profile belongs to another user.", http.StatusForbidden)
		return
	}
	s.WriteProfile(w, r, u, u.Username, "portal.download", u.Username)
}
