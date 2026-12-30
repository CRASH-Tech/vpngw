// Package portal serves sign-in, the user portal's API and downloads, and
// hosts the admin panel's routes.
package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"time"

	"vpngw/internal/backend"
	"vpngw/internal/clients"
	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/oidc"
	"vpngw/internal/secret"
	"vpngw/internal/store"
	"vpngw/internal/supervisor"
	"vpngw/internal/tlsmgr"
)

// Deps are the collaborators of the web layer.
type Deps struct {
	Core      *core.Core
	Cfg       *config.Config
	Store     *store.Store
	OIDC      *oidc.Client
	TLS       *tlsmgr.Manager
	Configs   *backend.Configs
	Processes []*supervisor.Process
	// OVPNProfile renders an .ovpn profile for (username, tls metadata,
	// remotes, connection name, saved login, saved password).
	OVPNProfile func(username, meta string, remotes []string, name, login, password string) (string, error)
	// RouterOSScript renders the script that sets up OpenVPN on a MikroTik
	// router, for (tls metadata, server, interface name, login, password).
	RouterOSScript func(meta, host, name, login, password string) (string, error)
	Version        string
	// NodeCountry is the country code of a mesh node by name ("" unknown).
	NodeCountry func(name string) string
}

// Server is the HTTP handler of the portal and the admin panel.
type Server struct {
	Deps
	Mux     *http.ServeMux
	Clients *clients.Catalog
}

const (
	sessionCookie = "vpngw_session"
	authCookie    = "vpngw_auth"
	// signedOutCookie makes the next SSO sign-in ask for credentials.
	signedOutCookie = "vpngw_signed_out"
	sessionTTL      = 12 * time.Hour
)

// New builds the server and registers the portal's routes: sign-in, the
// portal's API (/api/me, /api/login) and downloads. The pages are the web
// UI (internal/ui), registered last as the catch-all.
func New(d Deps) (*Server, error) {
	s := &Server{Deps: d, Mux: http.NewServeMux()}
	s.Clients = &clients.Catalog{Dir: func() string { return config.ClientsDir }}
	s.Mux.HandleFunc("GET /oidc/login", s.handleLogin)
	s.Mux.HandleFunc("GET /oidc/callback", s.handleCallback)
	s.Mux.HandleFunc("POST /oidc/backchannel-logout", s.handleBackchannel)
	s.Mux.HandleFunc("POST /logout", s.requireLogin(s.handleLogout))
	s.Mux.HandleFunc("GET /download/{kind}", s.handleDownloads)
	s.Mux.HandleFunc("GET /clients/{file...}", s.requireLogin(s.handleClient))
	// Links of older pages (one-time tokens): the portal has the downloads.
	s.Mux.HandleFunc("GET /dl/{token}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	s.registerAPI()
	return s, nil
}

// --- sessions ---

// Session is the authenticated portal context.
type Session struct {
	Web       *store.WebSession
	User      *store.User // nil for the emergency admin
	Username  string
	Emergency bool
	IsAdmin   bool
}

// FreshAdmin reports whether admin actions are allowed without re-login.
func (s *Session) FreshAdmin(maxAge time.Duration) bool {
	return s.IsAdmin && time.Since(s.Web.AuthTime) <= maxAge
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// CurrentSession returns the session of the request, if any.
func (s *Server) CurrentSession(r *http.Request) *Session {
	if v := r.Context().Value(ctxSession{}); v != nil {
		return v.(*Session)
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	ws, err := s.Store.WebSession(hashToken(c.Value))
	if err != nil {
		return nil
	}
	sess := &Session{Web: ws, Emergency: ws.Emergency}
	if ws.Emergency {
		sess.Username = s.Cfg.Str("EMERGENCY_USER")
		sess.IsAdmin = true
		return sess
	}
	u, err := s.Store.UserByID(ws.UserID)
	if err != nil || u.Status == store.StatusRevoked {
		return nil
	}
	sess.User, sess.Username, sess.IsAdmin = u, u.Username, u.IsAdmin
	return sess
}

type ctxSession struct{}

func (s *Server) startSession(w http.ResponseWriter, userID int64, emergency bool, authTime time.Time) error {
	token := secret.RandomToken(32)
	ws := &store.WebSession{ID: hashToken(token), UserID: userID, Emergency: emergency, CSRF: secret.RandomToken(24),
		AuthTime: authTime, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(sessionTTL)}
	if err := s.Store.CreateWebSession(ws); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", Expires: ws.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return nil
}

// requireLogin enforces a session and CSRF on unsafe methods. A page or a
// download without a session goes to sign in and comes back.
func (s *Server) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.CurrentSession(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
				return
			}
			http.Error(w, "Your session has expired. Sign in again.", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tok := r.Header.Get("X-CSRF-Token")
			if tok == "" {
				tok = r.FormValue("csrf")
			}
			if !secret.Equal(tok, sess.Web.CSRF) {
				http.Error(w, "Invalid or missing CSRF token. Reload the page and try again.", http.StatusForbidden)
				return
			}
		}
		next(w, r.WithContext(withSession(r.Context(), sess)))
	}
}

// ClientIP returns the remote address of a request.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// SecurityHeaders wraps h with security headers.
func (s *Server) SecurityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		formAction := "'self'"
		if iss, err := url.Parse(s.Cfg.Str("OIDC_ISSUER")); err == nil && iss.Host != "" {
			formAction += " " + iss.Scheme + "://" + iss.Host
		}
		hdr.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action "+formAction)
		hdr.Set("Strict-Transport-Security", "max-age=31536000")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("Referrer-Policy", "same-origin")
		hdr.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.ServeHTTP(w, r)
	})
}
