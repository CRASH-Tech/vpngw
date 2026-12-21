package portal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vpngw/internal/oidc"
	"vpngw/internal/secret"
)

func withSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, ctxSession{}, s)
}

// safeReturn accepts only local paths.
func safeReturn(r string) string {
	if r == "" || !strings.HasPrefix(r, "/") || strings.HasPrefix(r, "//") || strings.HasPrefix(r, "/\\") {
		return "/"
	}
	if u, err := url.Parse(r); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return r
}

// handleLogin starts a sign-in at the identity provider (the sign-in page's
// "Continue with SSO"); the callback comes back to return.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.VPNEnabled() {
		// No single sign-on: the local administrator signs in.
		loginError(w, r, "This gateway has no single sign-on: sign in as the local administrator.")
		return
	}
	req := oidc.AuthRequest{
		State:    secret.RandomToken(24),
		Nonce:    secret.RandomToken(24),
		Verifier: oidc.PKCEVerifier(),
		Return:   safeReturn(r.URL.Query().Get("return")),
	}
	if r.URL.Query().Get("prompt") == "login" {
		req.Prompt = "login"
	}
	// After signing out here, the IdP asks for credentials again instead of
	// silently reusing its session.
	if c, err := r.Cookie(signedOutCookie); err == nil && c.Value == "1" {
		req.Prompt = "login"
		http.SetCookie(w, &http.Cookie{Name: signedOutCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	}
	u, err := s.OIDC.AuthURL(r.Context(), req)
	if err != nil {
		slog.Error("oidc auth url", "err", err)
		loginError(w, r, "The identity provider is unavailable. Try again later.")
		return
	}
	raw, _ := json.Marshal(req)
	sealed := s.Core.Box.Seal(raw, "authreq")
	http.SetCookie(w, &http.Cookie{Name: authCookie, Value: base64.RawURLEncoding.EncodeToString(sealed), Path: "/oidc/",
		MaxAge: 600, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := r.Cookie(authCookie)
	http.SetCookie(w, &http.Cookie{Name: authCookie, Path: "/oidc/", MaxAge: -1, Secure: true, HttpOnly: true})
	if err != nil {
		loginError(w, r, "The sign-in request expired. Start again.")
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	var req oidc.AuthRequest
	if err == nil {
		raw, err = s.Core.Box.Open(raw, "authreq")
	}
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil || !secret.Equal(req.State, q.Get("state")) {
		loginError(w, r, "The sign-in state does not match. Start again.")
		return
	}
	if e := q.Get("error"); e != "" {
		s.Core.Audit("warn", "portal.login_failed", "", "", "", ClientIP(r), "IdP returned error: "+e)
		loginError(w, r, "The identity provider refused the sign-in: "+e)
		return
	}
	tok, err := s.OIDC.Exchange(r.Context(), q.Get("code"), req)
	if err != nil {
		s.Core.Audit("warn", "portal.login_failed", "", "", "", ClientIP(r), "OIDC login failed: "+err.Error())
		msg := "Sign-in failed. Try again."
		if strings.Contains(err.Error(), "encrypts ID tokens") {
			msg = "The identity provider encrypts ID tokens, which this gateway is not configured to decrypt. " +
				"Ask the administrator to remove the Encryption Key from the OIDC provider."
		}
		if errors.Is(err, oidc.ErrNoRefreshToken) {
			msg = "The identity provider did not return a refresh token, so your session cannot be verified. " +
				"Ask the administrator to enable the offline_access scope for this application."
		}
		loginError(w, r, msg)
		return
	}
	res, err := s.Core.PortalLogin(tok, ClientIP(r))
	if err != nil {
		slog.Error("portal login", "err", err)
		loginError(w, r, "Access refused: "+err.Error())
		return
	}
	authTime := tok.Identity.AuthTime
	if authTime.IsZero() || req.Prompt == "login" {
		authTime = time.Now()
	}
	if err := s.startSession(w, res.User.ID, false, authTime, tok.IDToken); err != nil {
		loginError(w, r, "The session could not be created: "+err.Error())
		return
	}
	http.Redirect(w, r, safeReturn(req.Return), http.StatusSeeOther)
}

// localLogin is POST /api/login: the local administrator signs in.
type localLogin struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Return   string `json:"return"`
}

// handleLocalLogin signs the local administrator in; it answers where to go.
// Failures count towards a block of the address.
func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	var in localLogin
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in) != nil {
		jsonError(w, http.StatusBadRequest, "send {\"username\", \"password\"} as JSON")
		return
	}
	ip := ClientIP(r)
	key := "portal:" + ip
	lim := s.Core.Limiter()
	if blocked, _ := lim.Blocked(key); blocked {
		jsonError(w, http.StatusTooManyRequests, "Too many attempts from this address. Try again later.")
		return
	}
	if !s.Core.IsEmergency(in.Username) || !s.Core.CheckEmergencyPassword(in.Password) {
		if lim.Fail(key) {
			s.Core.Audit("warn", "auth.blocked", "", in.Username, "", ip, "emergency sign-in blocked after repeated failures")
		}
		s.Core.Audit("warn", "portal.login_failed", "", in.Username, "", ip, "emergency sign-in failed")
		jsonError(w, http.StatusUnauthorized, "Wrong user name or password.")
		return
	}
	lim.Success(key)
	if err := s.startSession(w, 0, true, time.Now(), ""); err != nil {
		jsonError(w, http.StatusInternalServerError, "The session could not be created: "+err.Error())
		return
	}
	s.Core.Audit("info", "portal.login", in.Username, in.Username, "", ip, "emergency administrator signed in")
	ret := "/admin/"
	if in.Return != "" {
		ret = safeReturn(in.Return)
	}
	writeJSON(w, http.StatusOK, map[string]string{"return": ret})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := s.CurrentSession(r)
	_ = s.Store.DeleteWebSession(sess.Web.ID)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	s.Core.Audit("info", "portal.logout", sess.Username, sess.Username, "", ClientIP(r), "signed out of the portal")
	if !sess.Emergency && s.Cfg.Str("OIDC_LOGOUT") == "idp" && len(sess.Web.IDToken) > 0 {
		// RP-initiated logout; the IdP returns to the sign-in page if it
		// supports post_logout_redirect_uri.
		if raw, err := s.Core.Box.Open(sess.Web.IDToken, "idtoken:"+sess.Web.ID); err == nil {
			if u := s.OIDC.EndSessionURL(r.Context(), s.Cfg.PortalURL()+"/login?signed_out=1", string(raw)); u != "" {
				http.Redirect(w, r, u, http.StatusSeeOther)
				return
			}
		}
	}
	if !sess.Emergency {
		http.SetCookie(w, &http.Cookie{Name: signedOutCookie, Value: "1", Path: "/", MaxAge: 7 * 24 * 3600,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	http.Redirect(w, r, "/login?signed_out=1", http.StatusSeeOther)
}

// handleBackchannel implements OIDC Back-Channel Logout 1.0.
func (s *Server) handleBackchannel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := r.FormValue("logout_token")
	if token == "" {
		http.Error(w, "missing logout_token", http.StatusBadRequest)
		return
	}
	lc, err := s.OIDC.VerifyLogoutToken(r.Context(), token)
	if err != nil {
		slog.Warn("invalid back-channel logout token", "err", err)
		http.Error(w, "invalid logout_token", http.StatusBadRequest)
		return
	}
	n := s.Core.BackchannelLogout(lc)
	slog.Info("back-channel logout processed", "users", n)
	w.WriteHeader(http.StatusOK)
}

// loginErrorCookie carries why a sign-in failed to the sign-in page, which
// asks for it (GET /api/login) and so shows only what this gateway said.
const loginErrorCookie = "vpngw_login_error"

func loginError(w http.ResponseWriter, r *http.Request, msg string) {
	http.SetCookie(w, &http.Cookie{Name: loginErrorCookie, Value: url.QueryEscape(msg), Path: "/", MaxAge: 300,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
}

// takeLoginError reads the reason of a failed sign-in, once.
func takeLoginError(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(loginErrorCookie)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: loginErrorCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	msg, _ := url.QueryUnescape(c.Value)
	return msg
}
