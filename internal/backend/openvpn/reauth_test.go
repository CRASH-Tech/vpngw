package openvpn_test

import (
	"testing"

	"vpngw/internal/backend/openvpn"
	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/testutil"
)

// A client that sends its password again instead of the token (RouterOS)
// keeps its session; a wrong one, or another login's, does not.
func TestReauthenticated(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	_, pw := e.Login(t)
	login := "alice@vpn-internet"
	if _, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.OpenVPN, Login: login, ClientIP: "203.0.113.7"}, pw); err != nil {
		t.Fatal(err)
	}
	b := &openvpn.Backend{Core: e.Core}
	for _, c := range []struct {
		name, state, login, pw string
		want                   bool
	}{
		{"token", "Authenticated", login, "SESS_ID_x", true},
		{"password", "Initial", login, pw, true},
		{"wrong password", "Initial", login, "bad", false},
		{"another login", "Initial", "alice@other", pw, false},
		{"expired token", "Expired", login, pw, false},
		{"invalid token", "Invalid", login, pw, false},
	} {
		env := map[string]string{"session_state": c.state, "username": c.login, "password": c.pw}
		if got := b.Reauthenticated(env, "203.0.113.7", login); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
