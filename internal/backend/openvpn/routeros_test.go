package openvpn_test

import (
	"strings"
	"testing"

	"vpngw/internal/backend/openvpn"
	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/testutil"
)

func TestRouterOS(t *testing.T) {
	s := openvpn.RouterOS(openvpn.RouterOSOptions{Host: "vpn.example.com", Proto: "udp", Port: 1194, Name: "vpn-example-com-dc1",
		Login: "alice@dc1", Password: `a"b$c\d`, CAPEM: "CA\n", Key: "KEY\n"})
	for _, want := range []string{
		`remote vpn.example.com 1194\n`, `auth SHA256\nkey-direction 1\nauth-user-pass\n`, `<tls-crypt-v2>\nKEY\n</tls-crypt-v2>`,
		`ovpn-user="alice@dc1" ovpn-password="a\"b\$c\\d"`, `find where dynamic and vrf-interface=\$n`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %s", want)
		}
	}
	if strings.Contains(s, "<auth-user-pass>") {
		t.Error("RouterOS refuses a profile with a password in it")
	}
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l[0] != '#' && l[0] != '/' && l[0] != ':' {
			t.Errorf("a broken line: %s", l)
		}
	}
}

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
