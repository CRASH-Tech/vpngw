package core_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/oidc"
	"vpngw/internal/policy"
	"vpngw/internal/store"
	"vpngw/internal/testutil"
)

func connect(t *testing.T, e *testutil.Env, proto, login, pw string) *core.Session {
	t.Helper()
	s, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: proto, Login: login, ClientIP: "203.0.113.7"}, pw)
	if err != nil {
		t.Fatalf("connect %s: %v", login, err)
	}
	e.Core.SessionStarted(s.VPNIP, "ref", "203.0.113.7")
	return s
}

func TestConnectPolicy(t *testing.T) {
	e := testutil.NewEnv(t, map[string]string{"SESSION_LIMIT": "2"})
	_, pw := e.Login(t)
	s := connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	if s.Profile.Gateway != "dc1" || len(s.Profile.Allow) != 8 || !e.Core.FW.HasSession(s.VPNIP) {
		t.Fatalf("profile %+v", s.Profile)
	}
	if !e.Core.IPAM.First(config.OpenVPN).Prefix().Contains(s.VPNIP) {
		t.Fatalf("address %s not from the OpenVPN pool", s.VPNIP)
	}
	cases := []struct{ login, pw, want string }{
		{"alice@vpn-dc1", "wrong", "invalid username or password"},
		{"alice@vpn-riga", pw, "not available"},
		{"nobody@vpn-dc1", pw, "invalid username or password"},
	}
	for _, c := range cases {
		_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.AnyConnect, Login: c.login, ClientIP: "203.0.113.7"}, c.pw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.login, err, c.want)
		}
	}
	// Without a group: networks of all groups, never the internet.
	plain := connect(t, e, config.AnyConnect, "alice", pw)
	if plain.Profile.FullTunnel || plain.Profile.Gateway != "" || len(plain.Profile.Allow) == 0 {
		t.Fatalf("plain login profile %+v", plain.Profile)
	}
	for _, a := range plain.Profile.Allow {
		if a.Bits() == 0 {
			t.Fatalf("plain login must not get 0.0.0.0/0: %v", plain.Profile.Allow)
		}
	}
	e.Core.SessionStopped(plain.VPNIP, "test", 0, 0)
	connect(t, e, config.IKEv2, "alice@vpn-internet", pw)
	_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.AnyConnect, Login: "alice@vpn-internet", ClientIP: "203.0.113.7"}, pw)
	if err == nil || !strings.Contains(err.Error(), "session limit") {
		t.Fatalf("limit: %v", err)
	}
}

func TestBruteForceBlock(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	_, pw := e.Login(t)
	cr := core.Credentials{Protocol: config.OpenVPN, Login: "alice@vpn-dc1", ClientIP: "203.0.113.9"}
	for range config.AuthFailLimit {
		_, _ = e.Core.AuthenticatePassword(cr, "bad")
	}
	if _, err := e.Core.AuthenticatePassword(cr, pw); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected block, got %v", err)
	}
	e.Core.Limiter().Unblock("user:alice")
	e.Core.Limiter().Unblock("ip:203.0.113.9")
	if _, err := e.Core.AuthenticatePassword(cr, pw); err != nil {
		t.Fatalf("after unblock: %v", err)
	}
}

// A block is found at the user, with the address the wrong passwords came
// from; a new password lifts the user's block, not the address's.
func TestUserBlocks(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, _ := e.Login(t)
	cr := core.Credentials{Protocol: config.OpenVPN, Login: "Alice@vpn-dc1", ClientIP: "203.0.113.9"}
	for range config.AuthFailLimit {
		_, _ = e.Core.AuthenticatePassword(cr, "bad")
	}
	bs := e.Core.UserBlocks("alice")
	if len(bs) != 2 || bs[0].Key != "user:alice" || bs[1].Key != "ip:203.0.113.9" || bs[0].Failures != config.AuthFailLimit ||
		!slices.Equal(bs[0].Addrs, []string{"203.0.113.9"}) || !slices.Equal(bs[1].Logins, []string{"Alice"}) {
		t.Fatalf("blocks: %+v", bs)
	}
	if len(e.Core.UserBlocks("bob")) != 0 {
		t.Fatal("bob is not blocked")
	}
	pw, err := e.Core.ReissuePassword(u.ID, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if bs := e.Core.UserBlocks("alice"); len(bs) != 1 || bs[0].Key != "ip:203.0.113.9" {
		t.Fatalf("after a new password: %+v", bs)
	}
	if _, err := e.Core.AuthenticatePassword(cr, pw); err == nil {
		t.Fatal("the address stays blocked")
	}
	cr.ClientIP = "203.0.113.10"
	if _, err := e.Core.AuthenticatePassword(cr, pw); err != nil {
		t.Fatalf("from another address: %v", err)
	}
}

func TestReissue(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	s := connect(t, e, config.AnyConnect, "alice@vpn-dc1", pw)
	oldSerial := u.TLSKeySerial
	newPw, err := e.Core.ReissuePassword(u.ID, "alice", "")
	if err != nil || newPw == pw {
		t.Fatal(err)
	}
	if e.Backends[config.AnyConnect].Killed() != 1 || e.Core.FW.HasSession(s.VPNIP) {
		t.Fatal("sessions must be terminated")
	}
	if _, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.AnyConnect, Login: "alice@vpn-dc1"}, pw); err == nil {
		t.Fatal("old password must fail")
	}
	if err := e.Core.VerifyTLSMeta(core.TLSMeta(u.ID, oldSerial)); err == nil {
		t.Fatal("old OpenVPN key must be revoked")
	}
	u2, _ := e.Store.UserByID(u.ID)
	if err := e.Core.VerifyTLSMeta(core.TLSMeta(u.ID, u2.TLSKeySerial)); err != nil {
		t.Fatalf("new key: %v", err)
	}
	connect(t, e, config.AnyConnect, "alice@vpn-dc1", newPw)
}

func TestRevalidateRefreshRotatesAndKeepsAccess(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	e.Core.RevalidateUser(context.Background(), u.ID)
	u2, _ := e.Store.UserByID(u.ID)
	rt, _ := e.Core.RefreshToken(u2)
	if !strings.HasPrefix(rt, "rt-2") || !u2.HasPassword() || len(e.Core.Sessions()) != 1 {
		t.Fatalf("refresh token not rotated or access lost: %q", rt)
	}
	if left := time.Until(u2.SessionExpiresAt); left < 23*time.Hour || left > 25*time.Hour {
		t.Fatalf("session expiry from refresh_expires_in: %v", u2.SessionExpiresAt)
	}
}

func TestRevalidateRevoked(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	// Without a group: networks of all groups, never the internet.
	plain := connect(t, e, config.AnyConnect, "alice", pw)
	if plain.Profile.FullTunnel || plain.Profile.Gateway != "" || len(plain.Profile.Allow) == 0 {
		t.Fatalf("plain login profile %+v", plain.Profile)
	}
	for _, a := range plain.Profile.Allow {
		if a.Bits() == 0 {
			t.Fatalf("plain login must not get 0.0.0.0/0: %v", plain.Profile.Allow)
		}
	}
	e.Core.SessionStopped(plain.VPNIP, "test", 0, 0)
	connect(t, e, config.IKEv2, "alice@vpn-internet", pw)
	e.IdP.Set("invalid_grant", nil)
	e.Core.RevalidateUser(context.Background(), u.ID)
	u2, _ := e.Store.UserByID(u.ID)
	if u2.HasPassword() || u2.Status != store.StatusRevoked || len(e.Core.Sessions()) != 0 {
		t.Fatalf("user must be revoked: %+v, sessions %d", u2.Status, len(e.Core.Sessions()))
	}
	if e.Backends[config.OpenVPN].Killed()+e.Backends[config.IKEv2].Killed() != 2 {
		t.Fatal("all backends must be told to disconnect")
	}
	if _, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.OpenVPN, Login: "alice@vpn-dc1"}, pw); err == nil {
		t.Fatal("password must be annulled")
	}
	// The next portal login issues a new password.
	e.IdP.Set("ok", nil)
	res, err := e.Core.PortalLogin(e.IdP.Identity(), "")
	if err != nil || res.NewPassword == "" || res.NewPassword == pw {
		t.Fatalf("relogin: %v", err)
	}
}

func TestGracePeriod(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	e.IdP.Set("down", nil)
	e.Core.RevalidateUser(context.Background(), u.ID)
	u2, _ := e.Store.UserByID(u.ID)
	if len(e.Core.Sessions()) != 1 || !u2.HasPassword() || u2.IdPFailSince.IsZero() {
		t.Fatal("sessions must survive within the grace period")
	}
	// A new connection is still accepted while the last check is fresh.
	connect(t, e, config.IKEv2, "alice@vpn-dc1", pw)
	// Simulate the grace period running out.
	u2.LastCheckOKAt = time.Now().Add(-21 * time.Minute)
	_ = e.Store.SaveUser(u2)
	e.Core.RevalidateUser(context.Background(), u.ID)
	if len(e.Core.Sessions()) != 0 {
		t.Fatal("sessions must be terminated after the grace period (fail closed)")
	}
	_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.OpenVPN, Login: "alice@vpn-dc1"}, pw)
	var de *core.DenyError
	if !errors.As(err, &de) || !strings.Contains(de.Reason, "not verified") {
		t.Fatalf("new connections must be refused: %v", err)
	}
	// The emergency admin works without the IdP.
	if _, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.OpenVPN, Login: "root"}, "emergency-pass"); err != nil {
		t.Fatalf("emergency admin: %v", err)
	}
	// IdP back: access restored without a new password.
	e.IdP.Set("ok", nil)
	e.Core.RevalidateUser(context.Background(), u.ID)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
}

func TestGroupChanges(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	lat := connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	inet := connect(t, e, config.AnyConnect, "alice@vpn-internet", pw)

	// Widen vpn-internet? It is already 0/0. Widen vpn-dc1: firewall updated, session kept.
	e.IdP.Set("ok", func(c map[string]any) {
		c["vpn"] = map[string]any{
			"vpn-dc1":      map[string]any{"vpnRoutes": []string{"10.4.0.0/16", "10.6.0.0/16"}, "vpnGateway": "dc1"},
			"vpn-internet": map[string]any{"vpnRoutes": []string{"0.0.0.0/0"}},
		}
	})
	e.Core.RevalidateUser(context.Background(), u.ID)
	s, ok := e.Core.SessionByIP(lat.VPNIP)
	if !ok || !s.RoutesWidened || len(s.Profile.Allow) != 2 {
		t.Fatalf("widened session must stay with the new profile: %+v", s.Profile)
	}
	if !strings.Contains(strings.Join(e.Core.FW.Log, "\n"), "10.6.0.0/16") {
		t.Fatal("firewall must allow the new network immediately")
	}

	// Narrow vpn-dc1 and drop vpn-internet membership: both sessions end.
	e.IdP.Set("ok", func(c map[string]any) {
		c["groups"] = []string{"vpn-dc1"}
		c["vpn"] = map[string]any{"vpn-dc1": map[string]any{"vpnRoutes": []string{"10.4.0.0/24"}, "vpnGateway": "dc1"}}
	})
	e.Core.RevalidateUser(context.Background(), u.ID)
	if _, ok := e.Core.SessionByIP(lat.VPNIP); ok {
		t.Fatal("narrowed session must be terminated")
	}
	if _, ok := e.Core.SessionByIP(inet.VPNIP); ok {
		t.Fatal("session of a removed group must be terminated")
	}
}

func TestBackchannelLogout(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	lc, err := e.Core.OIDC.VerifyLogoutToken(context.Background(), e.IdP.LogoutToken("sid-1"))
	if err != nil {
		t.Fatal(err)
	}
	if n := e.Core.BackchannelLogout(lc); n != 1 {
		t.Fatalf("users logged out: %d", n)
	}
	u2, _ := e.Store.UserByID(u.ID)
	if u2.HasPassword() || len(e.Core.Sessions()) != 0 {
		t.Fatal("back-channel logout must revoke access")
	}
	if _, err := e.Core.OIDC.VerifyLogoutToken(context.Background(), "garbage"); err == nil {
		t.Fatal("invalid logout token must be rejected")
	}
}

func TestEmergencyAdmin(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	s, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.IKEv2, Login: "root"}, "emergency-pass")
	if err != nil || !s.Emergency || s.Profile.Allow[0].String() != "0.0.0.0/0" {
		t.Fatalf("emergency: %+v %v", s, err)
	}
	if _, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.IKEv2, Login: "root"}, "nope"); err == nil {
		t.Fatal("wrong emergency password must fail")
	}
	if _, err := e.Core.PortalLogin(&oidc.Tokens{Identity: oidc.Identity{Sub: "x", Username: "ROOT"}}, ""); err == nil {
		t.Fatal("IdP user must not take over the emergency name")
	}
}

func TestUserStats(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	_, pw := e.Login(t)
	a := connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	e.Core.SessionStopped(a.VPNIP, "", 1000, 5000)
	b := connect(t, e, config.OpenVPN, "alice@vpn-internet", pw)
	_ = b
	c := connect(t, e, config.AnyConnect, "alice@vpn-dc1", pw)
	e.Core.SessionStopped(c.VPNIP, "", 10, 20)
	stats := e.Core.UserStats()
	if len(stats) != 2 {
		t.Fatalf("stats %+v", stats)
	}
	// Sorted by user, then protocol: anyconnect before openvpn.
	ac, ov := stats[0], stats[1]
	if ac.Protocol != config.AnyConnect || ac.Connections != 1 || ac.BytesIn != 10 || ac.BytesOut != 20 || ac.Active != 0 {
		t.Fatalf("anyconnect %+v", ac)
	}
	if ov.Protocol != config.OpenVPN || ov.Connections != 2 || ov.BytesIn != 1000 || ov.BytesOut != 5000 || ov.Active != 1 || ov.LastConnect.IsZero() {
		t.Fatalf("openvpn %+v", ov)
	}
}

func TestGroupPool(t *testing.T) {
	e := testutil.NewEnv(t, map[string]string{"SESSION_LIMIT": "0"})
	e.IdP.Claims["groups"] = []string{"vpn-dc1", "vpn-internet", "vpn-lab"}
	e.IdP.Claims["vpn"].(map[string]any)["vpn-lab"] = map[string]any{"vpnRoutes": []string{"10.6.0.0/16"}, "vpnPool": "10.241.0.0/29"}
	_, pw := e.Login(t)
	group := netip.MustParsePrefix("10.241.0.0/29")

	// The group's range for every protocol, also for a plain login (the
	// only group naming a pool); the site's for the others.
	var held []*core.Session
	for _, c := range []struct{ proto, login string }{
		{config.OpenVPN, "alice@vpn-lab"}, {config.AnyConnect, "alice@vpn-lab"}, {config.IKEv2, "alice"},
	} {
		s := connect(t, e, c.proto, c.login, pw)
		if !group.Contains(s.VPNIP) || e.Core.IPAM.PoolOf(s.VPNIP).Prefix() != group {
			t.Fatalf("%s %s: %s not from the group pool", c.proto, c.login, s.VPNIP)
		}
		held = append(held, s)
	}
	if s := connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw); group.Contains(s.VPNIP) || !e.Core.IPAM.First(config.OpenVPN).Prefix().Contains(s.VPNIP) {
		t.Fatalf("a group without a pool: %s", s.VPNIP)
	}
	// A /29 has 5 addresses: two more, then the pool is full.
	held = append(held, connect(t, e, config.OpenVPN, "alice@vpn-lab", pw), connect(t, e, config.OpenVPN, "alice@vpn-lab", pw))
	_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.OpenVPN, Login: "alice@vpn-lab", ClientIP: "203.0.113.7"}, pw)
	var de *core.DenyError
	if !errors.As(err, &de) || !strings.Contains(err.Error(), "10.241.0.0/29") {
		t.Fatalf("full group pool: %v", err)
	}
	for _, s := range held {
		e.Core.SessionStopped(s.VPNIP, "test", 0, 0)
	}
	if in := e.Core.IPAM.InUse(); len(in) != 1 {
		t.Fatalf("the group range goes with its last session: %v", in)
	}
	// A conflict with this site's networks refuses the login, no fallback.
	e.Core.PoolConflict = func(p netip.Prefix) error { return errors.New("overlaps the network 10.241.0.0/16 exported here") }
	_, err = e.Core.AuthenticatePassword(core.Credentials{Protocol: config.AnyConnect, Login: "alice@vpn-lab", ClientIP: "203.0.113.7"}, pw)
	if err == nil || !strings.Contains(err.Error(), "the group pool 10.241.0.0/29 overlaps the network") {
		t.Fatalf("conflict: %v", err)
	}
}

// A user's own rules narrow a live session without ending it: the
// firewall follows at once, the routes after a reconnect.
func TestOwnRulesKeepSessions(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	inet := connect(t, e, config.AnyConnect, "alice@vpn-internet", pw)
	before := inet.Profile.ID
	r := policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!192.168.1.0/24"}}}}
	if _, err := e.Core.SaveRules(u, r, "alice", "rules.changed", "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	s, ok := e.Core.SessionByIP(inet.VPNIP)
	if !ok || !s.RoutesWidened || s.Routed.ID != before || s.Profile.ID == before || policy.Contains(s.Profile.Allow, netip.MustParseAddr("192.168.1.5")) {
		t.Fatalf("the session keeps going with the new profile: %v %+v", ok, s.Profile)
	}
	if !s.Profile.Internet || len(s.Profile.DNS) == 0 {
		t.Fatalf("still the internet: %+v", s.Profile)
	}
	// Saved: the next connection gets it, and the store has it.
	stored, _ := e.Store.UserByID(u.ID)
	if got := core.UserRules(stored); len(got.Logins) != 1 || len(got.Logins[0].Entries) != 1 {
		t.Fatalf("stored rules: %+v", got)
	}
	// Rules with errors are refused and change nothing.
	bad := policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!10.250.0.0/16"}}}}
	if chk, err := e.Core.SaveRules(u, bad, "alice", "rules.changed", ""); !errors.Is(err, core.ErrRulesInvalid) || !policy.HasErrors(chk.Notes) {
		t.Fatalf("an exclusion of the VPN pool: %v %+v", err, chk.Notes)
	}
	// Revalidation keeps the rules (SaveUser does not write them).
	e.Core.RevalidateUser(context.Background(), u.ID)
	stored, _ = e.Store.UserByID(u.ID)
	if got := core.UserRules(stored); len(got.Logins) != 1 {
		t.Fatalf("rules after revalidation: %+v", got)
	}
	// Rules saved with the old list for every login: each login gets it.
	if err := e.Store.SetUserRules(u.ID, `{"exclude":[{"entry":"192.168.7.0/24","own_dns":true}]}`); err != nil {
		t.Fatal(err)
	}
	stored, _ = e.Store.UserByID(u.ID)
	got := core.UserRules(stored)
	if len(got.Exclude) != 0 || len(got.Logins) < 2 {
		t.Fatalf("old rules folded: %+v", got)
	}
	for _, l := range got.Logins {
		if !l.OwnDNS || len(l.Entries) != 1 || l.Entries[0] != "!192.168.7.0/24" {
			t.Fatalf("old rules folded: %+v", got)
		}
	}
	// Reset.
	if _, err := e.Core.SaveRules(stored, policy.Rules{}, "admin", "rules.reset", ""); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.Core.SessionByIP(inet.VPNIP); !s.Profile.FullTunnel {
		t.Fatalf("back to the group's profile: %+v", s.Profile)
	}
}

// preparer is an IKEv2 backend that loads profile connections (strongSwan).
type preparer struct {
	*testutil.Backend
	mu     sync.Mutex
	loaded map[string]bool
}

func (p *preparer) PrepareProfile(prof *policy.Profile) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.loaded[prof.ID] = true
	return nil
}

func (p *preparer) SyncProfiles(wanted map[string]*policy.Profile) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range wanted {
		p.loaded[id] = true
	}
}

// A user's new rules have their IKEv2 connections when the save returns:
// charon picks a login's connection when its IKE_SA starts, so loading it
// at the login is too late.
func TestOwnRulesLoadIKEv2Profiles(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	pp := &preparer{Backend: &testutil.Backend{Proto: config.IKEv2}, loaded: map[string]bool{}}
	e.Core.RegisterBackend(pp)
	u, _ := e.Login(t)
	r := policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!192.168.1.0/24"}}}}
	if _, err := e.Core.SaveRules(u, r, "alice", "rules.changed", ""); err != nil {
		t.Fatal(err)
	}
	stored, _ := e.Store.UserByID(u.ID)
	p, err := e.Core.ProfileFor(stored, "vpn-internet")
	if err != nil {
		t.Fatal(err)
	}
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if !pp.loaded[p.ID] {
		t.Fatalf("the new profile %s is not loaded: %v", p.ID, pp.loaded)
	}
}

func TestTooManyExclusionsForAnyConnectIKEv2(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	r := policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet"}}}
	for i := 1; i <= 100; i++ {
		r.Logins[0].Entries = append(r.Logins[0].Entries, "!"+netip.PrefixFrom(netip.AddrFrom4([4]byte{45, byte(i), 3, 0}), 24).String())
	}
	chk, err := e.Core.SaveRules(u, r, "alice", "rules.changed", "")
	if err != nil {
		t.Fatalf("a warning, not an error: %v %+v", err, chk.Notes)
	}
	warned := false
	for _, n := range chk.Notes {
		warned = warned || n.Group == "vpn-internet" && n.Text == config.TooManyExclusions && !n.Error
	}
	if !warned {
		t.Fatalf("notes: %+v", chk.Notes)
	}
	u, _ = e.Store.UserByID(u.ID)
	for _, proto := range []string{config.AnyConnect, config.IKEv2} {
		_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: proto, Login: "alice@vpn-internet", ClientIP: "203.0.113.7"}, pw)
		if err == nil || !strings.Contains(err.Error(), config.TooManyExclusions) {
			t.Fatalf("%s: %v", proto, err)
		}
	}
	s := connect(t, e, config.OpenVPN, "alice@vpn-internet", pw)
	if !s.Profile.Internet || policy.Contains(s.Profile.Allow, netip.MustParseAddr("45.7.3.1")) {
		t.Fatalf("OpenVPN keeps the login: %+v", s.Profile)
	}
	// A few exclusions fit, and the routes never cover them.
	r.Logins[0].Entries = r.Logins[0].Entries[:3]
	if _, err := e.Core.SaveRules(u, r, "alice", "rules.changed", ""); err != nil {
		t.Fatal(err)
	}
	a := connect(t, e, config.AnyConnect, "alice@vpn-internet", pw)
	routes, _, ok := config.AnyConnectRoutes(a.Profile)
	ts, _, ok2 := config.IKEv2Selectors(a.Profile)
	if !ok || !ok2 || policy.Contains(routes, netip.MustParseAddr("45.2.3.1")) || policy.Contains(ts, netip.MustParseAddr("45.2.3.1")) ||
		!policy.Contains(ts, netip.MustParseAddr("8.8.8.8")) || policy.Contains(routes, netip.MustParseAddr("0.1.2.3")) {
		t.Fatalf("routes %v, selectors %v", routes, ts)
	}
}

func TestExcludedNamesGetTheGatewaysDNS(t *testing.T) {
	e := testutil.NewEnv(t, nil)
	u, pw := e.Login(t)
	own := connect(t, e, config.OpenVPN, "alice@vpn-internet", pw).Profile.DNS[0]
	r := policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!*.ru"}}}}
	if _, err := e.Core.SaveRules(u, r, "alice", "rules.changed", ""); err != nil {
		t.Fatal(err)
	}
	_, dnsServer := e.Core.Cfg.DomainPool()
	s := connect(t, e, config.OpenVPN, "alice@vpn-internet", pw)
	p := s.Profile
	if !p.ExcludesNames() || len(p.DNS) != 1 || p.DNS[0] != dnsServer || len(p.Resolvers) == 0 || p.Resolvers[0] != own || !p.FullTunnel {
		t.Fatalf("profile %+v (before: %v)", p, own)
	}
	nr := p.NameRules()
	if nr.Proxy("mail.yandex.ru") || nr.Proxy("google.com") || !nr.Bypass("mail.yandex.ru") || nr.Bypass("google.com") {
		t.Fatal("name rules")
	}
}

func TestPasswordLifetime(t *testing.T) {
	e := testutil.NewEnv(t, map[string]string{"PASSWORD_LIFETIME": "2d"})
	u, pw := e.Login(t)
	if exp := e.Core.PasswordExpires(u); time.Until(exp) < 47*time.Hour || time.Until(exp) > 49*time.Hour {
		t.Fatalf("expires %v, want in 2 days", exp)
	}
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	if n := e.Core.ExpirePasswords(time.Now().Add(47 * time.Hour)); n != 0 || len(e.Core.Sessions()) != 1 {
		t.Fatalf("expired %d before its time", n)
	}
	// Past the lifetime a connection is refused even before the loop runs.
	u2, _ := e.Store.UserByID(u.ID)
	u2.PwIssuedAt = time.Now().Add(-49 * time.Hour)
	_ = e.Store.SaveUser(u2)
	_, err := e.Core.AuthenticatePassword(core.Credentials{Protocol: config.AnyConnect, Login: "alice@vpn-dc1"}, pw)
	var de *core.DenyError
	if !errors.As(err, &de) || !strings.Contains(de.Reason, "expired") {
		t.Fatalf("connection with an expired password: %v", err)
	}
	if n := e.Core.ExpirePasswords(time.Now()); n != 1 || len(e.Core.Sessions()) != 0 {
		t.Fatalf("expired %d, %d sessions left", n, len(e.Core.Sessions()))
	}
	u3, _ := e.Store.UserByID(u.ID)
	if u3.HasPassword() || u3.Status != store.StatusExpired {
		t.Fatalf("status %s", u3.Status)
	}
	// The IdP session stays: the next portal login gets a new password that is checked as before.
	res, err := e.Core.PortalLogin(e.IdP.Identity(), "")
	if err != nil || res.NewPassword == "" {
		t.Fatalf("relogin: %v", err)
	}
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", res.NewPassword)
	// Blocked in the IdP before its end: the password and the sessions end at the next check.
	e.IdP.Set("invalid_grant", nil)
	e.Core.RevalidateUser(context.Background(), u.ID)
	if u4, _ := e.Store.UserByID(u.ID); u4.HasPassword() || len(e.Core.Sessions()) != 0 {
		t.Fatal("a user the IdP refuses must lose the password and the sessions")
	}
}

func TestPermanentPassword(t *testing.T) {
	e := testutil.NewEnv(t, map[string]string{"PASSWORD_LIFETIME": "2d"})
	u, pw := e.Login(t)
	if err := e.Core.SetPasswordPermanent(u.ID, true, "alice", ""); err == nil {
		t.Fatal("a user who is not an admin must not get a permanent password")
	}
	u.IsAdmin = true
	_ = e.Store.SaveUser(u)
	if err := e.Core.SetPasswordPermanent(u.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	// The same password, past its lifetime, the IdP session and the IdP checks.
	u2, _ := e.Store.UserByID(u.ID)
	u2.PwIssuedAt = time.Now().Add(-90 * 24 * time.Hour)
	u2.LastCheckOKAt = time.Now().Add(-60 * 24 * time.Hour)
	_ = e.Store.SaveUser(u2)
	if !u2.PwPermanent || !e.Core.PasswordExpires(u2).IsZero() {
		t.Fatalf("permanent %v, expires %v", u2.PwPermanent, e.Core.PasswordExpires(u2))
	}
	if n := e.Core.ExpirePasswords(time.Now()); n != 0 {
		t.Fatal("a permanent password must not expire")
	}
	e.IdP.Set("invalid_grant", nil)
	e.Core.RevalidateNow()
	e.Core.RevalidateUser(context.Background(), u.ID)
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw)
	lc, err := e.Core.OIDC.VerifyLogoutToken(context.Background(), e.IdP.LogoutToken("sid-1"))
	if err != nil {
		t.Fatal(err)
	}
	e.Core.BackchannelLogout(lc)
	if u3, _ := e.Store.UserByID(u.ID); !u3.HasPassword() || len(e.Core.Sessions()) != 1 {
		t.Fatal("a permanent password must outlive the IdP refusing the session and logging out")
	}
	// A new password stays permanent.
	pw2, err := e.Core.ReissuePassword(u.ID, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if u4, _ := e.Store.UserByID(u.ID); !u4.PwPermanent {
		t.Fatal("a reissued password must stay permanent")
	}
	connect(t, e, config.OpenVPN, "alice@vpn-dc1", pw2)
	// Another admin's revoke ends it; the next one is a usual password.
	if err := e.Core.RevokeUser(u.ID, "by admin", "bob"); err != nil {
		t.Fatal(err)
	}
	if u5, _ := e.Store.UserByID(u.ID); u5.HasPassword() || u5.PwPermanent || len(e.Core.Sessions()) != 0 {
		t.Fatal("revoke must end a permanent password and the flag")
	}
	e.IdP.Set("ok", nil)
	res, err := e.Core.PortalLogin(e.IdP.Identity(), "")
	if err != nil || res.NewPassword == "" {
		t.Fatalf("relogin: %v", err)
	}
	if u6, _ := e.Store.UserByID(u.ID); u6.PwPermanent || e.Core.PasswordExpires(u6).IsZero() {
		t.Fatal("the password after a revoke must be a usual one")
	}
}

func TestPermanentPasswordOff(t *testing.T) {
	e := testutil.NewEnv(t, map[string]string{"PASSWORD_LIFETIME": "2d"})
	u, _ := e.Login(t)
	u.IsAdmin = true
	_ = e.Store.SaveUser(u)
	if err := e.Core.SetPasswordPermanent(u.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	u2, _ := e.Store.UserByID(u.ID)
	u2.PwIssuedAt = time.Now().Add(-3 * 24 * time.Hour)
	_ = e.Store.SaveUser(u2)
	if err := e.Core.SetPasswordPermanent(u.ID, false, "alice", ""); err != nil {
		t.Fatal(err)
	}
	// Temporary again, it ends with the usual lifetime from its issue.
	if n := e.Core.ExpirePasswords(time.Now()); n != 1 {
		t.Fatalf("expired %d, want the old password to end", n)
	}
}
