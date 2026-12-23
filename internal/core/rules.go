package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"vpngw/internal/policy"
	"vpngw/internal/store"
)

// ErrRulesInvalid: a user's rules have errors (see the notes) and were
// not saved.
var ErrRulesInvalid = errors.New("the rules have errors")

// UserRules returns a user's own rules (none for the emergency
// administrator, nil). Rules saved with the old list for every login get
// it in each of the user's logins.
func UserRules(u *store.User) policy.Rules {
	var r policy.Rules
	if u == nil || u.Rules == "" {
		return r
	}
	if err := json.Unmarshal([]byte(u.Rules), &r); err != nil {
		slog.Warn("invalid saved rules", "user", u.Username, "err", err)
		return policy.Rules{}
	}
	return r.Fold(loginGroups(u))
}

// loginGroups are the groups of a user's logins, "" the plain login (as
// AvailableLogins lists them).
func loginGroups(u *store.User) []string {
	claim, _ := policy.ParseClaim(json.RawMessage(u.VPNClaim))
	avail := policy.Available(claim)
	var out []string
	if claim.Default != nil || len(avail) > 0 {
		out = append(out, "")
	}
	return append(out, policy.GroupNames(avail)...)
}

// RulesCheck is what a user's rules do: in canonical form, their notes,
// and every login of the user with them.
type RulesCheck struct {
	Rules  policy.Rules
	Notes  []policy.Note
	Logins []LoginOption
}

// CheckRules normalizes rules and works out every login of u with them.
func (c *Core) CheckRules(u *store.User, r policy.Rules) RulesCheck {
	r, notes := r.Normalize()
	notes = append(notes, r.CheckReserved(c.reservedNetworks())...)
	tmp := *u
	tmp.Rules = rulesJSON(r)
	logins := c.AvailableLogins(&tmp)
	have := map[string]bool{}
	for _, l := range logins {
		have[strings.ToLower(l.Group)] = true
		notes = append(notes, l.Notes...)
	}
	for _, l := range r.Logins {
		if !have[strings.ToLower(l.Group)] {
			n := policy.Note{Group: l.Group, Text: "you have no such login now: the rules wait for it"}
			if l.Group == "" {
				n.Text = "you have no login without a group now: the rules wait for it"
			}
			notes = append(notes, n)
		}
	}
	return RulesCheck{Rules: r, Notes: notes, Logins: logins}
}

// SaveRules checks and saves a user's rules (event: rules.changed by the
// user, rules.reset by an administrator). Live sessions take them at once
// (networks, names); routes change when the clients reconnect. Rules with
// errors are not saved: ErrRulesInvalid, the notes tell why.
func (c *Core) SaveRules(u *store.User, r policy.Rules, actor, event, ip string) (RulesCheck, error) {
	chk := c.CheckRules(u, r)
	if policy.HasErrors(chk.Notes) {
		return chk, ErrRulesInvalid
	}
	raw := rulesJSON(chk.Rules)
	if raw == u.Rules {
		return chk, nil
	}
	if err := c.Store.SetUserRules(u.ID, raw); err != nil {
		return chk, err
	}
	u.Rules = raw
	c.Audit("info", event, actor, u.Username, "", ip, rulesSummary(chk.Rules))
	c.applyRulesChange(u)
	// The new profiles' IKEv2 connections, before the answer: charon picks
	// a login's connection when its IKE_SA starts, so one loaded at the
	// login (or by the next housekeeping, up to 30 s later) is too late
	// for a client that reconnects at once.
	c.SyncProfiles()
	return chk, nil
}

func rulesJSON(r policy.Rules) string {
	if r.IsZero() {
		return ""
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// rulesSummary is the journal's line about rules.
func rulesSummary(r policy.Rules) string {
	if r.IsZero() {
		return "own rules removed"
	}
	var parts []string
	for _, l := range r.Logins {
		name := l.Group
		if name == "" {
			name = "the login without a group"
		}
		s := strings.Join(l.Entries, ", ")
		if l.OwnDNS {
			s = strings.TrimPrefix(s+", without VPN DNS", ", ")
		}
		parts = append(parts, fmt.Sprintf("%s: %s", name, s))
	}
	s := "own rules: " + strings.Join(parts, "; ")
	if len(s) > 1000 {
		s = s[:1000] + "…"
	}
	return s
}

// reservedNetworks are what users may not exclude: the VPN's client
// ranges and the domain pool.
func (c *Core) reservedNetworks() []netip.Prefix {
	out := append(c.Cfg.Pools().Ranges(), c.IPAM.InUse()...)
	if pool, _ := c.Cfg.DomainPool(); pool.IsValid() {
		out = append(out, pool)
	}
	return out
}

// applyRulesChange gives a user's live sessions their profiles with the
// new rules: the firewall and the DNS server take them at once, the
// clients' routes when they reconnect. Nobody is disconnected.
func (c *Core) applyRulesChange(u *store.User) {
	for _, s := range c.UserSessions(u.ID, false) {
		newP, err := c.ProfileFor(u, s.Group)
		if err != nil || newP.ID == s.Profile.ID {
			continue
		}
		if pp, ok := c.Backend(s.Protocol).(ProfilePreparer); ok {
			if err := pp.PrepareProfile(newP); err != nil {
				slog.Warn("prepare profile", "err", err)
			}
		}
		if err := c.updateSessionProfile(s.VPNIP, newP); err != nil {
			slog.Error("update session profile", "err", err)
			continue
		}
		c.Audit("info", "rules.applied", "", u.Username, s.Protocol, s.ClientIP,
			fmt.Sprintf("own rules applied (%s → %s), routes after reconnect", s.Profile.ID, newP.ID))
	}
}
