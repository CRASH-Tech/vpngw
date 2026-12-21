package core

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"vpngw/internal/policy"
	"vpngw/internal/store"
)

// Groups: the IdP groups with VPN settings, as this node knows them from
// its users' claims (stored at their last sign-in or check). Every site
// may have its own IdP, so the groups are this node's own.

// Group is an IdP group with VPN settings.
type Group struct {
	Name string
	// Profile is built from the newest claims of a member (From, as of
	// FromAt); Error says why it could not be.
	Profile *policy.Profile
	Error   string
	From    string
	FromAt  time.Time
	Members []GroupMember
}

// GroupMember is a user whose claims carry the group.
type GroupMember struct {
	User     string
	Active   bool   // has a VPN password
	Error    string // the login user@group does not work
	Sessions int
}

// claimTime is when a user's claims were last seen.
func claimTime(u *store.User) time.Time {
	if u.LastCheckOKAt.After(u.LastCheckAt) {
		return u.LastCheckOKAt
	}
	if !u.LastCheckAt.IsZero() {
		return u.LastCheckAt
	}
	return u.SessionCreatedAt
}

// Groups lists the groups of every user's claims, by name.
func (c *Core) Groups() ([]Group, error) {
	users, err := c.Store.Users()
	if err != nil {
		return nil, err
	}
	sessions := map[string]int{} // user id/group
	for _, s := range c.Sessions() {
		if s.Group != "" {
			sessions[strings.ToLower(s.Username+"/"+s.Group)]++
		}
	}
	by := map[string]*Group{}
	for _, u := range users {
		claim, _ := policy.ParseClaim(json.RawMessage(u.VPNClaim))
		for _, g := range policy.GroupNames(policy.Available(claim)) {
			gr := by[strings.ToLower(g)]
			if gr == nil {
				gr = &Group{Name: g}
				by[strings.ToLower(g)] = gr
			}
			m := GroupMember{User: u.Username, Active: u.Status == store.StatusActive, Sessions: sessions[strings.ToLower(u.Username+"/"+g)]}
			p, err := c.ProfileFor(u, g)
			if err != nil {
				m.Error = err.Error()
			}
			gr.Members = append(gr.Members, m)
			// The newest claims of a member with a VPN password win over
			// those of one without.
			at := claimTime(u)
			better := gr.From == "" || m.Active && !gr.activeFrom() || m.Active == gr.activeFrom() && at.After(gr.FromAt)
			if better {
				gr.Profile, gr.Error, gr.From, gr.FromAt = p, m.Error, u.Username, at
			}
		}
	}
	out := make([]Group, 0, len(by))
	for _, g := range by {
		sort.Slice(g.Members, func(i, j int) bool { return strings.ToLower(g.Members[i].User) < strings.ToLower(g.Members[j].User) })
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// activeFrom reports whether the profile comes from a member with a VPN
// password.
func (g *Group) activeFrom() bool {
	for _, m := range g.Members {
		if m.User == g.From {
			return m.Active
		}
	}
	return false
}

// GroupByName finds a group (case ignored).
func (c *Core) GroupByName(name string) (Group, bool, error) {
	gs, err := c.Groups()
	if err != nil {
		return Group{}, false, err
	}
	for _, g := range gs {
		if strings.EqualFold(g.Name, name) {
			return g, true, nil
		}
	}
	return Group{}, false, nil
}
