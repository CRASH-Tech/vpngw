package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vpngw/internal/core"
	"vpngw/internal/policy"
	"vpngw/internal/tunnels"
)

// Groups (Access → Groups): the IdP groups with VPN settings this node
// knows from its users' claims, each with its networks, pool, exit rules,
// members and problems, and for each network the exit and how the group's
// clients are seen there.

type apiGroupBrief struct {
	Name     string    `json:"name"`
	Members  int       `json:"members"`
	Active   int       `json:"active"` // members with a VPN password
	Sessions int       `json:"sessions"`
	Networks int       `json:"networks"`
	Pool     string    `json:"pool,omitempty"` // vpnPool; "" the site's pools
	Gateway  string    `json:"gateway,omitempty"`
	Problems int       `json:"problems"`
	From     string    `json:"from"` // whose claims
	FromAt   time.Time `json:"from_at,omitzero"`
	Error    string    `json:"error,omitempty"`
}

type apiGroupMember struct {
	User     string `json:"user"`
	Active   bool   `json:"active"`
	Error    string `json:"error,omitempty"`
	Sessions int    `json:"sessions"`
}

type apiGroupNetwork struct {
	Network string         `json:"network"`
	Trace   *tunnels.Trace `json:"trace,omitempty"`
	Error   string         `json:"error,omitempty"`
}

type apiGroupDetail struct {
	apiGroupBrief
	Profile    *apiProfile         `json:"profile,omitempty"`
	Rules      []string            `json:"rules"`
	PoolSource []tunnels.Source    `json:"pool_sources"` // the addresses its clients get here
	PoolError  string              `json:"pool_error,omitempty"`
	Members    []apiGroupMember    `json:"members"`
	Live       []LiveSession       `json:"live"`
	Problems   []string            `json:"problems"`
	Routes     []apiGroupNetwork   `json:"routes"`
	RuleIssues map[string][]string `json:"rule_problems"`
}

func (a *Admin) registerGroupsAPI() {
	m := a.Mux
	m.HandleFunc("GET /api/groups", a.api(a.apiGroups))
	m.HandleFunc("GET /api/groups/{name}", a.api(a.apiGroup))
}

// groupProblems are what is wrong with a group here.
func (a *Admin) groupProblems(g core.Group) (problems []string, poolErr string) {
	if g.Error != "" {
		problems = append(problems, "its settings do not work: "+g.Error)
	}
	for _, m := range g.Members {
		if m.Error != "" && m.Error != g.Error {
			problems = append(problems, fmt.Sprintf("%s@%s: %s", m.User, g.Name, m.Error))
		}
	}
	if p := g.Profile; p != nil {
		if cp := p.ClientPool; cp.IsValid() {
			err := a.Core.IPAM.CheckGroup(cp)
			if err == nil && a.Core.PoolConflict != nil {
				err = a.Core.PoolConflict(cp)
			}
			if err != nil {
				poolErr = err.Error()
				problems = append(problems, "its pool "+cp.String()+" cannot be used: "+poolErr+" (its members are refused)")
			}
		}
		if t := a.Hooks.Tunnels; t != nil {
			for _, x := range t.Planner().RuleProblems(p.Exits) {
				problems = append(problems, "exit rules: "+x)
			}
		}
	}
	return problems, poolErr
}

func (a *Admin) groupBrief(g core.Group) apiGroupBrief {
	b := apiGroupBrief{Name: g.Name, Members: len(g.Members), From: g.From, FromAt: g.FromAt, Error: g.Error}
	for _, m := range g.Members {
		if m.Active {
			b.Active++
		}
		b.Sessions += m.Sessions
	}
	if p := g.Profile; p != nil {
		b.Networks, b.Gateway = len(p.Networks()), p.Gateway
		if p.ClientPool.IsValid() {
			b.Pool = p.ClientPool.String()
		}
	}
	ps, _ := a.groupProblems(g)
	b.Problems = len(ps)
	return b
}

func (a *Admin) apiGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := a.Core.Groups()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]apiGroupBrief, 0, len(gs))
	for _, g := range gs {
		out = append(out, a.groupBrief(g))
	}
	writeJSON(w, out)
}

// maxGroupRoutes bounds the networks traced on a group page.
const maxGroupRoutes = 24

func (a *Admin) apiGroup(w http.ResponseWriter, r *http.Request) {
	g, ok, err := a.Core.GroupByName(r.PathValue("name"))
	switch {
	case err != nil:
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	case !ok:
		apiError(w, http.StatusNotFound, "no user of this node has the group "+r.PathValue("name")+" in their claims")
		return
	}
	out := apiGroupDetail{apiGroupBrief: a.groupBrief(g), Rules: []string{}, PoolSource: []tunnels.Source{}, Members: []apiGroupMember{},
		Live: []LiveSession{}, Routes: []apiGroupNetwork{}, RuleIssues: map[string][]string{}}
	out.Problems, out.PoolError = a.groupProblems(g)
	if out.Problems == nil {
		out.Problems = []string{}
	}
	for _, m := range g.Members {
		out.Members = append(out.Members, apiGroupMember{m.User, m.Active, m.Error, m.Sessions})
	}
	for _, s := range a.Core.Sessions() {
		if strings.EqualFold(s.Group, g.Name) {
			out.Live = append(out.Live, liveSession(s))
		}
	}
	p := g.Profile
	if p == nil {
		writeJSON(w, out)
		return
	}
	out.Profile = profileView(p)
	out.PoolSource = tunnels.PoolSources(a.Cfg, p.ClientPool)
	for _, x := range p.Exits {
		out.Rules = append(out.Rules, x.String())
		if t := a.Hooks.Tunnels; t != nil {
			if ps := t.Planner().RuleProblems([]policy.Rule{x}); len(ps) > 0 {
				out.RuleIssues[x.String()] = ps
			}
		}
	}
	if t := a.Hooks.Tunnels; t != nil {
		nets := p.Networks()
		if len(nets) > maxGroupRoutes {
			nets = nets[:maxGroupRoutes]
		}
		out.Routes = make([]apiGroupNetwork, len(nets))
		var wg sync.WaitGroup
		for i, n := range nets {
			out.Routes[i].Network = n.String()
			wg.Add(1)
			go func(i int, n netip.Prefix) {
				defer wg.Done()
				dst := n.Masked().Addr().Next()
				if n.Bits() == 0 {
					dst = netip.MustParseAddr("1.1.1.1")
				}
				tr, err := t.Trace(r.Context(), "", tunnels.TraceQuery{Dst: dst.String(), Login: "@" + g.Name})
				if err != nil {
					out.Routes[i].Error = err.Error()
					return
				}
				tr.Steps = nil
				out.Routes[i].Trace = &tr
			}(i, n)
		}
		wg.Wait()
	}
	writeJSON(w, out)
}
