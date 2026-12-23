package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Limits of a user's rules, all lists together.
const (
	MaxRuleNetworks = 100
	MaxRuleDomains  = 500
)

// Rules are a user's own choices of what goes through the VPN (portal).
// An entry is an IPv4 network ("192.168.1.0/24", an address is a /32), a
// domain with its subdomains ("google.com" = "*.google.com"; "*.com" for a
// top-level domain) or "*": every name.
type Rules struct {
	// Logins: the rules of each login. An entry without "!" means "only
	// this through the VPN" (the login becomes a whitelist), "!entry"
	// keeps it outside.
	Logins []LoginRules `json:"logins,omitempty"`
	// Exclude: rules saved before each login kept its own; Fold moves
	// them into the logins.
	Exclude []Exclusion `json:"exclude,omitempty"`
}

// Exclusion is an entry of the old list for every login.
type Exclusion struct {
	Entry  string `json:"entry"`
	OwnDNS bool   `json:"own_dns,omitempty"`
}

// LoginRules are the rules of one login: Group is its group, "" for the
// plain login. OwnDNS: the client's own resolvers stay usable on a login
// with the internet (no block-outside-dns, no IncludeAllNetworks); the
// portal shows it as "Use VPN DNS" off.
type LoginRules struct {
	Group   string   `json:"group"`
	Entries []string `json:"entries"`
	OwnDNS  bool     `json:"own_dns,omitempty"`
}

// Fold moves the old list for every login into the logins of groups
// ("" the plain login): each gets its entries with "!" and OwnDNS when one
// of them had it.
func (r Rules) Fold(groups []string) Rules {
	if len(r.Exclude) == 0 {
		return r
	}
	out := Rules{}
	for _, l := range r.Logins {
		out.Logins = append(out.Logins, LoginRules{Group: l.Group, Entries: slices.Clone(l.Entries), OwnDNS: l.OwnDNS})
	}
	own := false
	for _, x := range r.Exclude {
		own = own || x.OwnDNS
	}
	for _, g := range groups {
		i := slices.IndexFunc(out.Logins, func(l LoginRules) bool { return strings.EqualFold(l.Group, g) })
		if i < 0 {
			out.Logins = append(out.Logins, LoginRules{Group: g})
			i = len(out.Logins) - 1
		}
		for _, x := range r.Exclude {
			out.Logins[i].Entries = append(out.Logins[i].Entries, "!"+strings.TrimPrefix(strings.TrimSpace(x.Entry), "!"))
		}
		out.Logins[i].OwnDNS = out.Logins[i].OwnDNS || own
	}
	return out
}

// Note is a problem of a user's rules. Error: the rules cannot be saved
// so. Group names the login it is about ("" the plain one, or none).
type Note struct {
	Error bool   `json:"error,omitempty"`
	Group string `json:"group,omitempty"`
	Entry string `json:"entry,omitempty"`
	Text  string `json:"text"`
}

// HasErrors reports whether one of notes is an error.
func HasErrors(notes []Note) bool {
	for _, n := range notes {
		if n.Error {
			return true
		}
	}
	return false
}

// IsZero reports whether the rules are empty.
func (r Rules) IsZero() bool { return len(r.Exclude) == 0 && len(r.Logins) == 0 }

// Login returns the rules of the login with group g.
func (r Rules) Login(g string) LoginRules {
	for _, l := range r.Logins {
		if strings.EqualFold(l.Group, g) {
			return l
		}
	}
	return LoginRules{Group: g}
}

// ruleEntry is a parsed entry: a network or a normalized domain.
type ruleEntry struct {
	not  bool
	net  netip.Prefix
	name string // without "!"
}

func (e ruleEntry) String() string {
	s := e.name
	if e.net.IsValid() {
		s = e.net.String()
	} else if s != "*" && !strings.Contains(s, ".") {
		s = "*." + s // a top-level domain, as parseEntry reads it again
	}
	if e.not {
		s = "!" + s
	}
	return s
}

// parseEntry reads a network or a domain, "!" first to exclude it.
func parseEntry(s string) (ruleEntry, error) {
	t := strings.TrimSpace(s)
	not := strings.HasPrefix(t, "!")
	t = strings.TrimSpace(strings.TrimPrefix(t, "!"))
	if t == "" {
		return ruleEntry{}, fmt.Errorf("an empty entry")
	}
	if t == "*" {
		if not {
			return ruleEntry{}, fmt.Errorf("!*: list what goes through the VPN instead")
		}
		return ruleEntry{name: "*"}, nil
	}
	if p, err := parsePrefix(t); err == nil {
		if !p.Addr().Is4() {
			return ruleEntry{}, fmt.Errorf("%s: IPv6 is not supported", t)
		}
		if p.Bits() == 0 {
			return ruleEntry{}, fmt.Errorf("%s: name smaller networks", t)
		}
		return ruleEntry{not: not, net: p}, nil
	}
	if strings.ContainsAny(t, "/:") || strings.Trim(t, "0123456789.") == "" {
		return ruleEntry{}, fmt.Errorf("%s is not a network", t)
	}
	n, err := NormalizeDomain(t)
	if err != nil {
		return ruleEntry{}, fmt.Errorf("%s is neither a network nor a domain", t)
	}
	return ruleEntry{not: not, name: n}, nil
}

// Normalize checks rules as a user saves them: entries in their canonical
// form, each once, empty logins dropped. Notes are errors: invalid
// entries, the limits. Call Fold first: the old list is dropped here.
func (r Rules) Normalize() (Rules, []Note) {
	var out Rules
	var notes []Note
	nets, names := 0, 0
	count := func(e ruleEntry) {
		if e.net.IsValid() {
			nets++
		} else {
			names++
		}
	}
	groups := map[string]bool{}
	for _, l := range r.Logins {
		g := strings.TrimSpace(l.Group)
		if groups[strings.ToLower(g)] {
			notes = append(notes, Note{Error: true, Group: g, Text: "the login is listed twice"})
			continue
		}
		groups[strings.ToLower(g)] = true
		lr := LoginRules{Group: g, OwnDNS: l.OwnDNS}
		seen := map[string]bool{}
		for _, s := range l.Entries {
			e, err := parseEntry(s)
			if err != nil {
				notes = append(notes, Note{Error: true, Group: g, Entry: s, Text: err.Error()})
				continue
			}
			k := e.String()
			if seen[k] {
				continue
			}
			seen[k] = true
			count(e)
			lr.Entries = append(lr.Entries, k)
		}
		if len(lr.Entries) > 0 || lr.OwnDNS {
			out.Logins = append(out.Logins, lr)
		}
	}
	sort.SliceStable(out.Logins, func(i, j int) bool { return out.Logins[i].Group < out.Logins[j].Group })
	if nets > MaxRuleNetworks {
		notes = append(notes, Note{Error: true, Text: fmt.Sprintf("%d networks: at most %d", nets, MaxRuleNetworks)})
	}
	if names > MaxRuleDomains {
		notes = append(notes, Note{Error: true, Text: fmt.Sprintf("%d domains: at most %d", names, MaxRuleDomains)})
	}
	return out, notes
}

// CheckReserved reports entries that exclude one of reserved (the VPN
// pools, the domain pool, the mesh's nodes, the gateway's own addresses):
// the VPN would stop working.
func (r Rules) CheckReserved(reserved []netip.Prefix) []Note {
	var notes []Note
	check := func(s string, n Note) {
		e, err := parseEntry(s)
		if err != nil || !e.not || !e.net.IsValid() {
			return
		}
		if hit := Intersect([]netip.Prefix{e.net}, reserved); len(hit) > 0 {
			n.Error, n.Entry = true, s
			n.Text = fmt.Sprintf("%s takes in %s, which the VPN itself needs", e.net, hit[0])
			notes = append(notes, n)
		}
	}
	for _, l := range r.Logins {
		for _, s := range l.Entries {
			check(s, Note{Group: l.Group})
		}
	}
	return notes
}

// WithRules narrows the profile of a login to the login's rules. Among
// its entries the most specific one decides. Entries without "!" make the login a whitelist:
// only those networks and names, within what the group gives. The
// profile never gets more than the group gives. Notes tell what the rules
// do not do as written, errors among them (a network the group does not
// give) included.
//
// Call it before WithDomainProxy and WithFullTunnelDNS.
func (p *Profile) WithRules(r Rules) (*Profile, []Note) {
	var entries []ruleEntry
	lr := r.Login(p.Group)
	for _, s := range lr.Entries {
		if e, err := parseEntry(s); err == nil {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 && !lr.OwnDNS {
		return p, nil
	}
	if len(entries) == 0 {
		if p.Internet && !p.OwnDNS {
			p.OwnDNS = true
			p.ID = p.hash()
		}
		return p, nil
	}
	var notes []Note
	note := func(i int, n Note) {
		n.Group, n.Entry = p.Group, entries[i].String()
		notes = append(notes, n)
	}
	only := false
	var rules []netRule
	var names, excluded []string
	var excl []netip.Prefix
	for _, e := range entries {
		only = only || !e.not
		switch {
		case e.net.IsValid():
			rules = append(rules, netRule{e.net, e.not})
			if e.not {
				excl = append(excl, e.net)
			}
		case e.not:
			excluded = append(excluded, "!"+e.name)
		default:
			names = append(names, e.name)
		}
	}
	reach := p.Networks()
	if !only {
		rules = append(rules, netRule{netip.MustParsePrefix("0.0.0.0/0"), false})
	}
	allow := Intersect(reach, paint(rules))
	posNets := Intersect(rules2prefixes(rules, false), reach)
	posNames := NewDomainSet(names)
	posNames.all = slicesContains(names, "*")
	for i, e := range entries {
		switch {
		case only && e.not && (e.net.IsValid() && !Overlaps(posNets, []netip.Prefix{e.net}) || !e.net.IsValid() && !posNames.Match(e.name)):
			note(i, Note{Text: "has no effect: the login sends only what is listed"})
		case !e.net.IsValid():
		case !e.not:
			got := Intersect(reach, []netip.Prefix{e.net})
			if len(got) == 0 {
				note(i, Note{Error: true, Text: fmt.Sprintf("%s: the login does not give it", e.net)})
			} else if got[0] != e.net {
				note(i, Note{Text: fmt.Sprintf("of %s the login gives only %s", e.net, prefixList(got))})
			}
		case !p.Internet && Overlaps(reach, []netip.Prefix{e.net}):
			note(i, Note{Text: fmt.Sprintf("%s of this login's networks become unreachable", prefixList(Intersect(reach, []netip.Prefix{e.net})))})
		}
	}
	p.Reach = reach
	p.Only = only
	p.Names = uniqDomains(append(names, excluded...))
	p.Keep = Subtract(excl, allow)
	p.OwnDNS = lr.OwnDNS && p.Internet && !only
	p.Allow = allow
	p.FullTunnel = len(allow) == 1 && allow[0].Bits() == 0
	if only {
		// Only what the user listed: the client keeps its own DNS unless
		// listed names need the gateway's (WithDomainProxy).
		// The group's DNS servers then resolve those names on the gateway.
		if len(p.Domains) == 0 {
			p.Upstream = nil
			if len(names) > 0 {
				p.Upstream = p.DNS
			}
		}
		p.Internet = false
		p.DNS, p.Domain = nil, ""
	}
	if len(p.Allow) == 0 && !p.Proxied() {
		notes = append(notes, Note{Error: true, Group: p.Group, Text: "with these rules the login reaches nothing"})
	}
	p.ID = p.hash()
	return p, notes
}

func rules2prefixes(rules []netRule, not bool) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range rules {
		if r.Not == not {
			out = append(out, r.Prefix)
		}
	}
	return out
}

func slicesContains(ss []string, x string) bool {
	for _, s := range ss {
		if s == x {
			return true
		}
	}
	return false
}

func prefixList(ps []netip.Prefix) string {
	s := make([]string, 0, 3)
	for i, p := range ps {
		if i == 3 {
			s = append(s, fmt.Sprintf("and %d more", len(ps)-3))
			break
		}
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// Proxied reports whether the login's clients use the gateway's DNS
// server for names it sends through the gateway: the group's vpnDomains,
// or names the user listed to go through the VPN.
func (p *Profile) Proxied() bool {
	if len(p.Domains) > 0 {
		return true
	}
	if !p.Only {
		return false
	}
	for _, n := range p.Names {
		if !strings.HasPrefix(n, "!") {
			return true
		}
	}
	return false
}

// UsesVPNDNS reports whether the login's clients are given the VPN's DNS
// servers (the portal's and the panel's "VPN DNS").
func (p *Profile) UsesVPNDNS() bool {
	return (p.Proxied() || p.ExcludesNames() || len(p.DNS) > 0) && !p.OwnDNS
}

// ExcludesNames reports whether the login has the internet and its user
// excluded names ("!name" without an entry lacking "!"): their traffic
// leaves from the node the client is connected to.
func (p *Profile) ExcludesNames() bool {
	if !p.Internet || p.Only {
		return false
	}
	for _, n := range p.Names {
		if strings.HasPrefix(n, "!") {
			return true
		}
	}
	return false
}

// NameRules decide which names the gateway's DNS server answers with
// addresses of its domain pool, and which go around the internet exit.
type NameRules struct {
	group *DomainSet // nil: the user's names decide alone
	user  *DomainSet
	reach []netip.Prefix
	only  bool // the user listed what goes through the VPN
	// bypass: an internet login: names the user excluded leave from this
	// node (Bypass).
	bypass bool
}

// NameRules compiles the profile's name decisions (build it once per
// profile).
func (p *Profile) NameRules() *NameRules {
	nr := &NameRules{reach: p.Reach, only: p.Only, bypass: p.ExcludesNames()}
	if len(p.Domains) > 0 {
		nr.group = NewDomainSet(p.Domains)
	}
	if len(p.Names) > 0 || p.Only {
		// "*" is every name: the most specific "!name" still wins.
		nr.user = NewDomainSet(p.Names)
		nr.user.all = !p.Only || slicesContains(p.Names, "*")
		delete(nr.user.inc, "*")
	}
	return nr
}

// Proxy reports whether name goes through the gateway: one of the group's
// vpnDomains, or with no such list one the user listed, and the user's
// rules do not exclude it. Exclusions alone proxy nothing.
func (nr *NameRules) Proxy(name string) bool {
	switch {
	case nr.group != nil && !nr.group.Match(name):
		return false
	case nr.user == nil:
		return nr.group != nil
	case nr.group == nil && !nr.only:
		return false
	}
	return nr.user.Match(name)
}

// Bypass reports whether name is one the user of an internet login
// excluded: the client gets its real address, and its traffic goes to the
// internet from the node the client is connected to, not through the
// login's exit.
func (nr *NameRules) Bypass(name string) bool {
	return nr.bypass && nr.user != nil && !nr.user.Match(name)
}

// Through reports whether a name the user listed (Proxy) may go through
// the VPN to its real address: the group's vpnDomains go wherever they
// resolve; a name the user listed only inside the login's networks.
// Otherwise the client gets the real address and reaches it on its own.
func (nr *NameRules) Through(real netip.Addr) bool {
	return nr.group != nil || Contains(nr.reach, real)
}
