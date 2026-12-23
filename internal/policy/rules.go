package policy

import (
	"fmt"
	"net/netip"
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
	// Exclude: not through the VPN, on every login.
	Exclude []Exclusion `json:"exclude,omitempty"`
	// Logins: the rules of single logins. An entry without "!" means "only
	// this through the VPN" (the login becomes a whitelist), "!entry"
	// excludes.
	Logins []LoginRules `json:"logins,omitempty"`
}

// Exclusion is an entry of Rules.Exclude.
type Exclusion struct {
	Entry string `json:"entry"`
	// OwnDNS: a network whose names its own DNS resolves (another VPN):
	// the client's other resolvers stay usable.
	OwnDNS bool `json:"own_dns,omitempty"`
}

// LoginRules are the rules of one login: Group is its group, "" for the
// plain login.
type LoginRules struct {
	Group   string   `json:"group"`
	Entries []string `json:"entries"`
}

// Note is a problem of a user's rules. Error: the rules cannot be saved
// so. All: the entry is in the list for every login. Group names the
// login it is about ("" the plain one, or none).
type Note struct {
	Error bool   `json:"error,omitempty"`
	All   bool   `json:"all,omitempty"`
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

// Login returns the entries of the login with group g.
func (r Rules) Login(g string) []string {
	for _, l := range r.Logins {
		if strings.EqualFold(l.Group, g) {
			return l.Entries
		}
	}
	return nil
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
// form, each once, empty lists dropped. Notes are errors: invalid entries,
// "only through the VPN" in the list for every login, the limits.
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
	seen := map[string]bool{}
	for _, x := range r.Exclude {
		e, err := parseEntry(x.Entry)
		if err != nil {
			notes = append(notes, Note{Error: true, All: true, Entry: x.Entry, Text: err.Error()})
			continue
		}
		if e.name == "*" {
			notes = append(notes, Note{Error: true, All: true, Entry: x.Entry, Text: "*: every name goes through the VPN or none; it belongs in a login's list"})
			continue
		}
		e.not = false
		k := e.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		count(e)
		out.Exclude = append(out.Exclude, Exclusion{Entry: k, OwnDNS: x.OwnDNS && e.net.IsValid()})
	}
	groups := map[string]bool{}
	for _, l := range r.Logins {
		g := strings.TrimSpace(l.Group)
		if groups[strings.ToLower(g)] {
			notes = append(notes, Note{Error: true, Group: g, Text: "the login is listed twice"})
			continue
		}
		groups[strings.ToLower(g)] = true
		lr := LoginRules{Group: g}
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
		if len(lr.Entries) > 0 {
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
			if n.All {
				n.Entry = e.net.String()
			}
			n.Text = fmt.Sprintf("%s takes in %s, which the VPN itself needs", e.net, hit[0])
			notes = append(notes, n)
		}
	}
	for _, x := range r.Exclude {
		check("!"+x.Entry, Note{All: true})
	}
	for _, l := range r.Logins {
		for _, s := range l.Entries {
			check(s, Note{Group: l.Group})
		}
	}
	return notes
}

// WithRules narrows the profile of a login to a user's rules: the
// login's entries and the exclusions for every login. Among them the most
// specific entry decides. Entries without "!" make the login a whitelist:
// only those networks and names, within what the group gives. The
// profile never gets more than the group gives. Notes tell what the rules
// do not do as written; errors among them are for the login's own entries
// (a network the group does not give).
//
// Call it before WithDomainProxy and WithFullTunnelDNS.
func (p *Profile) WithRules(r Rules) (*Profile, []Note) {
	var entries []ruleEntry
	own := false
	for _, x := range r.Exclude {
		if e, err := parseEntry(x.Entry); err == nil {
			e.not = true
			entries = append(entries, e)
			own = own || x.OwnDNS && e.net.IsValid()
		}
	}
	nAll := len(entries)
	for _, s := range r.Login(p.Group) {
		if e, err := parseEntry(s); err == nil {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		return p, nil
	}
	var notes []Note
	note := func(i int, n Note) {
		n.Group = p.Group
		if i < nAll {
			n.All = true
			n.Entry = entries[i].String()[1:]
		} else {
			n.Entry = entries[i].String()
		}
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
		case only && e.not && i >= nAll && (e.net.IsValid() && !Overlaps(posNets, []netip.Prefix{e.net}) || !e.net.IsValid() && !posNames.Match(e.name)):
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
	p.OwnDNS = own && p.Internet && !only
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
