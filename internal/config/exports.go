package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"vpngw/internal/policy"
)

// Export is one network of TUNNEL_EXPORTS: behind this host, offered to the
// mesh. 0.0.0.0/0 makes the node an internet exit.
type Export struct {
	Prefix netip.Prefix
	// Backup: this node carries the network only while no node offering it
	// without the mark is reachable, for its own clients too.
	Backup bool
	// Transit: the network's hosts also use this node as their gateway into
	// the mesh; Via is their internet exit (nodes, as vpnGateway; empty:
	// this host).
	Transit bool
	Via     []string
}

func (e Export) String() string {
	s := e.Prefix.String()
	if e.Backup {
		s += " backup"
	}
	if e.Transit {
		s += " transit"
		if len(e.Via) > 0 {
			s += " via " + strings.Join(e.Via, ",")
		}
	}
	return s
}

// FormatExports writes exports the way ParseExports reads them.
func FormatExports(es []Export) string {
	s := make([]string, len(es))
	for i, e := range es {
		s[i] = e.String()
	}
	return strings.Join(s, ", ")
}

// ParseExports reads TUNNEL_EXPORTS: IPv4 networks, each followed by its
// marks: "10.4.0.0/16 backup, 10.221.0.0/24 transit via a,b, 0.0.0.0/0".
// Commas, spaces and new lines separate words alike: a network starts an
// entry, the words after it are its marks, the names after via its exit
// nodes. Every transit network has the same exit (the node routes all its
// transit hosts alike).
func ParseExports(s string) ([]Export, error) {
	var out []Export
	seen := map[netip.Prefix]bool{}
	inVia := false
	// closeVia checks the entry whose via ends here.
	closeVia := func() error {
		if inVia && len(out[len(out)-1].Via) == 0 {
			return fmt.Errorf("%s: via without nodes", out[len(out)-1].Prefix)
		}
		inVia = false
		return nil
	}
	for _, w := range SplitList(s) {
		if strings.Contains(w, "/") {
			if err := closeVia(); err != nil {
				return nil, err
			}
			p, err := netip.ParsePrefix(w)
			if err != nil || !p.Addr().Is4() {
				return nil, fmt.Errorf("%q: need IPv4 CIDR notation", w)
			}
			p = p.Masked()
			if seen[p] {
				return nil, fmt.Errorf("%s is listed twice", p)
			}
			seen[p] = true
			out = append(out, Export{Prefix: p})
			continue
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%q: a network first, then its marks", w)
		}
		e := &out[len(out)-1]
		lw := strings.ToLower(w)
		if lw == "backup" || lw == "transit" || lw == "via" {
			if err := closeVia(); err != nil {
				return nil, err
			}
		}
		switch {
		case lw == "backup":
			e.Backup = true
		case lw == "transit":
			e.Transit = true
		case lw == "via":
			if !e.Transit {
				return nil, fmt.Errorf("%s: via is the internet exit of transit hosts: write transit via <nodes>", e.Prefix)
			}
			inVia = true
		case inVia:
			if err := policy.ValidGateway(w); err != nil {
				return nil, fmt.Errorf("%s: %v", e.Prefix, err)
			}
			e.Via = append(e.Via, w)
		default:
			return nil, fmt.Errorf("%s: unknown mark %q (backup, transit, transit via <nodes>)", e.Prefix, w)
		}
	}
	if err := closeVia(); err != nil {
		return nil, err
	}
	var via []string
	first := true
	for _, e := range out {
		if e.Prefix.Bits() == 0 && (e.Backup || e.Transit) {
			return nil, errors.New("0.0.0.0/0 takes no marks: it makes this node an internet exit")
		}
		if !e.Transit {
			continue
		}
		if first {
			via, first = e.Via, false
		} else if !strings.EqualFold(strings.Join(via, ","), strings.Join(e.Via, ",")) {
			return nil, errors.New("every transit network takes the same via: the node routes all its transit hosts alike")
		}
	}
	return out, nil
}

// Exports returns TUNNEL_EXPORTS (validated when set).
func (c *Config) Exports() []Export {
	es, _ := ParseExports(c.Str("TUNNEL_EXPORTS"))
	return es
}

// TransitSources returns the transit networks of TUNNEL_EXPORTS: hosts
// that use this node as their gateway into the mesh.
func (c *Config) TransitSources() []netip.Prefix {
	var out []netip.Prefix
	for _, e := range c.Exports() {
		if e.Transit {
			out = append(out, e.Prefix)
		}
	}
	return out
}

// TransitGateway is the internet exit of the transit hosts: the via of
// their networks ("a,b"); "" = this host.
func (c *Config) TransitGateway() string {
	for _, e := range c.Exports() {
		if e.Transit {
			return strings.Join(e.Via, ",")
		}
	}
	return ""
}
