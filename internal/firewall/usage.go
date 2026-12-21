package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Traffic of every VPN session by interface: which way (which exit) a
// client's traffic leaves and comes back. Two dynamic sets keyed by the
// client's address and the interface, each element with its own counter.
// Elements idle for an hour expire; a session's are removed when it ends.
//
// Uploads are counted in postrouting (what the forward chain accepted),
// downloads where the forward chain accepts replies to the pools. The
// updates are rules of their own: a full set breaks the rule it is in, and
// that must never be the rule that accepts.

// IfaceUsage is a session's traffic through one interface.
type IfaceUsage struct {
	Iface string `json:"iface"`
	Out   uint64 `json:"out"` // bytes from the client, leaving through Iface
	In    uint64 `json:"in"`  // bytes arriving through Iface for the client
}

const usageDecl = `	set usage_out { type ipv4_addr . ifname; size 65536; flags dynamic, timeout; timeout 1h; }
	set usage_in { type ipv4_addr . ifname; size 65536; flags dynamic, timeout; timeout 1h; }
	chain usage {
		type filter hook postrouting priority filter; policy accept;
		ip saddr @pools update @usage_out { ip saddr . oifname counter }
	}
`

// usageInRule counts what arrives for a client (forward chain, before the
// rule accepting replies).
const usageInRule = "ip daddr @pools ct state established,related update @usage_in { ip daddr . iifname counter }"

type usageElem struct {
	ip    netip.Addr
	iface string
	bytes uint64
}

// usageElems lists a usage set.
func (m *Manager) usageElems(set string) ([]usageElem, error) {
	out, err := m.run(context.Background(), "nft", "", "-j", "list", "set", "inet", table, set)
	if err != nil {
		return nil, err
	}
	return parseUsage(out)
}

// parseUsage reads `nft -j list set` of a usage set.
func parseUsage(s string) ([]usageElem, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("usage set: %w", err)
	}
	type val struct {
		Concat []string `json:"concat"`
	}
	var out []usageElem
	for _, it := range doc.Nftables {
		if it.Set == nil {
			continue
		}
		for _, raw := range it.Set.Elem {
			// An element with state is {"elem": {"val": ..., "counter": ...}}.
			var e struct {
				Elem *struct {
					Val     val `json:"val"`
					Counter *struct {
						Bytes uint64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if json.Unmarshal(raw, &e) != nil || e.Elem == nil || len(e.Elem.Val.Concat) != 2 {
				continue
			}
			ip, err := netip.ParseAddr(e.Elem.Val.Concat[0])
			if err != nil {
				continue
			}
			u := usageElem{ip: ip, iface: e.Elem.Val.Concat[1]}
			if e.Elem.Counter != nil {
				u.bytes = e.Elem.Counter.Bytes
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// SessionUsage returns the traffic of a session by interface, busiest first.
func (m *Manager) SessionUsage(ip netip.Addr) ([]IfaceUsage, error) {
	by := map[string]*IfaceUsage{}
	for _, set := range []string{"usage_out", "usage_in"} {
		elems, err := m.usageElems(set)
		if err != nil {
			return nil, err
		}
		for _, e := range elems {
			if e.ip != ip {
				continue
			}
			u := by[e.iface]
			if u == nil {
				u = &IfaceUsage{Iface: e.iface}
				by[e.iface] = u
			}
			if set == "usage_out" {
				u.Out += e.bytes
			} else {
				u.In += e.bytes
			}
		}
	}
	out := make([]IfaceUsage, 0, len(by))
	for _, u := range by {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].In+out[i].Out, out[j].In+out[j].Out; a != b {
			return a > b
		}
		return out[i].Iface < out[j].Iface
	})
	return out, nil
}

// forgetUsage removes a session's counters, so that the next session with
// its address starts from zero. Best effort: elements also expire.
func (m *Manager) forgetUsage(ip netip.Addr) {
	var b strings.Builder
	for _, set := range []string{"usage_out", "usage_in"} {
		elems, err := m.usageElems(set)
		if err != nil {
			continue
		}
		for _, e := range elems {
			if e.ip == ip {
				fmt.Fprintf(&b, "delete element inet %s %s { %s . %q }\n", table, set, ip, e.iface)
			}
		}
	}
	if b.Len() > 0 {
		if _, err := m.run(context.Background(), "nft", b.String(), "-f", "-"); err != nil {
			// An element may have expired meanwhile: not worth a log line.
			return
		}
	}
}
