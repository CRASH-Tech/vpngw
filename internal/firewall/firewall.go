// Package firewall enforces route profiles with nftables and steers
// traffic of profiles with a vpnGateway through policy routing.
//
// Everything lives in the table "inet vpngw"; other host rules are not
// touched (except optional ACCEPT rules in Docker's DOCKER-USER chain, which
// otherwise drops forwarded traffic). Every change is one nft transaction.
package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	table    = "vpngw"
	markBase = 0x76670000 // "vg"
	// bypassMark is the conntrack mark of a client's connections to an
	// address of a name the user excluded (set bypass): they leave by the
	// host's routes for their whole life, not through the login's exit.
	bypassMark = 0x76690000
)

// Options configure the firewall.
type Options struct {
	Pools          []netip.Prefix
	ClientToClient bool
	DryRun         bool // print scripts instead of running nft/ip (tests)
	// Planner returns a planner for the current state of the mesh: where
	// each client's traffic to each network leaves. nil: the host's routes.
	Planner func() Planner
	// TransitSources returns source networks whose forwarded traffic is
	// routed like a client's (hosts using this node as their gateway).
	TransitSources func() []netip.Prefix
	// LocalNetworks returns this site's own networks.
	LocalNetworks func() []netip.Prefix
	// HostNetworks returns the networks whose traffic always uses the
	// host's routes, even when a gateway is set for the rest: the own ones
	// but those another node carries first (marked backup here), which the
	// planner decides. nil: LocalNetworks.
	HostNetworks func() []netip.Prefix
	// TransitGateway returns the internet exits of TransitSources (a
	// vpnGateway value, for the planner).
	TransitGateway func() string
	// Allowances returns what each tunnel interface may reach through this
	// node (masqueraded); other new connections from tunnels are dropped.
	Allowances func() []Allowance
	// RoutedSources returns the sources that reach this site's own
	// networks (LocalNetworks) with their own addresses (ROUTED_SOURCES):
	// neither VPN clients nor traffic from tunnels are translated for them.
	RoutedSources func() []netip.Prefix
	// SourceRoutes returns where routed sources of other nodes are routed
	// (the main table, into their tunnel interface).
	SourceRoutes func() []Allowance
	// DomainPool holds the addresses the domain proxy's DNS gives out;
	// connections to them are translated to the real addresses (MapDomain).
	// DNSServer (in the pool) port 53 goes to the local DNSPort.
	DomainPool netip.Prefix
	DNSServer  netip.Addr
	DNSPort    int
	// TransitDomainsGateway returns the internet exits for TransitSources'
	// connections to domain pool addresses; nil: TransitGateway.
	TransitDomainsGateway func() string
}

// Allowance lets traffic arriving on a tunnel interface reach a network.
type Allowance struct {
	Dev    string
	Prefix netip.Prefix
}

type profileState struct {
	allow []netip.Prefix
}

// sessState is a VPN session in the firewall.
type sessState struct {
	profile string
	gateway string // its vpnGateway
	set     string // its route set ("" = the host's routes)
	moved   bool   // had a set assigned before
}

// Manager owns the vpngw table.
type Manager struct {
	mu         sync.Mutex
	opt        Options
	profiles   map[string]*profileState
	sessions   map[netip.Addr]*sessState
	sets       map[string]*routeSet    // route sets by key
	hostSet    *routeSet               // routed hosts' (nil: the host's routes)
	domSet     *routeSet               // their domain proxy connections (nil: hostSet)
	moves      uint64                  // clients moved to another exit
	srcRoutes  map[netip.Prefix]string // routed sources of other nodes → interface (main table)
	replies    map[string]int          // tunnel interface → reply table index
	transitSig string                  // transit sources applied to DOCKER-USER
	// transitApplied is the transit part of the last sync transaction
	// (transit_mark and the sets of transitScript) the kernel took.
	transitApplied string
	domainNAT      map[netip.Addr]netip.Addr               // domain pool address → real address
	grants         map[netip.Addr]map[netip.Addr]bool      // client → pool addresses it was given
	bypass         map[netip.Addr]map[netip.Addr]time.Time // client → addresses that bypass its exit, until
	run            func(ctx context.Context, name string, stdin string, args ...string) (string, error)
	Log            []string // executed scripts in DryRun mode
}

// New creates a manager; call Init before use.
func New(opt Options) *Manager {
	m := &Manager{opt: opt, profiles: map[string]*profileState{}, sessions: map[netip.Addr]*sessState{}, sets: map[string]*routeSet{}, replies: map[string]int{}}
	m.run = m.exec
	return m
}

func (m *Manager) exec(ctx context.Context, name, stdin string, args ...string) (string, error) {
	if m.opt.DryRun {
		m.Log = append(m.Log, name+" "+strings.Join(args, " ")+"\n"+stdin)
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func (m *Manager) nft(script string) error {
	_, err := m.run(context.Background(), "nft", script, "-f", "-")
	if err != nil {
		slog.Error("nft transaction failed", "err", err, "script", script)
	}
	return err
}

func setElems(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func chainName(id string) string { return "p_" + strings.TrimPrefix(id, "rp-") }
func allowSet(id string) string  { return "a_" + strings.TrimPrefix(id, "rp-") }

// Init (re)creates the table atomically and enables forwarding.
func (m *Manager) Init() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.opt.DryRun {
		if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err != nil || strings.TrimSpace(string(b)) != "1" {
			if _, err := m.run(context.Background(), "sysctl", "", "-q", "-w", "net.ipv4.ip_forward=1"); err != nil {
				slog.Error("IPv4 forwarding is disabled and cannot be enabled from the container; set net.ipv4.ip_forward=1 on the host", "err", err)
			}
		}
	}
	m.profiles = map[string]*profileState{}
	m.sessions = map[netip.Addr]*sessState{}
	m.hostSet, m.domSet = nil, nil
	m.domainNAT = map[netip.Addr]netip.Addr{}
	m.grants = map[netip.Addr]map[netip.Addr]bool{}
	m.bypass = map[netip.Addr]map[netip.Addr]time.Time{}
	m.transitSig = "-"
	m.transitApplied = ""
	if err := m.nft(m.baseScript()); err != nil {
		return err
	}
	m.cleanupRules()
	if err := m.ensureRule(ruleMain, "fwmark", fmt.Sprintf("0x%x/0x%x", markBase, markMask), "lookup", "main", "suppress_prefixlength", "0"); err != nil {
		slog.Error("routing rule", "err", err)
	}
	m.sync()
	if !m.opt.DryRun {
		m.dockerCompat()
	}
	return nil
}

// forwardRules filter forwarded traffic: VPN clients see only their
// profile, and new connections arriving from a tunnel may only reach what
// that site is allowed.
func (m *Manager) forwardRules() []string {
	c2c := "ip saddr @pools ip daddr @pools counter name c2c_dropped drop"
	if m.opt.ClientToClient {
		c2c = "ip saddr @pools ip daddr @pools accept"
	}
	return []string{
		`iifname "gp-*" ct state new iifname . ip daddr != @site_allow counter name tunnel_in_dropped drop`,
		// Domain pool addresses without a translation (unknown or expired).
		"ip daddr @domain_pool counter name domain_unmapped drop",
		c2c,
		usageInRule,
		"ip daddr @pools ct state established,related accept",
		"ip daddr @pools counter name inbound_dropped drop",
		// Domain proxy: only pool addresses the client was given (MapDomain,
		// GrantDomain), translated to their real address.
		"ip saddr @pools ct status dnat ip saddr . ct original ip daddr @domain_grant counter accept",
		"ip saddr @pools ip saddr vmap @sess",
		"ip saddr @pools counter name dropped drop",
	}
}

// steerRules mark packets for policy routing (rules 150xx).
func (m *Manager) steerRules() []string {
	mark := fmt.Sprintf("0x%x", markBase)
	return []string{
		"ip saddr @pools meta mark set ip saddr map @sessmark",
		// Hosts routed through this node: their route set, and that of
		// their domain proxy connections (the domains' exit,
		// TUNNEL_TRANSIT_DOMAINS_GATEWAY, if it has one of its own).
		"ip saddr @transit_src jump transit_mark",
		// This site's own networks use the host's routes, also when the
		// internet or another network goes through another node (those
		// marked backup go by the client's route set).
		fmt.Sprintf("meta mark and 0x%x == 0x%x ip daddr @host_nets meta mark set %s", markMask, markBase, mark),
		// Names the user of an internet login excluded: the connection
		// leaves from here, by the host's routes (Bypass).
		fmt.Sprintf("ip saddr @pools ct state new ip saddr . ip daddr @bypass ct mark set 0x%x", bypassMark),
		fmt.Sprintf("ip saddr @pools ct mark 0x%x counter name bypassed meta mark set %s", bypassMark, mark),
		// Connections a site opens through us: replies go back into its
		// tunnel (rules 15500+i), whatever its source address.
		`iifname "gp-*" ct state new ct mark set iifname map @tunmark`,
		fmt.Sprintf("ct direction reply ct mark and 0x%x == 0x%x meta mark set ct mark", markMask, replyMark),
	}
}

// dnatRules send the domain proxy's DNS server to the local resolver and
// translate domain pool addresses to the real ones.
func (m *Manager) dnatRules() []string {
	if !m.opt.DomainPool.IsValid() || m.opt.DNSPort == 0 {
		return nil
	}
	var out []string
	for _, src := range []string{"@pools", "@transit_src"} {
		out = append(out,
			fmt.Sprintf("ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 redirect to :%d", src, m.opt.DNSServer, m.opt.DNSPort),
			fmt.Sprintf("ip saddr %s ip daddr @domain_pool dnat ip to ip daddr map @domain_nat", src))
	}
	return out
}

// inputRules filter what reaches this host itself. VPN clients reach its
// addresses only as their profile allows (plus ping, DNS and the domain
// proxy's resolver): a route a client adds by hand to one of the host's
// addresses must not open the host's services. Sites through the tunnels
// likewise reach only what they are allowed (site_allow), and ping.
func (m *Manager) inputRules() []string {
	var out []string
	if m.opt.DNSPort != 0 {
		out = append(out,
			fmt.Sprintf("meta l4proto { tcp, udp } th dport %d ct status dnat ip saddr @pools accept", m.opt.DNSPort),
			fmt.Sprintf("meta l4proto { tcp, udp } th dport %d ct status dnat ip saddr @transit_src accept", m.opt.DNSPort),
			fmt.Sprintf("meta l4proto { tcp, udp } th dport %d drop", m.opt.DNSPort))
	}
	return append(out,
		"ip saddr @pools ct state established,related accept",
		"ip saddr @pools icmp type echo-request accept",
		"ip saddr @pools meta l4proto { tcp, udp } th dport 53 accept",
		"ip saddr @pools ip saddr vmap @sess",
		"ip saddr @pools counter name local_dropped drop",
		`iifname "gp-*" ct state new meta l4proto != icmp iifname . ip daddr != @site_allow counter name tunnel_in_dropped drop`,
	)
}

// postroutingRules translate what leaves this host: VPN clients towards
// anything but other clients and the tunnels (the mesh node translates
// those itself, unless the other node takes them as they are), and what
// sites reach through this node. Routed sources (ROUTED_SOURCES) keep
// their addresses towards this site's own networks; the internet is always
// translated.
func (m *Manager) postroutingRules() []string {
	return []string{
		`ip saddr @routed_src ip daddr @local_nets oifname != "gp-*" counter name routed_kept accept`,
		`ip saddr @pools ip daddr != @pools oifname != "gp-*" counter masquerade`,
		`iifname "gp-*" oifname != "gp-*" iifname . ip daddr @site_allow counter masquerade`,
	}
}

// ClientMSS caps the TCP segments of VPN clients' connections, both ways
// (the MSS of their SYNs): packets of at most 1280 bytes inside the tunnel.
// ESP, DTLS or OpenVPN around them, a load balancer's overlay or a home
// tunnel on the way can leave less than the clients' interface MTU, and
// path-MTU discovery does not work there (ICMP is lost): a larger segment
// is lost, and the connection stalls on the first big write.
const ClientMSS = 1240

// clampRules lower the MSS of clients' SYNs and of the SYN-ACKs to them
// (forwarded, and the host's own services through the output hook).
func clampRules() []string {
	set := fmt.Sprintf("tcp option maxseg size > %[1]d tcp option maxseg size set %[1]d", ClientMSS)
	return []string{
		"ip saddr @pools tcp flags & (syn|rst) == syn " + set,
		"ip daddr @pools tcp flags & (syn|rst) == syn " + set,
	}
}

func chainBody(rules []string) string {
	return "\t\t" + strings.Join(rules, "\n\t\t")
}

func (m *Manager) baseScript() string {
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	counter dropped { }
	counter c2c_dropped { }
	counter inbound_dropped { }
	counter tunnel_in_dropped { }
	counter domain_unmapped { }
	counter local_dropped { }
	counter routed_kept { }
	counter bypassed { }
	set pools { type ipv4_addr; flags interval; elements = { %[2]s } }
	set domain_pool { type ipv4_addr; flags interval;%[6]s }
	map domain_nat { type ipv4_addr : ipv4_addr; }
	set domain_grant { type ipv4_addr . ipv4_addr; }
	set bypass { type ipv4_addr . ipv4_addr; flags timeout; }
	map sess { type ipv4_addr : verdict; }
	map sessmark { type ipv4_addr : mark; }
	set transit_src { type ipv4_addr; flags interval; auto-merge; }
	set site_allow { type ifname . ipv4_addr; flags interval; }
	map tunmark { type ifname : mark; }
	set local_nets { type ipv4_addr; flags interval; auto-merge; }
	set host_nets { type ipv4_addr; flags interval; auto-merge; }
	set routed_src { type ipv4_addr; flags interval; auto-merge; }
%[9]s	chain forward {
		type filter hook forward priority filter - 10; policy accept;
%[3]s
	}
	chain clamp {
		type filter hook forward priority mangle; policy accept;
%[10]s
	}
	chain clamp_out {
		type route hook output priority mangle; policy accept;
%[10]s
	}
	chain transit_mark {
	}
	chain steer {
		type filter hook prerouting priority mangle; policy accept;
%[4]s
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
%[5]s
	}
	chain domain_dnat {
		type nat hook prerouting priority dstnat; policy accept;
%[7]s
	}
	chain local_in {
		type filter hook input priority filter - 10; policy accept;
%[8]s
	}
}
`, table, setElems(m.opt.Pools), chainBody(m.forwardRules()), chainBody(m.steerRules()), chainBody(m.postroutingRules()),
		domainPoolElems(m.opt.DomainPool), chainBody(m.dnatRules()), chainBody(m.inputRules()), usageDecl, chainBody(clampRules()))
}

func domainPoolElems(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return " elements = { " + p.String() + " };"
}

// Reconfigure updates the client-to-client setting without touching sessions.
func (m *Manager) Reconfigure(c2c bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opt.ClientToClient = c2c
	return m.nft(m.chainScript("forward", m.forwardRules()))
}

func (m *Manager) chainScript(chain string, rules []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush chain inet %s %s\n", table, chain)
	for _, r := range rules {
		fmt.Fprintf(&b, "add rule inet %s %s %s\n", table, chain, r)
	}
	return b.String()
}

// Session describes one client address in the firewall.
type Session struct {
	IP      netip.Addr
	Profile string
	Allow   []netip.Prefix
	Gateway string // the profile's vpnGateway (for the planner)
}

// AddSession allows traffic from ip according to its profile and routes
// it by the session's exits.
func (m *Manager) AddSession(s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := m.setFor(m.planner(), s.Gateway)
	if set != nil {
		m.installSets([]*routeSet{set})
	}
	var b strings.Builder
	m.ensureProfile(&b, s.Profile, s.Allow)
	old, ok := m.sessions[s.IP]
	if ok {
		fmt.Fprintf(&b, "delete element inet %s sess { %s }\n", table, s.IP)
		fmt.Fprintf(&b, "delete element inet %s sessmark { %s }\n", table, s.IP)
	}
	if !ok || old.profile != s.Profile {
		// New rules decide the names again (connections keep their way).
		m.dropBypass(&b, s.IP)
	}
	fmt.Fprintf(&b, "add element inet %s sess { %s : jump %s }\n", table, s.IP, chainName(s.Profile))
	// Every session has a sessmark element: deleting a missing one fails
	// the whole transaction.
	fmt.Fprintf(&b, "add element inet %s sessmark { %s : 0x%x }\n", table, s.IP, set.mark())
	if err := m.nft(b.String()); err != nil {
		m.removeSets(m.usedSets())
		return err
	}
	st := &sessState{profile: s.Profile, gateway: s.Gateway, set: set.keyOf()}
	if ok {
		st.moved = old.moved || old.set != ""
	}
	m.sessions[s.IP] = st
	m.removeSets(m.usedSets())
	return nil
}

// MapDomain makes connections to a domain pool address go to real.
func (m *Manager) MapDomain(fake, real netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.domainNAT[fake]
	if ok && old == real {
		return nil
	}
	var b strings.Builder
	if ok {
		fmt.Fprintf(&b, "delete element inet %s domain_nat { %s }\n", table, fake)
	}
	fmt.Fprintf(&b, "add element inet %s domain_nat { %s : %s }\n", table, fake, real)
	if err := m.nft(b.String()); err != nil {
		return err
	}
	m.domainNAT[fake] = real
	return nil
}

// UnmapDomain removes translations of domain pool addresses and the
// clients' grants for them (an address may later serve another name).
func (m *Manager) UnmapDomain(fakes []netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder
	gone := map[netip.Addr]bool{}
	for _, f := range fakes {
		gone[f] = true
		if _, ok := m.domainNAT[f]; ok {
			fmt.Fprintf(&b, "delete element inet %s domain_nat { %s }\n", table, f)
		}
	}
	for c, fs := range m.grants {
		for f := range fs {
			if gone[f] {
				fmt.Fprintf(&b, "delete element inet %s domain_grant { %s . %s }\n", table, c, f)
			}
		}
	}
	if b.Len() == 0 {
		return nil
	}
	if err := m.nft(b.String()); err != nil {
		return err
	}
	for _, f := range fakes {
		delete(m.domainNAT, f)
	}
	for c, fs := range m.grants {
		for f := range fs {
			if gone[f] {
				delete(fs, f)
			}
		}
		if len(fs) == 0 {
			delete(m.grants, c)
		}
	}
	return nil
}

// GrantDomain lets a VPN client use a domain pool address it was given.
func (m *Manager) GrantDomain(client, fake netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grants[client][fake] {
		return nil
	}
	if err := m.nft(fmt.Sprintf("add element inet %s domain_grant { %s . %s }\n", table, client, fake)); err != nil {
		return err
	}
	if m.grants[client] == nil {
		m.grants[client] = map[netip.Addr]bool{}
	}
	m.grants[client][fake] = true
	return nil
}

// Bypass lets a client's new connections to addr leave by the host's
// routes, around its exit, for at least ttl: addr is the address of a
// name the client's user excluded (the DNS server's answer).
func (m *Manager) Bypass(client, addr netip.Addr, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[client]; !ok {
		return fmt.Errorf("no session %s", client)
	}
	now := time.Now()
	until, known := m.bypass[client][addr]
	if known && until.Sub(now) > ttl/2 {
		return nil
	}
	var b strings.Builder
	if known {
		// Refresh the timeout: add (it may have expired already), delete,
		// add again, in one transaction.
		bypassDelete(&b, client, addr)
	}
	fmt.Fprintf(&b, "add element inet %s bypass { %s . %s timeout %ds }\n", table, client, addr, int(ttl/time.Second))
	if err := m.nft(b.String()); err != nil {
		return err
	}
	if m.bypass[client] == nil {
		m.bypass[client] = map[netip.Addr]time.Time{}
	}
	for a, t := range m.bypass[client] {
		if t.Before(now) {
			delete(m.bypass[client], a)
		}
	}
	m.bypass[client][addr] = now.Add(ttl)
	return nil
}

// Bypassed lists the addresses that bypass a client's exit now.
func (m *Manager) Bypassed(client netip.Addr) []netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Addr
	now := time.Now()
	for a, t := range m.bypass[client] {
		if t.After(now) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// dropBypass removes a client's bypass elements (script into b). Called
// with m.mu held.
func (m *Manager) dropBypass(b *strings.Builder, client netip.Addr) {
	for a := range m.bypass[client] {
		bypassDelete(b, client, a)
	}
	delete(m.bypass, client)
}

// bypassDelete deletes an element that may have timed out already:
// deleting a missing one would fail the whole transaction.
func bypassDelete(b *strings.Builder, client, addr netip.Addr) {
	fmt.Fprintf(b, "add element inet %[1]s bypass { %[2]s . %[3]s timeout 1s }\ndelete element inet %[1]s bypass { %[2]s . %[3]s }\n", table, client, addr)
}

// RemoveSession revokes access of ip.
func (m *Manager) RemoveSession(ip netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[ip]; !ok {
		return nil
	}
	script := fmt.Sprintf("delete element inet %[1]s sess { %[2]s }\ndelete element inet %[1]s sessmark { %[2]s }\n", table, ip)
	for f := range m.grants[ip] {
		script += fmt.Sprintf("delete element inet %s domain_grant { %s . %s }\n", table, ip, f)
	}
	var b strings.Builder
	m.dropBypass(&b, ip)
	script += b.String()
	if err := m.nft(script); err != nil {
		return err
	}
	delete(m.sessions, ip)
	delete(m.grants, ip)
	m.forgetUsage(ip)
	m.gcProfiles()
	m.removeSets(m.usedSets())
	return nil
}

// HasSession reports whether ip is allowed.
func (m *Manager) HasSession(ip netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.sessions[ip]
	return ok
}

func (m *Manager) ensureProfile(b *strings.Builder, id string, allow []netip.Prefix) {
	st, ok := m.profiles[id]
	if ok && equalPrefixes(st.allow, allow) {
		return
	}
	set, chain := allowSet(id), chainName(id)
	if !ok {
		fmt.Fprintf(b, "add set inet %s %s { type ipv4_addr; flags interval; }\n", table, set)
		fmt.Fprintf(b, "add chain inet %s %s\n", table, chain)
		fmt.Fprintf(b, "add rule inet %s %s ip daddr @%s counter accept\n", table, chain, set)
	} else {
		fmt.Fprintf(b, "flush set inet %s %s\n", table, set)
	}
	if len(allow) > 0 {
		fmt.Fprintf(b, "add element inet %s %s { %s }\n", table, set, setElems(allow))
	}
	m.profiles[id] = &profileState{allow: append([]netip.Prefix{}, allow...)}
}

func (m *Manager) gcProfiles() {
	used := map[string]bool{}
	for _, st := range m.sessions {
		used[st.profile] = true
	}
	var b strings.Builder
	for id := range m.profiles {
		if !used[id] {
			fmt.Fprintf(&b, "delete chain inet %s %s\n", table, chainName(id))
			fmt.Fprintf(&b, "delete set inet %s %s\n", table, allowSet(id))
			delete(m.profiles, id)
		}
	}
	if b.Len() > 0 {
		_ = m.nft(b.String())
	}
}

func equalPrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SetPools replaces the client ranges (@pools): the site's and the IdP
// groups' ranges in use.
func (m *Manager) SetPools(pools []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if equalPrefixes(m.opt.Pools, pools) {
		return nil
	}
	script := fmt.Sprintf("flush set inet %s pools\n", table)
	if len(pools) > 0 {
		script += fmt.Sprintf("add element inet %s pools { %s }\n", table, setElems(pools))
	}
	if err := m.nft(script); err != nil {
		return err
	}
	m.opt.Pools = append([]netip.Prefix(nil), pools...)
	if !m.opt.DryRun {
		m.dockerCompat()
	}
	return nil
}

// dockerCompat keeps ACCEPT rules for the VPN pools in DOCKER-USER, which
// Docker evaluates before its FORWARD chain with policy DROP. Called with
// m.mu held.
func (m *Manager) dockerCompat() {
	ctx := context.Background()
	out, err := m.run(ctx, "iptables", "", "-w", "-S", "DOCKER-USER")
	if err != nil {
		return // no Docker
	}
	have := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "-A" || !slices.Contains(f, "vpngw") {
			continue
		}
		have[strings.Join(f[2:], " ")] = true
	}
	want := map[string][]string{}
	for _, p := range m.opt.Pools {
		for _, dir := range []string{"-s", "-d"} {
			rule := []string{dir, p.String(), "-m", "comment", "--comment", "vpngw", "-j", "ACCEPT"}
			want[strings.Join(rule, " ")] = rule
		}
	}
	for r := range have {
		if want[r] == nil {
			_, _ = m.run(ctx, "iptables", "", append([]string{"-w", "-D", "DOCKER-USER"}, strings.Fields(r)...)...)
		}
	}
	for r, rule := range want {
		if have[r] {
			continue
		}
		if _, err := m.run(ctx, "iptables", "", append([]string{"-w", "-I", "DOCKER-USER", "1"}, rule...)...); err != nil {
			slog.Warn("cannot add DOCKER-USER rule", "err", err)
		} else {
			slog.Info("added DOCKER-USER accept rule for VPN pool", "rule", r)
		}
	}
}

// Counters returns named counter values (packets, bytes).
func (m *Manager) Counters() map[string][2]uint64 {
	out := map[string][2]uint64{}
	s, err := m.run(context.Background(), "nft", "", "-j", "list", "counters", "table", "inet", table)
	if err != nil {
		return out
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(s), &doc) != nil {
		return out
	}
	for _, item := range doc.Nftables {
		raw, ok := item["counter"]
		if !ok {
			continue
		}
		var c struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		}
		if json.Unmarshal(raw, &c) == nil {
			out[c.Name] = [2]uint64{c.Packets, c.Bytes}
		}
	}
	return out
}

// Ruleset returns the current table as text (admin panel).
func (m *Manager) Ruleset() string {
	s, err := m.run(context.Background(), "nft", "", "list", "table", "inet", table)
	if err != nil {
		return err.Error()
	}
	return s
}

// Shutdown removes the table and routing rules.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.nft(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n", table))
	m.cleanupRules()
	if !m.opt.DryRun {
		m.dockerTransit(nil, nil)
	}
}
