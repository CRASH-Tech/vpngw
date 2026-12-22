// Command vpngw is the VPN gateway: it configures and supervises ocserv,
// OpenVPN and strongSwan, authenticates users via OIDC, assigns addresses,
// enforces routes with nftables and serves the user portal and admin panel.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vpngw/internal/admin"
	"vpngw/internal/backend"
	"vpngw/internal/backend/ocserv"
	"vpngw/internal/backend/openvpn"
	"vpngw/internal/backend/strongswan"
	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/dnsproxy"
	"vpngw/internal/firewall"
	"vpngw/internal/geoip"
	"vpngw/internal/logx"
	meshkeys "vpngw/internal/mesh/keys"
	"vpngw/internal/oidc"
	"vpngw/internal/pki"
	"vpngw/internal/policy"
	"vpngw/internal/portal"
	"vpngw/internal/radius"
	"vpngw/internal/secret"
	"vpngw/internal/sni"
	"vpngw/internal/store"
	"vpngw/internal/supervisor"
	"vpngw/internal/tlsmgr"
	"vpngw/internal/tunnels"
)

// version is set at build time.
var version = "dev"

const runDir = "/run/vpngw"

const usage = `usage: vpngw              run the gateway
       vpngw version      print the version
       vpngw healthcheck  check the running gateway
       vpngw genkey       print a new tunnel node private key
       vpngw keypair      print a new private key and its public key
       vpngw pubkey       print the public key of the private key on stdin
       vpngw invite|join  mesh join strings (see docs/tunnels.md)
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "tls-verify":
			os.Exit(tlsVerify())
		case "healthcheck":
			os.Exit(healthcheck())
		case "version":
			fmt.Println(version)
			return
		case "genkey", "keypair":
			// Tunnel node keys: vpngw keypair prints a private and a public key.
			k, err := meshkeys.GeneratePrivateKey()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if os.Args[1] == "genkey" {
				fmt.Println(k.String())
			} else {
				fmt.Printf("private: %s\npublic:  %s\n", k, k.Public())
			}
			return
		case "invite", "join":
			os.Exit(meshCommand(os.Args[1], os.Args[2:]))
		case "pubkey":
			b, _ := io.ReadAll(os.Stdin)
			k, err := meshkeys.ParsePrivateKey(strings.TrimSpace(string(b)))
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println(k.Public())
			return
		default:
			// Anything else would start a second gateway beside the
			// running one: refuse it.
			fmt.Fprintf(os.Stderr, "vpngw: unknown command %q\n%s", os.Args[1], usage)
			os.Exit(2)
		}
	}
	if err := run(); err != nil {
		if errors.Is(err, errRestart) {
			fmt.Fprintln(os.Stderr, "vpngw: restarting:", err)
			os.Exit(exitRestart)
		}
		// Plain text: configuration problems are a readable list.
		fmt.Fprintln(os.Stderr, "vpngw:", err)
		os.Exit(1)
	}
}

func ctlClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", filepath.Join(runDir, "ctl.sock"))
		},
	}}
}

// meshCommand runs vpngw invite [-e address] [validity] or vpngw join
// [-e address] <join string> (the string may also come on stdin) against the
// running gateway. -e is where the new node connects (host:port, several
// separated by commas): for invite the address put into the string, for
// join instead of the string's.
func meshCommand(cmd string, args []string) int {
	form := url.Values{}
	var eps string
	for len(args) > 0 && (args[0] == "-e" || strings.HasPrefix(args[0], "-e=")) {
		if v, ok := strings.CutPrefix(args[0], "-e="); ok {
			eps, args = v, args[1:]
		} else if len(args) > 1 {
			eps, args = args[1], args[2:]
		} else {
			args = nil
			eps = ""
		}
	}
	form.Set("endpoints", eps)
	switch cmd {
	case "invite":
		if len(args) > 1 {
			fmt.Fprintln(os.Stderr, "usage: vpngw invite [-e host:port] [validity, e.g. 1h (default), 30m, 24h]\n  -e: where the new node connects to this one (default TUNNEL_PUBLIC_ENDPOINTS or VPN_HOSTNAME)")
			return 2
		}
		if len(args) == 1 {
			form.Set("ttl", args[0])
		}
	case "join":
		s := strings.Join(args, "")
		if s == "" || s == "-" {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 8192))
			s = string(b)
		}
		if strings.TrimSpace(s) == "" {
			fmt.Fprintln(os.Stderr, "usage: vpngw join [-e host:port] <join string from vpngw invite on the other node>\n  -e: where to connect instead of the string's address")
			return 2
		}
		form.Set("string", s)
	}
	cl := ctlClient()
	cl.Timeout = 90 * time.Second
	resp, err := cl.PostForm("http://ctl/mesh/"+cmd, form)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpngw is not running here:", err)
		return 1
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := strings.TrimSpace(string(b))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, cmd+":", out)
		return 1
	}
	if cmd == "invite" {
		fmt.Println(out)
		fmt.Fprintln(os.Stderr, "valid until "+resp.Header.Get("X-Expires")+", once: give it to the node that is to join (vpngw join, TUNNEL_JOIN or its Links page)")
	} else {
		fmt.Println("linked with " + out)
	}
	return 0
}

// tlsVerify is invoked by OpenVPN (tls-crypt-v2-verify) before the TLS
// handshake; exit status 0 accepts the client key.
func tlsVerify() int {
	if os.Getenv("metadata_type") != "0" {
		return 1
	}
	meta, err := os.ReadFile(os.Getenv("metadata_file"))
	if err != nil {
		return 1
	}
	resp, err := ctlClient().Post("http://ctl/tls-verify", "text/plain", strings.NewReader(string(meta)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tls-verify:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		fmt.Fprintln(os.Stderr, "tls-verify: rejected:", strings.TrimSpace(string(b)))
		return 1
	}
	return 0
}

func healthcheck() int {
	resp, err := ctlClient().Get("http://ctl/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Println(strings.TrimSpace(string(b)))
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// configError lists configuration problems; the gateway does not start.
func configError(problems []string) error {
	return fmt.Errorf("invalid configuration, not starting:\n  - %s", strings.Join(problems, "\n  - "))
}

func run() error {
	cfg := config.New()
	logx.Setup(os.Stdout, cfg.Str("LOG_LEVEL"))
	if problems := cfg.FileProblems(); len(problems) > 0 {
		return configError(problems)
	}
	if missing := cfg.CheckRequired(); len(missing) > 0 {
		return fmt.Errorf("missing required settings: %s", strings.Join(missing, ", "))
	}
	if problems := append(config.CheckEnv(os.Environ()), tunnels.CheckEnv(cfg, prefixes(cfg))...); len(problems) > 0 {
		return configError(problems)
	}
	for _, d := range config.Defs {
		if d.Kind == config.Secret {
			logx.AddRedaction(cfg.Str(d.Key))
		}
	}
	slog.Info("starting vpngw", "version", version)

	// 1. Database and keys.
	dataDir := cfg.Str("DATA_DIR")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dataDir, 0o700)
	// One gateway per data directory: a second one would take over the
	// firewall and the daemons, and remove them when it exits.
	lock, err := os.OpenFile(filepath.Join(dataDir, "vpngw.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another vpngw is running with DATA_DIR %s", dataDir)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	master, err := secret.LoadMasterKey(dataDir, cfg.Str("MASTER_KEY"))
	if err != nil {
		return err
	}
	box, err := secret.NewBox(master)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dataDir, "vpngw.db"))
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	_ = os.Chmod(filepath.Join(dataDir, "vpngw.db"), 0o600)
	if ov, err := st.Settings(); err == nil {
		cfg.SetOverrides(ov)
		logx.SetLevel(cfg.Str("LOG_LEVEL"))
	}
	_ = st.CloseOrphanSessions("gateway restarted")

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// 2. Certificate.
	tlsm := tlsmgr.New(cfg)
	if err := tlsm.Init(); err != nil {
		return fmt.Errorf("certificate: %w", err)
	}

	// 3. Tunnels to remote sites and the firewall that routes into them.
	tunnels.Version = version
	tun := &tunnels.Manager{Cfg: cfg, Store: st, Box: box}
	// Countries of addresses on the map (GEOIP_DB; DB-IP's database by default).
	geo := &geoip.DB{Dir: filepath.Join(dataDir, "geoip")}
	tun.Geo = geo
	geoChanged := make(chan struct{}, 1)
	cfg.OnChange(func(keys []string) {
		if slices.Contains(keys, "GEOIP_DB") {
			select {
			case geoChanged <- struct{}{}:
			default:
			}
		}
	})
	if os.Getenv("TUNNEL_EXIT_NETWORKS") != "" {
		slog.Warn("TUNNEL_EXIT_NETWORKS is ignored: set what this node offers to the mesh with TUNNEL_EXPORTS")
	}
	// Domain proxy (vpnDomains): the gateway's DNS server and its pool.
	domainPool, domainDNS := cfg.DomainPool()
	dnsPort := 0
	if domainPool.IsValid() {
		dnsPort = dnsproxy.Port
	}
	fw := firewall.New(firewall.Options{Pools: prefixes(cfg),
		DomainPool: domainPool, DNSServer: domainDNS, DNSPort: dnsPort,
		ClientToClient: cfg.Bool("CLIENT_TO_CLIENT"), DockerCompat: cfg.Bool("DOCKER_COMPAT"),
		Planner:        func() firewall.Planner { return newExitPlanner(tun.Planner()) },
		TransitSources: cfg.TransitSources,
		// This site's own networks: TUNNEL_LOCAL_NETWORKS, the hosts routed
		// through it and what it exports to the mesh.
		LocalNetworks: func() []netip.Prefix {
			return append(append(cfg.LocalNetworks(), cfg.TransitSources()...), tun.LocalNetworks()...)
		},
		// Routed hosts: TUNNEL_TRANSIT_GATEWAY for the internet, else the
		// gateway rules; their domain proxy connections may have an exit of
		// their own.
		TransitPolicy: func() string { return gatewayPolicy(cfg.Str("TUNNEL_TRANSIT_GATEWAY")) },
		TransitDomainsPolicy: func() string {
			if gw := cfg.Str("TUNNEL_TRANSIT_DOMAINS_GATEWAY"); gw != "" {
				return gatewayPolicy(gw)
			}
			return gatewayPolicy(cfg.Str("TUNNEL_TRANSIT_GATEWAY"))
		},
		Allowances: func() []firewall.Allowance {
			var out []firewall.Allowance
			for _, a := range tun.Allowances() {
				out = append(out, firewall.Allowance{Dev: a.Dev, Prefix: a.Prefix})
			}
			return out
		},
		// Sources that keep their addresses here, and where those of
		// other nodes are routed back.
		RoutedSources: cfg.RoutedSources,
		SourceRoutes: func() []firewall.Allowance {
			var out []firewall.Allowance
			for _, r := range tun.SourceRoutes() {
				out = append(out, firewall.Allowance{Dev: r.Dev, Prefix: r.Prefix})
			}
			return out
		},
	})
	tun.OnChange = fw.Reconcile
	if err := fw.Init(); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	defer fw.Shutdown()
	slog.Info("firewall ready")

	oc := oidc.New(oidc.Config{
		Issuer: cfg.Str("OIDC_ISSUER"), ClientID: cfg.Str("OIDC_CLIENT_ID"), ClientSecret: cfg.Str("OIDC_CLIENT_SECRET"),
		RedirectURL: cfg.PortalURL() + "/oidc/callback", ExtraScopes: cfg.List("OIDC_SCOPES_EXTRA"),
		UsernameClaim: cfg.Str("OIDC_USERNAME_CLAIM"), GroupsClaim: cfg.Str("OIDC_GROUPS_CLAIM"), RoutesClaim: cfg.Str("OIDC_ROUTES_CLAIM"),
		DecryptionKey: cfg.Str("OIDC_ID_TOKEN_DECRYPTION_KEY"),
	})
	vpn := cfg.VPNEnabled()
	if vpn {
		go func() {
			if err := oc.Ready(ctx); err != nil {
				slog.Warn("identity provider discovery failed, will retry on demand", "err", err)
			}
		}()
	} else {
		slog.Info("OIDC_ISSUER is not set: user VPN (AnyConnect, OpenVPN, IKEv2) is off, only tunnels run")
	}

	c := core.New(cfg, st, master, box, oc, fw)
	c.PoolConflict = func(p netip.Prefix) error { return poolConflict(cfg, tun, p) }
	// The mesh learns this gateway's client ranges in use (other nodes
	// route them back here when they take them untranslated).
	if vpn {
		tun.Pools = c.IPAM.InUse
		firewallPools := c.IPAM.OnChange
		c.IPAM.OnChange = func() {
			if firewallPools != nil {
				firewallPools()
			}
			tun.ApplySources()
		}
	}
	tun.Audit = func(level, msg string) { c.Audit(level, "tunnels", "mesh", "", "", "", msg) }
	geo.Audit = func(level, msg string) { c.Audit(level, "geoip", "countries", "", "", "", msg) }
	tun.LocalSessions = func() []tunnels.MeshSession {
		var out []tunnels.MeshSession
		for _, s := range c.Sessions() {
			out = append(out, meshSession(s))
		}
		return out
	}
	tun.LocalUser = func(ip netip.Addr) (tunnels.LocalUser, bool) {
		s, ok := c.SessionByIP(ip)
		if !ok {
			return tunnels.LocalUser{}, false
		}
		// The planner's key as the firewall gives it (core: firewall.Session.Key).
		u := tunnels.LocalUser{Key: strings.ToLower(s.Username), Session: meshSession(s)}
		if s.Profile != nil {
			u.Rules, u.Allow = s.Profile.Exits, s.Profile.Allow
		}
		usage, err := fw.SessionUsage(ip)
		if err != nil {
			u.UsageErr = err.Error()
		}
		for _, t := range usage {
			u.Usage = append(u.Usage, tunnels.IfaceTraffic{Iface: t.Iface, Out: t.Out, In: t.In})
		}
		return u, true
	}
	// Traces: the logins of this gateway's users and the emergency admin,
	// with the inputs the firewall gives their sessions.
	tun.Logins = func() []string {
		var out []string
		if u := cfg.Str("EMERGENCY_USER"); u != "" {
			out = append(out, u)
		}
		if users, err := st.UsersWithPassword(); err == nil {
			for _, u := range users {
				for _, o := range c.AvailableLogins(u) {
					if o.Profile != nil {
						out = append(out, o.Login)
					}
				}
			}
		}
		return out
	}
	tun.Groups = func() []string {
		var out []string
		if gs, err := c.Groups(); err == nil {
			for _, g := range gs {
				out = append(out, g.Name)
			}
		}
		return out
	}
	tun.LoginSubject = func(login string) (tunnels.Subject, error) {
		user, group, _ := strings.Cut(login, "@")
		var p *policy.Profile
		var err error
		if user == "" {
			// A group alone (what-if): its profile from the newest claims
			// of a member, no particular user.
			g, ok, gerr := c.GroupByName(group)
			switch {
			case gerr != nil:
				return tunnels.Subject{}, gerr
			case !ok:
				return tunnels.Subject{}, fmt.Errorf("no user of %s has the group %s in their claims (as of their last sign-in)", cfg.SiteName(), group)
			case g.Profile == nil:
				return tunnels.Subject{}, fmt.Errorf("group %s: %s", g.Name, g.Error)
			}
			p = g.Profile
			s := tunnels.Subject{Label: "group " + g.Name, Rules: p.Exits, Allow: p.Networks(), Domains: p.Domains, RulesFrom: "group " + g.Name,
				Sources: tunnels.PoolSources(cfg, p.ClientPool)}
			s.About = fmt.Sprintf("the group's settings from the claims of %s as of %s", g.From, g.FromAt.Format("2006-01-02 15:04"))
			return s, nil
		}
		if c.IsEmergency(user) {
			p, err = c.ProfileFor(nil, group)
		} else {
			u, uerr := st.UserByUsername(user)
			if uerr != nil || u == nil {
				return tunnels.Subject{}, fmt.Errorf("no user %s at %s", user, cfg.SiteName())
			}
			user = u.Username
			p, err = c.ProfileFor(u, group)
		}
		if err != nil {
			return tunnels.Subject{}, fmt.Errorf("%s: %v", login, err)
		}
		s := tunnels.Subject{Label: login, Key: strings.ToLower(user), Rules: p.Exits, Allow: p.Networks(), Domains: p.Domains}
		// Its addresses: its live sessions', else the pool it would get one
		// from.
		for _, sess := range c.Sessions() {
			if strings.EqualFold(sess.Login, login) || !strings.Contains(login, "@") && strings.EqualFold(sess.Username, user) && sess.Group == p.Group {
				s.Sources = append(s.Sources, tunnels.Source{Prefix: netip.PrefixFrom(sess.VPNIP, 32), Proto: sess.Protocol, Live: true})
			}
		}
		if len(s.Sources) == 0 {
			s.Sources = tunnels.PoolSources(cfg, p.ClientPool)
		}
		if p.Group != "" {
			s.RulesFrom = "group " + p.Group
		} else if c.IsEmergency(user) {
			s.RulesFrom = "EMERGENCY_GATEWAY"
		} else {
			s.RulesFrom = "the user's groups"
		}
		return s, nil
	}
	tun.HostRoute = func(dst netip.Addr) tunnels.RouteInfo {
		r := fw.HostRoute(dst)
		return tunnels.RouteInfo{Prefix: r.Prefix, Dev: r.Dev, Via: r.Via, Error: r.Error}
	}
	tun.HostKey = firewall.HostKey
	tun.HostSource = fw.HostSource
	var dp *dnsproxy.Server
	// Indexed vpnDomains: per profile, and TUNNEL_TRANSIT_DOMAINS until it
	// changes.
	var domainSets sync.Map // profile id → *policy.DomainSet
	var transitSet atomic.Pointer[policy.DomainSet]
	profileDomains := func(p *policy.Profile) *policy.DomainSet {
		if v, ok := domainSets.Load(p.ID); ok {
			return v.(*policy.DomainSet)
		}
		set := policy.NewDomainSet(p.Domains)
		domainSets.Store(p.ID, set)
		return set
	}
	transitDomains := func() *policy.DomainSet {
		if set := transitSet.Load(); set != nil {
			return set
		}
		set := policy.NewDomainSet(cfg.TransitDomains())
		transitSet.Store(set)
		return set
	}
	if dnsPort != 0 {
		system := dnsproxy.SystemResolvers()
		dp = &dnsproxy.Server{
			Pool: domainPool,
			Lookup: func(ip netip.Addr) (dnsproxy.Policy, bool) {
				if s, ok := c.SessionByIP(ip); ok {
					p := s.Profile
					if p == nil || len(p.Domains) == 0 {
						return dnsproxy.Policy{}, false
					}
					mark, exit := fw.SessionMark(ip)
					return dnsproxy.Policy{Domains: profileDomains(p), Upstream: p.Upstream, Gateway: exit, Mark: mark}, true
				}
				// Hosts routed through this node (TUNNEL_TRANSIT_SOURCES).
				for _, src := range cfg.TransitSources() {
					if src.Contains(ip) {
						mark, exit := fw.TransitDomainsMark(ip)
						return dnsproxy.Policy{Domains: transitDomains(), Upstream: cfg.Addrs("TUNNEL_TRANSIT_DOMAINS_DNS"), Gateway: exit, Mark: mark}, true
					}
				}
				return dnsproxy.Policy{}, false
			},
			Forwarders: func() []string {
				if dns := cfg.DNS(); len(dns) > 0 {
					out := make([]string, len(dns))
					for i, a := range dns {
						out[i] = net.JoinHostPort(a.String(), "53")
					}
					return out
				}
				return system
			},
			Map:   fw.MapDomain,
			Unmap: fw.UnmapDomain,
			Grant: fw.GrantDomain,
		}
		if err := dp.Start(ctx); err != nil {
			// The rest of the gateway works; vpnDomains names do not resolve.
			slog.Error("domain proxy DNS server cannot start: vpnDomains do not work", "port", dnsproxy.Port, "err", err)
		} else {
			slog.Info("domain proxy ready", "pool", domainPool, "dns", domainDNS, "resolvers", system)
		}
	}

	// 4. Backends (only with user VPN).
	configs := backend.NewConfigs(st)
	var procs []*supervisor.Process
	byProto := map[string]*supervisor.Process{}
	var ovpn *openvpn.Backend
	var ocs *ocserv.Backend
	var sw *strongswan.Backend
	if vpn {
		rad := radius.New(c)
		rad.ServerName = cfg.Str("VPN_HOSTNAME")
		if err := rad.Start(ctx); err != nil {
			return err
		}
		ca, err := pki.LoadOrCreate(st, box)
		if err != nil {
			return fmt.Errorf("pki: %w", err)
		}
		self, _ := os.Executable()
		ovpn = &openvpn.Backend{Core: c, Cfg: cfg, Configs: configs, CA: ca, Cert: tlsm, Dir: filepath.Join(dataDir, "openvpn"), RunDir: runDir, SelfBin: self}
		if err := ovpn.Setup(); err != nil {
			return fmt.Errorf("openvpn: %w", err)
		}
		ocs = &ocserv.Backend{Core: c, Cfg: cfg, Configs: configs, Radius: rad, Dir: filepath.Join(dataDir, "run", "ocserv"),
			RunDir: filepath.Join(runDir, "ocserv"), CertFile: tlsm.RuntimeCert(), KeyFile: tlsm.RuntimeKey()}
		if err := ocs.Setup(); err != nil {
			return fmt.Errorf("ocserv: %w", err)
		}
		sw = &strongswan.Backend{Core: c, Cfg: cfg, Configs: configs, Radius: rad, Dir: filepath.Join(dataDir, "run", "strongswan"),
			RunDir: runDir, CertFile: tlsm.RuntimeCert(), KeyFile: tlsm.RuntimeKey(), Identity: tlsm.IKEIdentity}
		if err := sw.Setup(); err != nil {
			return fmt.Errorf("strongswan: %w", err)
		}
		c.RegisterBackend(ocs)
		c.RegisterBackend(ovpn)
		c.RegisterBackend(sw)
		if cfg.Bool("ENABLE_ANYCONNECT") {
			p := ocs.Process()
			procs = append(procs, p)
			byProto[config.AnyConnect] = p
		}
		if cfg.Bool("ENABLE_OPENVPN") {
			p := ovpn.Process()
			procs = append(procs, p)
			byProto[config.OpenVPN] = p
			go ovpn.Run(ctx)
		}
		if cfg.Bool("ENABLE_IKEV2") {
			p := sw.Process()
			procs = append(procs, p)
			byProto[config.IKEv2] = p
			go sw.Run(ctx)
		}
		for _, p := range procs {
			go p.Run(ctx)
		}
		tlsm.OnChange(func() {
			if err := ocs.Reload(context.Background()); err != nil {
				slog.Warn("ocserv reload failed", "err", err)
			}
			sw.ReloadCertificate()
			ovpn.CertificateChanged()
		})
	}
	restartBackend := func(proto string) {
		if p, ok := byProto[proto]; ok {
			p.Restart()
		}
	}
	cfg.OnChange(func(keys []string) {
		restart := map[string]bool{}
		restartTunnels := false
		for _, k := range keys {
			switch k {
			case "LOG_LEVEL":
				logx.SetLevel(cfg.Str("LOG_LEVEL"))
			case "TUNNEL_TRANSIT_DOMAINS":
				transitSet.Store(nil)
				continue
			case "TUNNEL_EXPORTS", "TUNNEL_EXPORT_ACL", "TUNNEL_TRANSIT_DOMAINS_DNS":
				// Applied without restarting the node (the tunnels manager
				// gives the running node its exports; the DNS is read per
				// lookup): a restart drops every link, and the other nodes
				// then hold their clients off this one for the failback hold.
				continue
			case "TUNNEL_TRANSIT_SOURCES", "TUNNEL_TRANSIT_GATEWAY", "TUNNEL_LOCAL_NETWORKS", "TUNNEL_TRANSIT_DOMAINS_GATEWAY",
				"TUNNEL_POLICY", "TUNNEL_FAILBACK_HOLD", "ROUTED_SOURCES":
				fw.Reconcile()
				continue
			case "CLIENT_TO_CLIENT":
				if err := fw.Reconfigure(cfg.Bool("CLIENT_TO_CLIENT")); err != nil {
					slog.Error("firewall reconfigure", "err", err)
				}
			case "OPENVPN_PORT", "OPENVPN_PROTO", "OPENVPN_MTU":
				restart[config.OpenVPN] = true
			case "VPN_DNS", "VPN_DNS_DOMAIN":
				restart[config.AnyConnect] = true
			case "IKEV2_KERNEL_LIBIPSEC":
				restart[config.IKEv2] = true
			case "IKEV2_LOCAL_ID":
				if sw != nil {
					sw.ReloadCertificate()
				}
			case "EMERGENCY_ROUTES", "EMERGENCY_GATEWAY":
				c.EmergencyPolicyChanged()
			case "TLS_CERT_FILE", "TLS_KEY_FILE":
				_ = tlsm.Init()
			default:
				if strings.HasPrefix(k, "TUNNEL_") {
					restartTunnels = true
				}
			}
		}
		for p := range restart {
			restartBackend(p)
		}
		if restartTunnels {
			tun.Restart()
		}
	})

	// 5. Portal and admin panel.
	deps := portal.Deps{Core: c, Cfg: cfg, Store: st, OIDC: oc, TLS: tlsm, Configs: configs, Processes: procs, Version: version}
	if ovpn != nil {
		deps.OVPNProfile = func(username, meta string, remotes []string, name, login, password string) (string, error) {
			return ovpn.Profile(username, meta, remotes, openvpn.ProfileOptions{Name: name, Login: login, Password: password})
		}
	}
	srv, err := portal.New(deps)
	if err != nil {
		return err
	}
	admin.Register(srv, admin.Hooks{
		RestartBackend:   restartBackend,
		FirewallCounters: fw.Counters,
		FirewallRuleset:  fw.Ruleset,
		Gateways:         fw.GatewayStatus,
		HostSource:       fw.HostSource,
		StrongswanConns:  strongswanConns(sw),
		Tunnels:          tun,
		IKEIdentity:      tlsm.IKEIdentity,
		DomainMappings: func() []dnsproxy.Mapping {
			if dp == nil {
				return nil
			}
			return dp.Mappings()
		},
		ExitClients:        fw.ExitClients,
		FirewallHasSession: fw.HasSession,
		RestartGateway: func() {
			slog.Warn("restarting at an administrator's request")
			restartRequested.Store(true)
			cancel()
		},
	})
	health := &healthHandler{st: st, procs: procs, oc: oc, core: c, tls: tlsm, tun: tun}
	srv.Mux.Handle("GET /healthz", health)
	srv.Mux.Handle("GET /metrics", metricsAuth(cfg, health.metrics))
	handler := srv.SecurityHeaders(srv.RealClient(srv.Mux))

	tlsCfg := &tls.Config{GetCertificate: tlsm.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	httpSrv := &http.Server{Handler: handler, TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		ErrorLog: slogLogger()}

	// Plain HTTP for a proxy that terminates TLS (a Kubernetes Ingress).
	var plainSrv *http.Server
	if v := cfg.Str("PORTAL_HTTP_LISTEN"); v != "" {
		addr, err := config.HTTPListenAddr(v)
		if err != nil {
			return fmt.Errorf("PORTAL_HTTP_LISTEN: %w", err)
		}
		lp, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("PORTAL_HTTP_LISTEN: %w", err)
		}
		plainSrv = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, ErrorLog: slogLogger()}
		go func() {
			if err := plainSrv.Serve(lp); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("plain HTTP portal stopped", "err", err)
			}
		}()
		slog.Info("portal listening on plain HTTP for a proxy", "addr", addr, "url", cfg.PortalURL())
	}

	var l443 net.Listener
	router := &sni.Router{Backend: fmt.Sprintf("127.0.0.1:%d", ocserv.TCPPort)}
	if cfg.PortalPort() != 443 {
		lp, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.PortalPort()))
		if err != nil {
			return fmt.Errorf("portal port: %w", err)
		}
		go serveTLS(httpSrv, lp)
		slog.Info("portal listening", "url", cfg.PortalURL())
	}
	if vpn {
		// AnyConnect (and the portal, when it shares the name) on 443.
		l443, err = net.Listen("tcp", ":443")
		if err != nil {
			return fmt.Errorf("AnyConnect port: %w", err)
		}
		if cfg.PortalPort() == 443 {
			portalL := sni.NewChanListener(l443.Addr())
			router.Portal = portalL
			router.PortalHost = func() string { return cfg.Str("PORTAL_HOSTNAME") }
			go serveTLS(httpSrv, portalL)
			slog.Info("portal listening via SNI router", "url", cfg.PortalURL())
		}
		go func() {
			if err := router.Serve(l443); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Error("sni router stopped", "err", err)
			}
		}()
	}
	// Port 80: ACME HTTP-01 and a redirect to HTTPS. Without user VPN it is
	// opened only for ACME.
	go func() {
		if !vpn && !tlsm.ACMEEnabled() {
			return
		}
		h80 := &http.Server{Addr: ":80", ReadHeaderTimeout: 10 * time.Second, Handler: tlsm.HTTPHandler(func(r *http.Request) string {
			return cfg.PortalURL() + r.URL.RequestURI()
		})}
		if err := h80.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("port 80 unavailable (ACME HTTP-01 disabled)", "err", err)
		}
	}()
	ctl, err := startCtl(c, health, tun)
	if err != nil {
		return err
	}
	defer ctl.Close()

	c.Start(ctx)
	go tlsm.Watch(ctx)
	go tun.Run(ctx)
	go geo.Run(ctx, func() string { return cfg.Str("GEOIP_DB") }, geoChanged)
	slog.Info("vpngw ready", "vpn_hostname", cfg.Str("VPN_HOSTNAME"), "portal", cfg.PortalURL())

	<-ctx.Done()
	slog.Info("shutting down")
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	_ = httpSrv.Shutdown(sctx)
	if plainSrv != nil {
		_ = plainSrv.Shutdown(sctx)
	}
	if l443 != nil {
		l443.Close()
	}
	c.Shutdown()
	time.Sleep(500 * time.Millisecond)
	if ovpn != nil {
		openvpn.RemoveDevice()
	}
	if restartRequested.Load() {
		return errRestart
	}
	return nil
}

// errRestart ends the gateway for a restart the panel asked for: it exits
// with exitRestart, so a restart policy brings it back (on-failure too).
var (
	errRestart       = errors.New("restart requested in the panel")
	restartRequested atomic.Bool
)

const exitRestart = 75 // EX_TEMPFAIL

func strongswanConns(sw *strongswan.Backend) func() []string {
	if sw == nil {
		return nil
	}
	return sw.LoadedProfiles
}

func serveTLS(s *http.Server, l net.Listener) {
	if err := s.ServeTLS(l, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		slog.Error("portal server stopped", "err", err)
	}
}

func prefixes(cfg *config.Config) []netipPrefix { return cfg.Pools().Ranges() }

// poolConflict says why an IdP group's pool cannot be used on this node:
// it overlaps one of this site's networks (TUNNEL_LOCAL_NETWORKS, routed
// hosts, exports) or the domain pool. The site's pools and other groups'
// are checked by IPAM.
func poolConflict(cfg *config.Config, tun *tunnels.Manager, p netip.Prefix) error {
	if dp, _ := cfg.DomainPool(); dp.IsValid() && dp.Overlaps(p) {
		return fmt.Errorf("overlaps VPN_DOMAIN_POOL %s", dp)
	}
	for _, n := range cfg.LocalNetworks() {
		if n.Overlaps(p) {
			return fmt.Errorf("overlaps %s, a network of this site (TUNNEL_LOCAL_NETWORKS)", n)
		}
	}
	for _, n := range cfg.TransitSources() {
		if n.Overlaps(p) {
			return fmt.Errorf("overlaps %s, hosts routed through this site (TUNNEL_TRANSIT_SOURCES)", n)
		}
	}
	for _, n := range tun.LocalNetworks() {
		if n.Overlaps(p) {
			return fmt.Errorf("overlaps %s, a network this site offers to the mesh", n)
		}
	}
	return nil
}

// startCtl serves the local control socket used by helper commands.
func startCtl(c *core.Core, health *healthHandler, tun *tunnels.Manager) (net.Listener, error) {
	path := filepath.Join(runDir, "ctl.sock")
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tls-verify", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err := c.VerifyTLSMeta(string(b)); err != nil {
			slog.Info("openvpn tls-crypt-v2 key rejected", "reason", err.Error())
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("GET /healthz", health)
	// vpngw invite / vpngw join
	mux.HandleFunc("POST /mesh/invite", func(w http.ResponseWriter, r *http.Request) {
		ttl := tunnels.DefaultInviteTTL
		if v := r.FormValue("ttl"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				http.Error(w, "validity: a duration such as 1h or 30m", http.StatusBadRequest)
				return
			}
			ttl = d
		}
		s, exp, err := tun.Invite(ttl, "vpngw invite", r.FormValue("endpoints"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		c.Audit("info", "admin.tunnels", "vpngw invite", "", "", "", "created a mesh invitation valid until "+exp.UTC().Format(time.RFC3339))
		w.Header().Set("X-Expires", exp.UTC().Format(time.RFC3339))
		fmt.Fprintln(w, s)
	})
	mux.HandleFunc("POST /mesh/join", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		name, err := tun.Join(ctx, r.FormValue("string"), r.FormValue("endpoints"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		fmt.Fprintln(w, name)
	})
	go func() { _ = http.Serve(l, mux) }()
	return l, nil
}

type slogWriter struct{}

func (slogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	// TLS handshake noise from scanners and clients without SNI.
	if strings.Contains(msg, "TLS handshake error") {
		slog.Debug(msg, "component", "http")
	} else {
		slog.Warn(msg, "component", "http")
	}
	return len(p), nil
}

// meshSession describes a VPN session for the mesh map.
func meshSession(s core.Session) tunnels.MeshSession {
	ms := tunnels.MeshSession{User: s.Username, Login: s.Login, Group: s.Group, Protocol: s.Protocol, Addr: s.VPNIP.String(),
		From: s.ClientIP, Since: s.StartedAt, In: s.BytesIn, Out: s.BytesOut, RateIn: s.RateIn, RateOut: s.RateOut}
	if s.Profile != nil {
		for _, p := range s.Profile.Allow {
			ms.Allow = append(ms.Allow, p.String())
		}
	}
	return ms
}
