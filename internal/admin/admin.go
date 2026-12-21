// Package admin implements the JSON API of the admin panel (web/, served
// at /admin/): access, the mesh, the gateway, settings and daemon configs.
package admin

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"vpngw/internal/core"
	"vpngw/internal/dnsproxy"
	"vpngw/internal/portal"
	"vpngw/internal/store"
	"vpngw/internal/tunnels"
)

// Hooks are actions the admin panel triggers in the rest of the system.
type Hooks struct {
	// RestartBackend restarts the process of a protocol after config changes.
	RestartBackend func(proto string)
	// FirewallStatus returns counters, gateways and the ruleset.
	FirewallCounters func() map[string][2]uint64
	FirewallRuleset  func() string
	Gateways         func() map[string]bool
	// HostSource finds the host's interface and address towards an
	// address (the routes LAN routers need for routed sources).
	HostSource      func(netip.Addr) (string, netip.Addr)
	StrongswanConns func() []string
	// Tunnels manages the mesh node; ExitClients counts VPN sessions per
	// network and exit node.
	Tunnels     *tunnels.Manager
	ExitClients func() map[netip.Prefix]map[string]int
	// DomainMappings lists the names the domain proxy has resolved.
	DomainMappings func() []dnsproxy.Mapping
	// FirewallHasSession reports whether the firewall knows a VPN address.
	FirewallHasSession func(netip.Addr) bool
	// RestartGateway stops the gateway so that its supervisor (Docker's
	// restart policy, Kubernetes) starts it again.
	RestartGateway func()
	// IKEIdentity is the IKEv2 server identity in use (IKEV2_LOCAL_ID=auto).
	IKEIdentity func() string
}

// Admin holds the admin handlers.
type Admin struct {
	*portal.Server
	Hooks Hooks

	upMu   sync.Mutex // userProblems, cached
	upAt   time.Time
	upList []Problem

	// started are the settings the gateway runs with (a change of one that
	// needs a restart waits for it).
	started map[string]string
}

// Register adds admin routes to the portal mux.
func Register(s *portal.Server, h Hooks) *Admin {
	a := &Admin{Server: s, Hooks: h}
	a.registerAPI()
	return a
}

func (a *Admin) actor(r *http.Request) string {
	if s := a.CurrentSession(r); s != nil {
		return s.Username
	}
	return "?"
}

// --- sessions ---

// --- users ---

// loginRouting is a VPN login with where its traffic goes.
type loginRouting struct {
	core.LoginOption
	Via         []string // allowed networks behind tunnel peers
	Default     string   // where everything else goes
	Widened     int      // AnyConnect routes after widening (0 = not needed)
	WidenedIKE  int      // IKEv2 traffic selectors after widening
	WidenedOVPN int      // OpenVPN routes after widening
}

// --- audit ---

func (a *Admin) auditFilter(r *http.Request) store.AuditFilter {
	q := r.URL.Query()
	f := store.AuditFilter{Username: q.Get("user"), Event: q.Get("event"), Protocol: q.Get("protocol"), Search: q.Get("q")}
	if d, err := time.Parse("2006-01-02", q.Get("since")); err == nil {
		f.Since = d
	}
	if d, err := time.Parse("2006-01-02", q.Get("until")); err == nil {
		f.Until = d.Add(24 * time.Hour)
	}
	f.BeforeID, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	return f
}

func (a *Admin) auditCSV(w http.ResponseWriter, r *http.Request) {
	f := a.auditFilter(r)
	f.Limit = 100000
	entries, err := a.Store.Audit(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"vpngw-journal-%s.csv\"", time.Now().UTC().Format("20060102-150405")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time_utc", "level", "event", "actor", "user", "protocol", "ip", "message"})
	for _, e := range entries {
		_ = cw.Write([]string{e.TS.UTC().Format(time.RFC3339), e.Level, e.Event, e.Actor, e.Username, e.Protocol, e.IP, e.Message})
	}
	cw.Flush()
}

// --- status ---

type poolStatus struct {
	Label  string `json:"label"` // the protocols of a site range, or "Group pool"
	Prefix string `json:"prefix"`
	Used   int    `json:"used"`
	Size   int    `json:"size"`
}
