package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/mesh"
	"vpngw/internal/policy"
	"vpngw/internal/portal"
	"vpngw/internal/tunnels"
)

// The mesh in the JSON API: the map, nodes, this node, links, networks,
// trace. Nothing here returns a PSK or a private key.

func (a *Admin) registerMeshAPI() {
	m := a.Mux
	on := func(h http.HandlerFunc) http.HandlerFunc {
		return a.api(func(w http.ResponseWriter, r *http.Request) {
			if a.Hooks.Tunnels == nil {
				apiError(w, http.StatusNotFound, "the mesh node does not run on this gateway")
				return
			}
			h(w, r)
		})
	}
	m.HandleFunc("GET /api/mesh/map", on(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.Hooks.Tunnels.Map()) }))
	m.HandleFunc("GET /api/mesh/map/stream", on(func(w http.ResponseWriter, r *http.Request) {
		stream(w, r, 3*time.Second, "map", func() (any, error) { return a.Hooks.Tunnels.Map(), nil })
	}))
	m.HandleFunc("PUT /api/mesh/positions", on(a.apiPositions))
	m.HandleFunc("GET /api/mesh/links/history", on(a.apiLinkHistory))
	m.HandleFunc("GET /api/mesh/paths", on(a.apiPaths))
	m.HandleFunc("GET /api/mesh/subjects", on(a.apiSubjects))
	m.HandleFunc("GET /api/mesh/trace", on(a.apiTrace))

	m.HandleFunc("GET /api/mesh/nodes", on(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.meshNodes()) }))
	m.HandleFunc("GET /api/mesh/self", on(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.meshSelf()) }))
	m.HandleFunc("PUT /api/mesh/self/exports", on(a.apiSetExports))
	m.HandleFunc("PUT /api/mesh/self/transit-gateway", on(a.apiSetTransitGateway))
	m.HandleFunc("GET /api/mesh/self/new-key", on(a.apiCheckNewKey))
	m.HandleFunc("POST /api/mesh/self/new-key", on(a.apiNewKey))
	m.HandleFunc("POST /api/mesh/self/restart", on(a.apiRestartNode))

	m.HandleFunc("GET /api/mesh/links", on(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.linksState()) }))
	m.HandleFunc("PUT /api/mesh/links/{name}", on(a.apiSaveLink))
	m.HandleFunc("DELETE /api/mesh/links/{name}", on(a.apiDeleteLink))
	m.HandleFunc("POST /api/mesh/links/{name}/toggle", on(a.apiToggleLink))
	m.HandleFunc("GET /api/mesh/links/{name}/remote", on(a.apiRemoteConfig))
	m.HandleFunc("POST /api/mesh/invites", on(a.apiInvite))
	m.HandleFunc("DELETE /api/mesh/invites/{key}", on(a.apiRevokeInvite))
	m.HandleFunc("POST /api/mesh/join", on(a.apiJoin))

	m.HandleFunc("GET /api/mesh/networks", on(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.meshNetworks(r.Context(), r.URL.Query().Get("nat") == "1"))
	}))
	m.HandleFunc("PUT /api/mesh/policy", on(a.apiSetPolicy))
}

// readBody decodes a JSON request body into v.
func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return false
	}
	return true
}

func msg(w http.ResponseWriter, text string) { writeJSON(w, map[string]string{"message": text}) }

func (a *Admin) auditMesh(r *http.Request, level, text string) {
	if a.Core != nil {
		a.Core.Audit(level, "admin.tunnels", a.actor(r), "", "", portal.ClientIP(r), text)
	}
}

// origin says where a setting's value comes from: env (fixed), admin (the
// panel) or default.
func (a *Admin) origin(key string) string {
	_, src := a.Cfg.Resolve(key)
	return string(src)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// --- map, history, paths, trace ---

func (a *Admin) apiPositions(w http.ResponseWriter, r *http.Request) {
	var pos map[string]tunnels.MapPos
	if !readBody(w, r, &pos) {
		return
	}
	if err := a.Hooks.Tunnels.SavePositions(pos); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *Admin) apiLinkHistory(w http.ResponseWriter, r *http.Request) {
	h, err := a.Hooks.Tunnels.NodeLinks(r.Context(), r.URL.Query().Get("node"))
	if err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}
	if h == nil {
		h = []tunnels.LinkHistory{}
	}
	writeJSON(w, map[string]any{"links": h})
}

func (a *Admin) apiPaths(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.URL.Query().Get("addr"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "not an address: "+r.URL.Query().Get("addr"))
		return
	}
	up, err := a.Hooks.Tunnels.UserPaths(r.Context(), r.URL.Query().Get("node"), addr)
	if err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, up)
}

func (a *Admin) apiSubjects(w http.ResponseWriter, r *http.Request) {
	s, err := a.Hooks.Tunnels.Subjects(r.Context(), r.URL.Query().Get("node"))
	if err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.Logins, s.Sources = orEmpty(s.Logins), orEmpty(s.Sources)
	writeJSON(w, s)
}

func (a *Admin) apiTrace(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	t, err := a.Hooks.Tunnels.Trace(r.Context(), q.Get("node"), tunnels.TraceQuery{Dst: strings.TrimSpace(q.Get("dst")),
		Login: strings.TrimSpace(q.Get("login")), Host: strings.TrimSpace(q.Get("host"))})
	if err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}
	if t.Exits == nil {
		t.Exits = []tunnels.TraceExit{}
	}
	if t.Steps == nil {
		t.Steps = []string{}
	}
	writeJSON(w, t)
}

// --- nodes ---

// apiNode is a node of the mesh, from its record.
type apiNode struct {
	Name      string              `json:"name"`
	Key       string              `json:"key"`
	Addr      string              `json:"addr,omitempty"` // overlay address
	Iface     string              `json:"iface,omitempty"`
	MTU       int                 `json:"mtu,omitempty"`
	Version   string              `json:"version,omitempty"`
	Self      bool                `json:"self,omitempty"`
	Neighbor  bool                `json:"neighbor,omitempty"`
	Reachable bool                `json:"reachable"`
	Hops      int                 `json:"hops,omitempty"`
	Cost      int                 `json:"cost,omitempty"`
	Via       string              `json:"via,omitempty"`
	Path      []string            `json:"path"`
	Exports   []tunnels.MapExport `json:"exports"`
	Exit      bool                `json:"exit,omitempty"`
	ACL       []string            `json:"acl"`
	AllowsUs  bool                `json:"allows_us"`
	Pools     []string            `json:"pools"`   // its VPN client ranges in use
	Transit   []string            `json:"transit"` // hosts routed through it
	Routed    []string            `json:"routed"`  // sources its networks see untranslated
	Links     []apiNodeLink       `json:"links"`
	Public    []string            `json:"public"` // how other nodes reach it
	Panel     string              `json:"panel,omitempty"`
	Updated   time.Time           `json:"updated,omitzero"`
	Rx        uint64              `json:"rx"`
	Tx        uint64              `json:"tx"`
	Sessions  int                 `json:"sessions"`
}

type apiNodeLink struct {
	Name  string  `json:"name,omitempty"`
	Key   string  `json:"key"`
	State string  `json:"state"`
	RTT   float64 `json:"rtt,omitempty"` // ms
	Loss  float64 `json:"loss,omitempty"`
	MTU   int     `json:"mtu,omitempty"`
}

func (a *Admin) meshNodes() []apiNode {
	t := a.Hooks.Tunnels
	exports := map[string][]tunnels.MapExport{}
	for _, n := range t.Map().Nodes {
		exports[n.Key] = n.Exports
	}
	st := t.Status()
	nodes := st.Nodes
	if len(nodes) == 0 { // the node does not run
		self := mesh.NodeStatus{Name: t.SiteName(), Key: st.PublicKey, Self: true, Reachable: true, AllowsUs: true, Exports: t.Exports(),
			ACL: t.ACL(), Sources: t.Sources()}
		if p, _ := t.NodeAddress(); p.IsValid() {
			self.Addr = p.Addr()
		}
		nodes = []mesh.NodeStatus{self}
	}
	out := make([]apiNode, 0, len(nodes))
	for _, s := range nodes {
		n := apiNode{Name: s.Name, Key: s.Key, Iface: s.Iface, MTU: s.MTU, Version: s.Version, Self: s.Self, Neighbor: s.Neighbor,
			Reachable: s.Reachable, Hops: s.Hops, Cost: s.Cost, Via: s.Via, Path: orEmpty(s.Path), Exports: exports[s.Key], Exit: s.Exit,
			ACL: orEmpty(s.ACL), AllowsUs: s.AllowsUs, Pools: prefixStrings(s.Sources.Pools), Transit: prefixStrings(s.Sources.Transit),
			Routed: prefixStrings(s.Sources.Routed), Links: []apiNodeLink{}, Public: orEmpty(s.Public), Panel: s.Panel, Updated: s.Updated,
			Rx: s.RxBytes, Tx: s.TxBytes, Sessions: s.Sessions}
		if s.Self {
			n.Panel = a.Cfg.PortalURL() + "/admin/"
			if a.Core != nil {
				n.Sessions = len(a.Core.Sessions())
			}
		}
		if n.Exports == nil {
			n.Exports = []tunnels.MapExport{}
			for _, p := range s.Exports {
				n.Exports = append(n.Exports, tunnels.MapExport{Prefix: p.String(), Role: "here"})
			}
		}
		if s.Addr.IsValid() {
			n.Addr = s.Addr.String()
		}
		for _, l := range s.Links {
			n.Links = append(n.Links, apiNodeLink{Name: l.Name, Key: l.Key, State: l.State, RTT: float64(l.RTT.Microseconds()) / 1000, Loss: l.Loss, MTU: l.MTU})
		}
		out = append(out, n)
	}
	return out
}

// apiSelf is this node: what it is, how it is reached, what it offers.
// The *From fields say where a setting comes from (env, admin, default).
type apiSelf struct {
	Name           string           `json:"name"`
	Key            string           `json:"key"`
	KeyFrom        string           `json:"key_from"` // env (TUNNEL_PRIVATE_KEY) or generated
	Running        bool             `json:"running"`
	Since          time.Time        `json:"since,omitzero"`
	Error          string           `json:"error,omitempty"`
	JoinError      string           `json:"join_error,omitempty"`
	Address        string           `json:"address"`
	AddressAuto    bool             `json:"address_auto"`
	Listen         []string         `json:"listen"`
	ListenSetting  string           `json:"listen_setting"`
	ListenFailed   []string         `json:"listen_failed"`
	Public         []string         `json:"public"`
	MTU            int              `json:"mtu"`
	Transport      string           `json:"transport"`
	Transit        uint64           `json:"transit"` // bytes passed on for other nodes
	Dropped        uint64           `json:"dropped"`
	Exports        []string         `json:"exports"`
	ExportsFrom    string           `json:"exports_from"`
	ACL            []string         `json:"acl"`
	ACLFrom        string           `json:"acl_from"`
	Routed         []string         `json:"routed"`
	RoutedFrom     string           `json:"routed_from"`
	LANRoutes      []apiLANRoute    `json:"lan_routes"`
	SourceRoutes   []apiSourceRoute `json:"source_routes"`
	RoutedProblems []string         `json:"routed_problems"`
	Pools          []string         `json:"pools"`
	TransitSources []string         `json:"transit_sources"`
	TransitGateway string           `json:"transit_gateway"`
	TransitGwFrom  string           `json:"transit_gateway_from"`
	TransitGwInfo  *gatewayInfoJSON `json:"transit_gateway_info,omitempty"`
	ExitNodes      []string         `json:"exit_nodes"` // nodes this one may use as internet exits
	TransitDomains *apiTransitNames `json:"transit_domains,omitempty"`
	Panel          string           `json:"panel"`
}

type gatewayInfoJSON struct {
	Desc    string `json:"desc"`
	Missing bool   `json:"missing,omitempty"`
}

type apiLANRoute struct {
	Sources  []string `json:"sources"`
	Via      string   `json:"via"`
	Dev      string   `json:"dev"`
	Networks []string `json:"networks"`
}

type apiSourceRoute struct {
	Prefix string `json:"prefix"`
	Dev    string `json:"dev"`
	Node   string `json:"node"`
}

type apiTransitNames struct {
	Include []string `json:"include"`
	Except  []string `json:"except,omitempty"`
	Via     string   `json:"via"`
	DNS     string   `json:"dns,omitempty"` // "" when VPN_DOMAIN_POOL is not usable
}

func (a *Admin) meshSelf() apiSelf {
	t := a.Hooks.Tunnels
	st := t.Status()
	addr, auto := t.NodeAddress()
	s := apiSelf{Name: t.SiteName(), Key: st.PublicKey, KeyFrom: "generated", Running: st.Running, Since: st.Since, Error: st.Error,
		JoinError: st.JoinError, Address: addr.String(), AddressAuto: auto, Listen: []string{}, ListenSetting: a.Cfg.Str("TUNNEL_LISTEN"),
		ListenFailed: orEmpty(st.Info.ListenFailed),
		Public:       []string{}, MTU: a.Cfg.Int("TUNNEL_MTU"), Transport: a.Cfg.Str("TUNNEL_TRANSPORT"), Transit: st.Info.Transit,
		Dropped: st.Info.Dropped, Exports: prefixStrings(t.Exports()), ExportsFrom: a.origin("TUNNEL_EXPORTS"), ACL: orEmpty(t.ACL()),
		ACLFrom: a.origin("TUNNEL_EXPORT_ACL"), Routed: prefixStrings(a.Cfg.RoutedSources()), RoutedFrom: a.origin("ROUTED_SOURCES"),
		LANRoutes: []apiLANRoute{}, SourceRoutes: []apiSourceRoute{}, RoutedProblems: orEmpty(t.RoutedProblems()),
		Pools: prefixStrings(t.Sources().Pools), TransitSources: prefixStrings(a.Cfg.TransitSources()),
		TransitGateway: a.Cfg.Str("TUNNEL_TRANSIT_GATEWAY"), TransitGwFrom: a.origin("TUNNEL_TRANSIT_GATEWAY"),
		ExitNodes: orEmpty(t.Exits()), Panel: a.Cfg.PortalURL() + "/admin/"}
	if t.KeyConfigured() {
		s.KeyFrom = "env"
	}
	for _, e := range st.Info.Listen {
		s.Listen = append(s.Listen, e.String())
	}
	for _, e := range t.PublicEndpoints() {
		s.Public = append(s.Public, e.String())
	}
	if len(s.Routed) > 0 {
		for _, l := range t.LANRoutes(a.Hooks.HostSource) {
			s.LANRoutes = append(s.LANRoutes, apiLANRoute{prefixStrings(l.Sources), l.Via.String(), l.Dev, prefixStrings(l.Networks)})
		}
	}
	for _, r := range t.SourceRoutes() {
		s.SourceRoutes = append(s.SourceRoutes, apiSourceRoute{r.Prefix.String(), r.Dev, r.Node})
	}
	if s.TransitGateway != "" {
		gi := a.gatewayInfo(s.TransitGateway)
		s.TransitGwInfo = &gatewayInfoJSON{gi.Desc, gi.Missing}
	}
	if doms := a.Cfg.TransitDomains(); len(doms) > 0 {
		dp := &policy.Profile{Domains: doms}
		td := &apiTransitNames{Include: dp.DomainLabels(), Except: dp.ExceptLabels(), Via: "the host's default gateway"}
		if gw := a.Cfg.TransitDomainsGateway(); gw != "" {
			td.Via = a.describeGateway(gw)
		}
		if _, dns := a.Cfg.DomainPool(); dns.IsValid() {
			td.DNS = dns.String()
		}
		s.TransitDomains = td
	}
	return s
}

// setExports saves what this node offers (TUNNEL_EXPORTS), to whom
// (TUNNEL_EXPORT_ACL) and the routed sources (ROUTED_SOURCES); a value set
// in the environment is left alone, routed nil too.
func (a *Admin) setExports(exports, acl string, routed *string, actor string) error {
	exports = strings.Join(config.SplitList(exports), " ")
	acl = strings.Join(config.SplitList(acl), " ")
	if _, err := tunnels.ParseExports(exports, a.pools()); err != nil {
		return fmt.Errorf("networks not saved: %w", err)
	}
	changes := map[string]*string{}
	if routed != nil {
		v := strings.Join(config.SplitList(*routed), " ")
		if err := config.ValidateSetting("ROUTED_SOURCES", v); err != nil {
			return fmt.Errorf("routed sources not saved: %w", err)
		}
		if _, env := a.Cfg.EnvValue("ROUTED_SOURCES"); !env {
			changes["ROUTED_SOURCES"] = &v
		}
	}
	if _, env := a.Cfg.EnvValue("TUNNEL_EXPORTS"); !env {
		changes["TUNNEL_EXPORTS"] = &exports
	}
	if _, env := a.Cfg.EnvValue("TUNNEL_EXPORT_ACL"); !env {
		changes["TUNNEL_EXPORT_ACL"] = &acl
	}
	for k, v := range changes {
		if err := a.Store.SetSetting(k, v, actor); err != nil {
			return err
		}
	}
	return a.Cfg.Apply(changes)
}

func (a *Admin) apiSetExports(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Exports string  `json:"exports"`
		ACL     string  `json:"acl"`
		Routed  *string `json:"routed"`
	}
	if !readBody(w, r, &in) {
		return
	}
	if err := a.setExports(in.Exports, in.ACL, in.Routed, a.actor(r)); err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	routed := ""
	if in.Routed != nil {
		routed = *in.Routed
	}
	a.auditMesh(r, "info", fmt.Sprintf("exports %q, for %q, routed sources %q", in.Exports, in.ACL, routed))
	msg(w, "The mesh is told what this node offers.")
}

// setTransitGateway sets TUNNEL_TRANSIT_GATEWAY: the internet exit of the
// hosts routed through this node ("" the host's default gateway).
func (a *Admin) setTransitGateway(gw, actor string) error {
	if _, env := a.Cfg.EnvValue("TUNNEL_TRANSIT_GATEWAY"); env {
		return errors.New("TUNNEL_TRANSIT_GATEWAY is set in the environment and cannot be changed here")
	}
	for _, n := range config.SplitList(strings.ReplaceAll(gw, ",", " ")) {
		if p, ok := a.Hooks.Tunnels.Find(n); !ok || !p.Exit {
			return fmt.Errorf("%s is no internet exit: choose nodes that export 0.0.0.0/0", n)
		}
	}
	if err := a.Store.SetSetting("TUNNEL_TRANSIT_GATEWAY", &gw, actor); err != nil {
		return err
	}
	return a.Cfg.Apply(map[string]*string{"TUNNEL_TRANSIT_GATEWAY": &gw})
}

func (a *Admin) apiSetTransitGateway(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Gateway []string `json:"gateway"` // nodes, balanced; none: the host's default gateway
	}
	if !readBody(w, r, &in) {
		return
	}
	gw := strings.Join(in.Gateway, ",")
	if err := a.setTransitGateway(gw, a.actor(r)); err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	desc := "the host's default gateway"
	if gw != "" {
		desc = strings.Join(in.Gateway, ", ")
	}
	a.auditMesh(r, "info", "internet of routed hosts via "+desc)
	msg(w, "Routed hosts now reach the internet via "+desc+".")
}

// apiCheckNewKey: what a new node key would mean for each neighbour.
func (a *Admin) apiCheckNewKey(w http.ResponseWriter, r *http.Request) {
	ch, err := a.Hooks.Tunnels.CheckNewKey(r.Context())
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, map[string]any{"neighbours": ch})
}

// apiNewKey replaces the node key; the neighbours with a link take the new
// one themselves.
func (a *Admin) apiNewKey(w http.ResponseWriter, r *http.Request) {
	pub, ch, err := a.Hooks.Tunnels.NewKey(r.Context())
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, "key not changed: "+err.Error())
		return
	}
	var told, hand []string
	for _, c := range ch {
		if c.OK {
			told = append(told, c.Name)
		} else {
			hand = append(hand, c.Name)
		}
	}
	text := "New public key " + pub + "."
	if len(told) > 0 {
		text += " Taken by " + strings.Join(told, ", ") + "."
	}
	if len(hand) > 0 {
		text += " Give it by hand to " + strings.Join(hand, ", ") + ": their links stay down until then."
	}
	a.auditMesh(r, "warn", "new tunnel node key "+pub+"; taken by "+orNone(told)+"; by hand: "+orNone(hand))
	writeJSON(w, map[string]any{"message": text, "key": pub, "neighbours": ch})
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func (a *Admin) apiRestartNode(w http.ResponseWriter, r *http.Request) {
	a.Hooks.Tunnels.Restart()
	if a.Core != nil {
		a.Core.Audit("info", "admin.restart", a.actor(r), "", "", portal.ClientIP(r), "restarted the tunnel node")
	}
	msg(w, "The tunnel node is restarting; links reconnect in a few seconds.")
}

// --- links ---

// apiLink is a neighbour of this node with the live state of the link.
type apiLink struct {
	Name        string            `json:"name"`
	PublicKey   string            `json:"public_key"`
	Endpoint    string            `json:"endpoint,omitempty"` // "": it connects to us
	Transport   string            `json:"transport,omitempty"`
	PSKSet      bool              `json:"psk_set"` // its own PSK, else TUNNEL_PSK or the one from joining
	Keepalive   int               `json:"keepalive,omitempty"`
	Disabled    bool              `json:"disabled,omitempty"`
	Source      string            `json:"source"` // admin (panel, join), auto (linked by itself) or env
	Iface       string            `json:"iface"`
	State       string            `json:"state"`            // up, degraded, down, waiting, disabled
	Around      []string          `json:"around,omitempty"` // not connected: the nodes traffic to it goes through, it last
	Connected   bool              `json:"connected"`
	From        string            `json:"from,omitempty"` // its address, when it connected to us
	InterfaceUp bool              `json:"interface_up"`
	MTU         int               `json:"mtu,omitempty"`
	PathMTU     int               `json:"path_mtu,omitempty"` // measured, when below the link's MTU
	RTT         float64           `json:"rtt,omitempty"`      // ms
	Loss        float64           `json:"loss,omitempty"`
	Direction   string            `json:"direction,omitempty"` // of the session in use: out (we connected), in
	Via         string            `json:"via,omitempty"`       // its transport
	UpSince     time.Time         `json:"up_since,omitzero"`
	LastUp      time.Time         `json:"last_up,omitzero"`
	DownSince   time.Time         `json:"down_since,omitzero"`
	Reconnects  uint64            `json:"reconnects,omitempty"`
	LastError   *apiReason        `json:"last_error,omitempty"`
	Endpoints   []apiLinkEndpoint `json:"endpoints"`
	Rx          uint64            `json:"rx"`
	Tx          uint64            `json:"tx"`
}

type apiReason struct {
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
}

type apiLinkEndpoint struct {
	Endpoint string     `json:"endpoint"`
	Current  bool       `json:"current,omitempty"`
	LastOK   time.Time  `json:"last_ok,omitzero"`
	Error    *apiReason `json:"error,omitempty"`
}

type apiReject struct {
	From      string    `json:"from"`
	Transport string    `json:"transport"`
	Kind      string    `json:"kind"`
	Reason    string    `json:"reason"`
	Key       string    `json:"key,omitempty"`
	Count     int       `json:"count"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

type apiInvite struct {
	Key       string    `json:"key"` // public half of the join key
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at,omitzero"`
	UsedBy    string    `json:"used_by,omitempty"`
}

type apiLinks struct {
	Node             string            `json:"node"`
	Links            []apiLink         `json:"links"`
	Rejects          []apiReject       `json:"rejects"`
	Refused          map[string]uint64 `json:"refused"`
	Invites          []apiInvite       `json:"invites"`
	CanInvite        bool              `json:"can_invite"`
	CannotInvite     string            `json:"cannot_invite,omitempty"` // why not
	InviteEndpoints  string            `json:"invite_endpoints"`        // suggested address for new nodes ("" none)
	JoinError        string            `json:"join_error,omitempty"`
	Listens          bool              `json:"listens"` // neighbours can connect to it
	Transports       []string          `json:"transports"`
	DefaultTransport string            `json:"default_transport"`
}

func reason(r *mesh.Reason) *apiReason {
	if r == nil {
		return nil
	}
	return &apiReason{r.Text, r.Err}
}

// listens reports whether this node accepts other nodes.
func (a *Admin) listens() bool {
	l, _ := a.Hooks.Tunnels.Listen()
	return len(l) > 0
}

func (a *Admin) linksState() apiLinks {
	t := a.Hooks.Tunnels
	st := t.Status()
	out := apiLinks{Node: t.SiteName(), Links: []apiLink{}, Rejects: []apiReject{}, Refused: st.Refused, Invites: []apiInvite{},
		JoinError: st.JoinError, Listens: a.listens(), Transports: []string{"udp", "aead", "tls"},
		DefaultTransport: a.Cfg.Str("TUNNEL_TRANSPORT")}
	if out.Refused == nil {
		out.Refused = map[string]uint64{}
	}
	pathOf := map[string][]string{}
	for _, n := range st.Nodes {
		if n.Reachable && len(n.Path) > 1 {
			pathOf[n.Key] = n.Path
		}
	}
	for _, p := range st.Peers {
		lv := p.Live
		l := apiLink{Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, Transport: p.Transport, PSKSet: p.PSK != "",
			Keepalive: p.Keepalive, Disabled: p.Disabled, Source: p.Source, Iface: p.Interface(), State: p.State, Connected: p.Connected,
			From: p.From, InterfaceUp: lv.InterfaceUp, MTU: lv.MTU, LastUp: lv.LastUp, DownSince: lv.DownSince, Reconnects: lv.Reconnects,
			LastError: reason(lv.LastError), Endpoints: []apiLinkEndpoint{}, Rx: lv.RxBytes, Tx: lv.TxBytes}
		if !p.Connected && !p.Disabled {
			l.Around = pathOf[p.PublicKey]
		}
		if p.Connected {
			l.RTT, l.Loss = float64(lv.RTT.Microseconds())/1000, lv.Loss
			for _, s := range lv.Links {
				if !s.Active {
					continue
				}
				l.Direction, l.Via, l.UpSince = s.Direction, s.Transport, s.Since
				if s.PathMTU > 0 && s.PathMTU < s.MTU {
					l.PathMTU = s.PathMTU
				}
			}
		}
		for _, e := range lv.Endpoints {
			l.Endpoints = append(l.Endpoints, apiLinkEndpoint{Endpoint: e.Endpoint.String(), Current: e.Current, LastOK: e.LastOK, Error: reason(e.Error)})
		}
		out.Links = append(out.Links, l)
	}
	for _, r := range st.Rejects {
		out.Rejects = append(out.Rejects, apiReject{r.From, r.Transport, r.Kind, r.Reason, r.Key, r.Count, r.First, r.Last})
	}
	why := t.CanInvite()
	out.CanInvite, out.CannotInvite = why == "", why
	out.InviteEndpoints = t.InviteEndpoints()
	for _, iv := range t.Invites() {
		out.Invites = append(out.Invites, apiInvite{Key: iv.JoinKey, State: iv.State, CreatedAt: iv.CreatedAt, CreatedBy: iv.CreatedBy,
			ExpiresAt: iv.ExpiresAt, UsedAt: iv.UsedAt, UsedBy: iv.UsedByName})
	}
	return out
}

// apiLinkForm adds or changes a link by hand (PUT /api/mesh/links/{name}).
// PSK "" keeps the saved one of an existing link.
type apiLinkForm struct {
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
	PSK       string `json:"psk"`
	Keepalive int    `json:"keepalive"`
	Disabled  bool   `json:"disabled"`
}

func (a *Admin) apiSaveLink(w http.ResponseWriter, r *http.Request) {
	t := a.Hooks.Tunnels
	var in apiLinkForm
	if !readBody(w, r, &in) {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if in.Keepalive < 0 {
		apiError(w, http.StatusUnprocessableEntity, "keepalive must be a number of seconds")
		return
	}
	p := tunnels.Peer{Name: name, PublicKey: strings.TrimSpace(in.PublicKey), Endpoint: strings.TrimSpace(in.Endpoint), Transport: in.Transport,
		PSK: in.PSK, Keepalive: in.Keepalive, Disabled: in.Disabled, Source: "admin"}
	old, exists := findPeer(t, name)
	if exists {
		if old.Source == "env" {
			apiError(w, http.StatusConflict, "link "+old.Name+" is set in the environment (TUNNEL_PEER_*) and cannot be changed here")
			return
		}
		p.Name = old.Name
		if p.PSK == "" {
			p.PSK = old.PSK
		}
		if old.Source == "auto" && p.PSK == "" {
			// Changed by hand it is a link like one made by joining: it keeps
			// its PSK and no longer follows the node's record.
			psk, err := t.AutoPSK(old.PublicKey)
			if err != nil {
				apiError(w, http.StatusInternalServerError, err.Error())
				return
			}
			p.PSK = psk
		}
	}
	if err := t.Validate(p); err != nil {
		apiError(w, http.StatusUnprocessableEntity, "link not saved: "+err.Error())
		return
	}
	if err := t.Save(p); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.auditMesh(r, "info", fmt.Sprintf("tunnel peer %s saved: endpoint %q", p.Name, p.Endpoint))
	msg(w, "Link "+p.Name+" saved and applied.")
}

// adminPeer finds a link added in the panel or made by itself; it answers
// itself otherwise.
func (a *Admin) adminPeer(w http.ResponseWriter, r *http.Request) (tunnels.Peer, bool) {
	p, ok := findPeer(a.Hooks.Tunnels, r.PathValue("name"))
	switch {
	case !ok:
		apiError(w, http.StatusNotFound, "no link "+r.PathValue("name"))
	case p.Source != "admin" && p.Source != "auto":
		apiError(w, http.StatusConflict, "link "+p.Name+" is set in the environment (TUNNEL_PEER_*) and cannot be changed here")
		ok = false
	}
	return p, ok
}

func (a *Admin) apiDeleteLink(w http.ResponseWriter, r *http.Request) {
	p, ok := a.adminPeer(w, r)
	if !ok {
		return
	}
	if a.Hooks.Tunnels.Relinks(p) {
		apiError(w, http.StatusConflict, "nodes of the mesh link with each other by themselves: "+p.Name+" is in the mesh, so a deleted link would come back. Disable it to keep the two nodes apart; delete it once "+p.Name+" has left the mesh.")
		return
	}
	if err := a.Hooks.Tunnels.Delete(p.Name); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.auditMesh(r, "info", "tunnel peer "+p.Name+" deleted")
	msg(w, "Link "+p.Name+" deleted.")
}

func (a *Admin) apiToggleLink(w http.ResponseWriter, r *http.Request) {
	p, ok := a.adminPeer(w, r)
	if !ok {
		return
	}
	p.Disabled = !p.Disabled
	if err := a.Hooks.Tunnels.Validate(p); err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.Hooks.Tunnels.Save(p); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := "enabled"
	if p.Disabled {
		state = "disabled"
	}
	a.auditMesh(r, "info", "tunnel peer "+p.Name+" "+state)
	msg(w, "Link "+p.Name+" "+state+".")
}

func (a *Admin) apiRemoteConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := findPeer(a.Hooks.Tunnels, r.PathValue("name"))
	if !ok {
		apiError(w, http.StatusNotFound, "no link "+r.PathValue("name"))
		return
	}
	writeJSON(w, map[string]string{"name": p.Name, "config": a.Hooks.Tunnels.RemoteConfig(p)})
}

func (a *Admin) apiInvite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TTL       string `json:"ttl"`       // a Go duration; default an hour
		Endpoints string `json:"endpoints"` // where the new node connects; default InviteEndpoints
	}
	if !readBody(w, r, &in) {
		return
	}
	ttl, err := time.ParseDuration(in.TTL)
	if err != nil || ttl <= 0 || ttl > 30*24*time.Hour {
		ttl = tunnels.DefaultInviteTTL
	}
	s, exp, err := a.Hooks.Tunnels.Invite(ttl, a.actor(r), in.Endpoints)
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, "no invitation: "+err.Error())
		return
	}
	a.auditMesh(r, "info", "created a mesh invitation valid until "+exp.UTC().Format(time.RFC3339))
	writeJSON(w, map[string]any{"join": s, "expires": exp})
}

func (a *Admin) apiRevokeInvite(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if err := a.Hooks.Tunnels.RevokeInvite(key); err != nil {
		apiError(w, http.StatusUnprocessableEntity, "not revoked: "+err.Error())
		return
	}
	a.auditMesh(r, "info", "revoked the mesh invitation with join key "+key)
	msg(w, "Invitation revoked.")
}

func (a *Admin) apiJoin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Join      string `json:"join"`
		Endpoints string `json:"endpoints"` // where to connect instead of the string's addresses
	}
	if !readBody(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	name, err := a.Hooks.Tunnels.Join(ctx, strings.TrimSpace(in.Join), in.Endpoints)
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, "not joined: "+err.Error())
		return
	}
	a.auditMesh(r, "info", "joined the mesh through node "+name)
	msg(w, "Linked with "+name+": this node is part of its mesh now.")
}

// --- networks ---

// apiNetwork is a network of the mesh with everyone offering it.
type apiNetwork struct {
	Prefix   string       `json:"prefix"`
	Internet bool         `json:"internet,omitempty"`
	Here     bool         `json:"here,omitempty"`  // this node offers it
	State    string       `json:"state"`           // here, used, backup, down, unused
	Offers   []apiOffer   `json:"offers"`          // by node name
	Exit     *apiExitPlan `json:"exit,omitempty"`  // where this node's clients leave for it
	Local    bool         `json:"local,omitempty"` // on this node's own routes, not through the mesh
}

// apiOffer is a node offering a network, and whether this node's clients
// keep their addresses there.
type apiOffer struct {
	Node      string `json:"node"`
	Self      bool   `json:"self,omitempty"`
	Reachable bool   `json:"reachable"`
	Hops      int    `json:"hops,omitempty"`
	Role      string `json:"role"` // as tunnels.MapExport
	Rule      string `json:"rule,omitempty"`
	// Ours: how this node's clients and routed hosts arrive there: routed
	// (own addresses), partly, nat (as that node's address); "" for the
	// internet (always translated) and this node's own networks.
	Ours   string   `json:"ours,omitempty"`
	Routed []string `json:"routed"` // the sources it keeps untranslated
	// Seen: how this node's clients and routed hosts are seen there (from
	// the records; asked from the node with ?nat=1).
	Seen []tunnels.SeenAs `json:"seen"`
	// Asked: Seen comes from the node's own answer.
	Asked bool `json:"asked,omitempty"`
}

// apiExitPlan is the exit order for a network under this node's rules.
type apiExitPlan struct {
	Rule       string          `json:"rule,omitempty"`
	Mode       string          `json:"mode,omitempty"` // pin, failover, balance; "" default
	Candidates []apiExitChoice `json:"candidates"`
	Others     []string        `json:"others"` // offered by these, left out by the rule
}

type apiExitChoice struct {
	Node    string `json:"node"`
	Self    bool   `json:"self,omitempty"`
	Up      bool   `json:"up"`
	Settled bool   `json:"settled"` // up long enough to take its clients back
	Hop     bool   `json:"hop,omitempty"`
	Clients int    `json:"clients"`
}

type apiNetworks struct {
	Node         string       `json:"node"`
	Networks     []apiNetwork `json:"networks"`
	Policy       string       `json:"policy"` // one rule per line
	PolicyFrom   string       `json:"policy_from"`
	Problems     []string     `json:"problems"` // of this gateway's rules
	GroupRules   []apiGroup   `json:"group_rules"`
	FailbackHold string       `json:"failback_hold"`
	Sources      []string     `json:"sources"` // this node's pools in use and routed hosts
	// NAT is every node's answer with ?nat=1: its LAN routes, routes back,
	// problems, or why it could not be asked.
	NAT []tunnels.NATInfo `json:"nat,omitempty"`
	// SeenProblems: routed offers the exporter routes back nowhere.
	SeenProblems []string `json:"seen_problems"`
}

type apiGroup struct {
	Rule     string   `json:"rule"`
	Groups   []string `json:"groups"`
	Problems []string `json:"problems"`
}

// coverage says how ranges ours are covered by routed: routed (all),
// partly, or nat (none).
func coverage(ours, routed []netip.Prefix) string {
	if len(ours) == 0 {
		return ""
	}
	all, some := true, false
	for _, o := range ours {
		in := false
		for _, r := range routed {
			if r.Bits() <= o.Bits() && r.Contains(o.Addr()) {
				in = true
			} else if o.Overlaps(r) {
				some = true
			}
		}
		all = all && in
		some = some || in
	}
	switch {
	case all:
		return "routed"
	case some:
		return "partly"
	}
	return "nat"
}

func (a *Admin) meshNetworks(ctx context.Context, nat bool) apiNetworks {
	t := a.Hooks.Tunnels
	src := t.Sources()
	ours := append(append([]netip.Prefix{}, src.Pools...), src.Transit...)
	out := apiNetworks{Node: t.SiteName(), Networks: []apiNetwork{}, Policy: strings.ReplaceAll(a.Cfg.Str("TUNNEL_POLICY"), "; ", "\n"),
		PolicyFrom: a.origin("TUNNEL_POLICY"), Problems: orEmpty(t.Planner().RuleProblems(t.Rules())), GroupRules: []apiGroup{},
		FailbackHold: a.Cfg.Dur("TUNNEL_FAILBACK_HOLD").String(), Sources: prefixStrings(ours), SeenProblems: orEmpty(t.ReturnProblems())}
	infos := map[string]*tunnels.NATInfo{}
	if nat {
		out.NAT = t.NAT(ctx)
		for i := range out.NAT {
			infos[strings.ToLower(out.NAT[i].Node)] = &out.NAT[i]
		}
	}
	for _, g := range a.groupRules() {
		out.GroupRules = append(out.GroupRules, apiGroup{g.Rule, g.Groups, orEmpty(g.Problems)})
	}

	by := map[string]*apiNetwork{}
	get := func(prefix string) *apiNetwork {
		if n := by[prefix]; n != nil {
			return n
		}
		n := &apiNetwork{Prefix: prefix, Offers: []apiOffer{}}
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Bits() == 0 {
			n.Internet = true
		}
		by[prefix] = n
		return n
	}
	routedOf := map[string][]netip.Prefix{}
	status := map[string]mesh.NodeStatus{}
	for _, s := range t.Status().Nodes {
		routedOf[s.Key] = s.Sources.Routed
		status[s.Key] = s
	}
	for _, n := range t.Map().Nodes {
		for _, e := range n.Exports {
			nw := get(e.Prefix)
			o := apiOffer{Node: n.Name, Self: n.Self, Reachable: n.Reachable, Hops: n.Hops, Role: e.Role, Rule: e.Rule,
				Routed: prefixStrings(routedOf[n.Key])}
			if !n.Self && !nw.Internet {
				o.Ours = coverage(ours, routedOf[n.Key])
			}
			o.Seen = []tunnels.SeenAs{}
			if st, ok := status[n.Key]; ok {
				if p, err := netip.ParsePrefix(e.Prefix); err == nil {
					info := infos[strings.ToLower(n.Name)]
					o.Seen, o.Asked = t.ExportSeen(st, p, info), info != nil && info.Error == ""
				}
			}
			if n.Self {
				nw.Here = true
			}
			nw.Offers = append(nw.Offers, o)
		}
	}
	clients := map[netip.Prefix]map[string]int{}
	if a.Hooks.ExitClients != nil {
		clients = a.Hooks.ExitClients()
	}
	for _, e := range t.Status().Exits {
		nw := get(e.Prefix.String())
		plan := &apiExitPlan{Rule: e.Rule, Mode: e.Mode, Candidates: []apiExitChoice{}, Others: orEmpty(e.Others)}
		for _, c := range e.Candidates {
			plan.Candidates = append(plan.Candidates, apiExitChoice{c.Name, c.Self, c.Up, c.Settled, c.Hop, clients[e.Prefix][c.Name]})
		}
		nw.Exit = plan
		nw.Local = e.Hop.Host
	}
	seenProblem := map[string]bool{}
	for _, p := range out.SeenProblems {
		seenProblem[p] = true
	}
	for _, nw := range by {
		for _, o := range nw.Offers {
			for _, x := range o.Seen {
				if !x.NoReturn {
					continue
				}
				p := fmt.Sprintf("%s keeps %s as it is towards %s but has no route back into this node for it: connections from its LAN to these addresses fail (replies to the clients' own connections still come back).", o.Node, x.Source, nw.Prefix)
				if !seenProblem[p] {
					seenProblem[p] = true
					out.SeenProblems = append(out.SeenProblems, p)
				}
			}
		}
	}
	for _, nw := range by {
		nw.State = networkState(nw)
		out.Networks = append(out.Networks, *nw)
	}
	sort.Slice(out.Networks, func(i, j int) bool {
		a, b := out.Networks[i], out.Networks[j]
		if a.Internet != b.Internet {
			return a.Internet
		}
		pa, ea := netip.ParsePrefix(a.Prefix)
		pb, eb := netip.ParsePrefix(b.Prefix)
		if ea != nil || eb != nil {
			return a.Prefix < b.Prefix
		}
		if c := pa.Addr().Compare(pb.Addr()); c != 0 {
			return c < 0
		}
		return pa.Bits() < pb.Bits()
	})
	return out
}

// networkState sums up what a network is for this node.
func networkState(n *apiNetwork) string {
	if n.Here {
		return "here"
	}
	backup, down := false, len(n.Offers) > 0
	for _, o := range n.Offers {
		switch o.Role {
		case "active", "balance":
			return "used"
		case "backup":
			backup = true
		}
		down = down && o.Role == "down"
	}
	switch {
	case backup:
		return "backup"
	case down:
		return "down"
	}
	return "unused"
}

func (a *Admin) apiSetPolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Policy string `json:"policy"`
	}
	if !readBody(w, r, &in) {
		return
	}
	if _, env := a.Cfg.EnvValue("TUNNEL_POLICY"); env {
		apiError(w, http.StatusConflict, "TUNNEL_POLICY is set in the environment and cannot be changed here")
		return
	}
	rules, err := policy.ParseRules(in.Policy)
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, "rules not saved: "+err.Error())
		return
	}
	text := policy.FormatRules(rules)
	if err := a.Store.SetSetting("TUNNEL_POLICY", &text, a.actor(r)); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.Cfg.Apply(map[string]*string{"TUNNEL_POLICY": &text}); err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	a.auditMesh(r, "info", fmt.Sprintf("exit rules %q", text))
	msg(w, "Exit rules applied: clients move to their new exits now.")
}
