package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/portal"
	"vpngw/internal/store"
)

// The Gateway pages of the panel: Services (daemons, the identity provider,
// the database, the certificate), Firewall, Settings and Configs.

func (a *Admin) registerGatewayAPI() {
	a.started = map[string]string{}
	for _, d := range config.Defs {
		a.started[d.Key], _ = a.Cfg.Resolve(d.Key)
	}
	m := a.Mux
	m.HandleFunc("GET /api/services", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.services(r.Context())) }))
	m.HandleFunc("POST /api/services/{name}/restart", a.api(a.apiRestartService))
	m.HandleFunc("POST /api/certificate", a.api(a.apiCertificate))
	m.HandleFunc("GET /api/firewall", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.firewall()) }))
	m.HandleFunc("GET /api/firewall/ruleset", a.api(a.apiRuleset))
	m.HandleFunc("POST /api/firewall/unblock", a.api(a.apiUnblock))
	m.HandleFunc("GET /api/settings", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.settingsView()) }))
	m.HandleFunc("PUT /api/settings", a.api(a.apiSettingsSave))
	m.HandleFunc("POST /api/restart", a.api(a.apiRestartGateway))
	m.HandleFunc("GET /api/configs", a.api(a.apiConfigs))
	m.HandleFunc("GET /api/configs/{name}", a.api(a.apiConfig))
	m.HandleFunc("PUT /api/configs/{name}", a.api(a.apiConfigSave))
	m.HandleFunc("DELETE /api/configs/{name}", a.api(a.apiConfigReset))
	m.HandleFunc("POST /api/configs/{name}/rebase", a.api(a.apiConfigRebase))
	m.HandleFunc("GET /api/settings/export", a.api(a.apiExportEnv))
	m.HandleFunc("GET /api/settings/metrics", a.api(a.apiMetricsURL))
}

// apiMetricsURL answers the URL Prometheus reads the metrics from, token
// included: a secret, so only after a recent sign-in, and journalled.
func (a *Admin) apiMetricsURL(w http.ResponseWriter, r *http.Request) {
	if sess := a.CurrentSession(r); sess == nil || !sess.FreshAdmin(config.AdminMaxAuthAge) {
		writeJSONStatus(w, http.StatusUnauthorized, apiErr{Error: "the metrics URL needs a recent sign-in", Login: "/login?prompt=login", Reauth: true})
		return
	}
	tok, err := a.Core.MetricsToken()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, src := a.Cfg.Resolve("METRICS_TOKEN")
	a.Core.Audit("warn", "admin.settings", a.actor(r), "", "", portal.ClientIP(r), "viewed the metrics URL")
	writeJSON(w, map[string]any{"url": a.Cfg.PortalURL() + "/metrics?token=" + url.QueryEscape(tok), "generated": src == config.SourceDefault})
}

// --- services ---

type serviceProc struct {
	Name     string    `json:"name"`
	Running  bool      `json:"running"`
	PID      int       `json:"pid,omitempty"`
	Since    time.Time `json:"since,omitzero"` // started
	Restarts int       `json:"restarts"`
	LastExit string    `json:"last_exit,omitempty"`
	Output   []string  `json:"output"` // the last lines it wrote
}

type serviceIdP struct {
	Issuer string    `json:"issuer"`
	LastOK time.Time `json:"last_ok,omitzero"`
	Error  string    `json:"error,omitempty"`
}

type serviceCert struct {
	Source      string    `json:"source"` // file, acme, self-signed, …
	Subject     string    `json:"subject"`
	Names       []string  `json:"names"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	Fingerprint string    `json:"fingerprint"`
	Error       string    `json:"error,omitempty"`
	Uncovered   []string  `json:"uncovered"` // endpoints it does not cover
	File        string    `json:"file"`      // watched: replacing it reloads every service
}

type endpointView struct {
	Host  string `json:"host"`
	Label string `json:"label,omitempty"`
}

// Services is what the Services page shows.
type Services struct {
	VPN         bool           `json:"vpn"`
	Processes   []serviceProc  `json:"processes"`
	IdP         *serviceIdP    `json:"idp,omitempty"`
	DBError     string         `json:"db_error,omitempty"`
	Certificate *serviceCert   `json:"certificate,omitempty"`
	Endpoints   []endpointView `json:"endpoints"`
	Problems    []Problem      `json:"problems"`
}

func (a *Admin) services(ctx context.Context) Services {
	out := Services{VPN: a.Cfg.VPNEnabled(), Processes: []serviceProc{}, Endpoints: []endpointView{}, Problems: []Problem{}}
	for _, p := range a.Processes {
		st := p.Status()
		sp := serviceProc{Name: st.Name, Running: st.Running, PID: st.PID, Restarts: st.Restarts, LastExit: st.LastExit, Output: st.LastLines}
		if st.Running {
			sp.Since = st.StartedAt
		}
		if sp.Output == nil {
			sp.Output = []string{}
		}
		out.Processes = append(out.Processes, sp)
	}
	if out.VPN && a.OIDC != nil {
		lastOK, err := a.OIDC.Health()
		out.IdP = &serviceIdP{Issuer: a.Cfg.Str("OIDC_ISSUER"), LastOK: lastOK}
		if err != nil {
			out.IdP.Error = err.Error()
		}
	}
	if a.Store != nil {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		if err := a.Store.Ping(c); err != nil {
			out.DBError = err.Error()
		}
		cancel()
	}
	if a.TLS != nil {
		i := a.TLS.Info()
		file := a.Cfg.Str("TLS_CERT_FILE")
		if file == "" {
			file = config.DataDir + "/tls/tls.crt"
		}
		out.Certificate = &serviceCert{Source: i.Source, Subject: i.Subject, Names: nonNil(i.DNSNames), Issuer: i.Issuer,
			NotBefore: i.NotBefore, NotAfter: i.NotAfter, Fingerprint: i.Fingerprint, Error: i.Error, Uncovered: nonNil(a.TLS.Uncovered()), File: file}
	}
	if out.VPN {
		for _, e := range a.Cfg.Endpoints() {
			out.Endpoints = append(out.Endpoints, endpointView{e.Host, e.Label})
		}
	}
	for _, p := range a.summary(ctx).Problems {
		if p.Page == "services" {
			out.Problems = append(out.Problems, p)
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *Admin) apiRestartService(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for _, p := range a.Processes {
		if p.Name == name {
			p.Restart()
			a.Core.Audit("info", "admin.restart", a.actor(r), "", "", portal.ClientIP(r), "restarted "+name)
			msg(w, name+" is restarting.")
			return
		}
	}
	apiError(w, http.StatusNotFound, "no service "+name)
}

// apiCertificate installs a certificate chain and its key, sent as a
// multipart form (fields or files cert and key).
func (a *Admin) apiCertificate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		apiError(w, http.StatusBadRequest, "send the certificate and the key as a multipart form: "+err.Error())
		return
	}
	cert, key := formPart(r.MultipartForm, "cert"), formPart(r.MultipartForm, "key")
	if len(cert) == 0 || len(key) == 0 {
		apiError(w, http.StatusBadRequest, "both the certificate chain and the private key are needed")
		return
	}
	if err := a.TLS.Upload(cert, key); err != nil {
		apiError(w, http.StatusBadRequest, "certificate rejected: "+err.Error())
		return
	}
	i := a.TLS.Info()
	a.Core.Audit("info", "admin.certificate", a.actor(r), "", "", portal.ClientIP(r),
		fmt.Sprintf("certificate uploaded: %s, valid until %s", strings.Join(i.DNSNames, ","), i.NotAfter.UTC().Format(time.RFC3339)))
	msg(w, "Certificate installed and reloaded in every service.")
}

// formPart is a form field, or the file uploaded under that name.
func formPart(f *multipart.Form, name string) []byte {
	if f == nil {
		return nil
	}
	if fh := f.File[name]; len(fh) > 0 {
		file, err := fh[0].Open()
		if err != nil {
			return nil
		}
		defer file.Close()
		b, _ := io.ReadAll(io.LimitReader(file, 1<<20))
		return b
	}
	if v := f.Value[name]; len(v) > 0 {
		return []byte(v[0])
	}
	return nil
}

// --- firewall ---

type fwCounter struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// fwBlock is a block after failed sign-ins: of a user (user:NAME), a VPN
// address (ip:), a panel address (portal:) or a metrics scraper (metrics:).
type fwBlock struct {
	Key      string    `json:"key"`
	Since    time.Time `json:"since"`
	Until    time.Time `json:"until"`
	Failures int       `json:"failures"`
	Logins   []string  `json:"logins"` // that failed, the last few
	Addrs    []string  `json:"addrs"`  // where from, the last few
}

func blockView(key string, b core.Block) fwBlock {
	return fwBlock{Key: key, Since: b.Since, Until: b.Until, Failures: b.Failures, Logins: orEmpty(b.Logins), Addrs: orEmpty(b.Addrs)}
}

type fwGateway struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"` // the route is in; false: the interface is missing
}

// Firewall is what the Firewall page shows.
type Firewall struct {
	Counters []fwCounter `json:"counters"`
	Blocks   []fwBlock   `json:"blocks"`
	Gateways []fwGateway `json:"gateways"`
	// Sessions of the core and those the firewall knows: a session the
	// firewall lacks has no traffic.
	Sessions        int      `json:"sessions"`
	FirewallMissing []string `json:"firewall_missing"`
	Ruleset         bool     `json:"ruleset"` // GET /api/firewall/ruleset answers
}

func (a *Admin) firewall() Firewall {
	out := Firewall{Counters: []fwCounter{}, Blocks: []fwBlock{}, Gateways: []fwGateway{}, FirewallMissing: []string{}, Ruleset: a.Hooks.FirewallRuleset != nil}
	if a.Hooks.FirewallCounters != nil {
		for k, v := range a.Hooks.FirewallCounters() {
			label := counterLabels[k]
			if label == "" {
				label = k
			}
			out.Counters = append(out.Counters, fwCounter{k, label, v[0], v[1]})
		}
		sort.Slice(out.Counters, func(i, j int) bool { return out.Counters[i].Label < out.Counters[j].Label })
	}
	for k, b := range a.Core.Limiter().BlockedKeys() {
		out.Blocks = append(out.Blocks, blockView(k, b))
	}
	sort.Slice(out.Blocks, func(i, j int) bool { return out.Blocks[i].Key < out.Blocks[j].Key })
	if a.Hooks.Gateways != nil {
		for g, ok := range a.Hooks.Gateways() {
			out.Gateways = append(out.Gateways, fwGateway{g, ok})
		}
		sort.Slice(out.Gateways, func(i, j int) bool { return out.Gateways[i].Name < out.Gateways[j].Name })
	}
	for _, s := range a.Core.Sessions() {
		out.Sessions++
		if a.Hooks.FirewallHasSession != nil && s.VPNIP.IsValid() && !a.Hooks.FirewallHasSession(s.VPNIP) {
			out.FirewallMissing = append(out.FirewallMissing, s.VPNIP.String())
		}
	}
	return out
}

func (a *Admin) apiRuleset(w http.ResponseWriter, r *http.Request) {
	if a.Hooks.FirewallRuleset == nil {
		apiError(w, http.StatusNotFound, "this gateway has no firewall")
		return
	}
	writeJSON(w, map[string]string{"ruleset": a.Hooks.FirewallRuleset()})
}

func (a *Admin) apiUnblock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if !readBody(w, r, &body) {
		return
	}
	if _, ok := a.Core.Limiter().BlockedKeys()[body.Key]; !ok {
		apiError(w, http.StatusNotFound, body.Key+" is not blocked")
		return
	}
	a.Core.Limiter().Unblock(body.Key)
	a.Core.Audit("info", "admin.unblock", a.actor(r), "", "", portal.ClientIP(r), "unblocked "+body.Key)
	msg(w, body.Key+" unblocked.")
}

// --- settings ---

// SettingView is a setting as the Settings page shows it. A secret's value
// is never sent: only whether it is set.
type SettingView struct {
	Key     string   `json:"key"`
	Title   string   `json:"title"`
	Section string   `json:"section"`
	Kind    string   `json:"kind"` // string, int, bool, duration, secret
	Choices []string `json:"choices,omitempty"`
	Help    string   `json:"help,omitempty"`
	Value   string   `json:"value"`
	Set     bool     `json:"set"` // has a value (secrets: the only thing said)
	Default string   `json:"default"`
	// Origin: env (fixed by the environment, read-only here), file (fixed:
	// read from KEY_FILE, named in File), panel, default, or auto (not set:
	// vpngw derives or generates the value, Auto says what is in use).
	Origin string `json:"origin"`
	File   string `json:"file,omitempty"`
	Auto   string `json:"auto,omitempty"`
	// Panel: the panel's value is kept but the environment's wins.
	Panel    *string `json:"panel,omitempty"`
	Required bool    `json:"required,omitempty"`
	// Restart: "gateway" (takes effect after a restart of the gateway),
	// "part" (its daemon or the mesh node restarts by itself), "".
	Restart string `json:"restart,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// autoValue is what vpngw uses for a setting that is not set, when it
// derives or generates it.
func (a *Admin) autoValue(key string) (string, bool) {
	t := a.Hooks.Tunnels
	switch key {
	case "TUNNEL_ADDRESS":
		if t != nil {
			p, _ := t.NodeAddress()
			return p.Addr().String() + ": derived from the node key once and kept; moves by itself if another node has it", true
		}
	case "TUNNEL_PRIVATE_KEY":
		if t != nil {
			return "generated and kept in the database; public key " + t.PublicKey(), true
		}
	case "TUNNEL_PUBLIC_ENDPOINTS":
		if t != nil {
			var eps []string
			for _, e := range t.PublicEndpoints() {
				eps = append(eps, e.String())
			}
			if len(eps) > 0 {
				return strings.Join(eps, ", ") + ": VPN_HOSTNAME with the listen ports", true
			}
		}
	case "VPN_HOSTNAME":
		if h := a.Cfg.Str("PORTAL_HOSTNAME"); h != "" {
			return h + ": PORTAL_HOSTNAME", true
		}
	case "NODE_NAME":
		return a.Cfg.SiteName() + ": the first label of VPN_HOSTNAME", true
	case "MASTER_KEY":
		return "generated in " + config.DataDir + "/master.key", true
	case "METRICS_TOKEN":
		return "generated and kept in the database; Advanced → Metrics shows the URL", true
	}
	return "", false
}

type settingSection struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	About string `json:"about"`
}

// SettingsView is the Settings page.
type SettingsView struct {
	Sections []settingSection `json:"sections"`
	Settings []SettingView    `json:"settings"`
	// Pending: settings changed since the gateway started that wait for its restart.
	Pending []string `json:"pending"`
	// CanRestart: POST /api/restart restarts the gateway here.
	CanRestart bool `json:"can_restart"`
}

var kindNames = map[config.Kind]string{config.String: "string", config.Int: "int", config.Bool: "bool", config.Duration: "duration", config.Secret: "secret"}

func (a *Admin) settingsView() SettingsView {
	out := SettingsView{Sections: []settingSection{}, Settings: []SettingView{}, Pending: a.pendingRestart(), CanRestart: a.Hooks.RestartGateway != nil}
	for _, s := range config.Sections {
		out.Sections = append(out.Sections, settingSection{s.ID, s.Title, s.About})
	}
	missing := map[string]bool{}
	for _, k := range a.Cfg.CheckRequired() {
		missing[k] = true
	}
	panel := a.panelValues()
	for i := range config.Defs {
		d := &config.Defs[i]
		v, src := a.Cfg.Resolve(d.Key)
		sv := SettingView{Key: d.Key, Title: d.Title(), Section: d.Section(), Kind: kindNames[d.Kind], Choices: d.Choices(), Help: d.Help,
			Value: v, Set: v != "", Default: d.Default, Required: d.Required}
		switch src {
		case config.SourceEnv:
			sv.Origin = "env"
			if f, ok := a.Cfg.File(d.Key); ok {
				sv.Origin, sv.File = "file", f
			}
			if p, ok := panel[d.Key]; ok && p != v {
				sv.Panel = &p
			}
		case config.SourceAdmin:
			sv.Origin = "panel"
		default:
			sv.Origin = "default"
			if auto, ok := a.autoValue(d.Key); ok {
				sv.Origin, sv.Auto = "auto", auto
			}
		}
		switch {
		case d.GatewayRestart():
			sv.Restart = "gateway"
		case d.Restart:
			sv.Restart = "part"
		}
		if missing[d.Key] {
			sv.Problem = "required: the gateway does not work without it"
		} else if err := config.Validate(d, v); err != nil {
			sv.Problem = err.Error()
		}
		if d.Kind == config.Secret {
			sv.Value, sv.Default = "", ""
			if sv.Panel != nil {
				set := "(set)"
				sv.Panel = &set
			}
		}
		out.Settings = append(out.Settings, sv)
	}
	return out
}

// panelValues are the values saved in the panel, also those the environment overrides.
func (a *Admin) panelValues() map[string]string {
	if a.Store == nil {
		return map[string]string{}
	}
	m, err := a.Store.Settings()
	if err != nil {
		return map[string]string{}
	}
	return m
}

// pendingRestart lists the settings that need a gateway restart and differ
// from what the gateway started with.
func (a *Admin) pendingRestart() []string {
	out := []string{}
	for i := range config.Defs {
		d := &config.Defs[i]
		if !d.GatewayRestart() {
			continue
		}
		if v, _ := a.Cfg.Resolve(d.Key); v != a.started[d.Key] {
			out = append(out, d.Key)
		}
	}
	return out
}

// settingsChange is PUT /api/settings: values to set and settings to put
// back to their default, checked and saved together.
type settingsChange struct {
	Set   map[string]string `json:"set"`
	Reset []string          `json:"reset"`
}

type settingsRefusal struct {
	Error  string            `json:"error"`
	Fields map[string]string `json:"fields"` // key → why
}

func (a *Admin) apiSettingsSave(w http.ResponseWriter, r *http.Request) {
	var body settingsChange
	if !readBody(w, r, &body) {
		return
	}
	changes, fields := a.settingsChanges(body)
	if len(fields) > 0 {
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeJSONStatus(w, http.StatusBadRequest, settingsRefusal{Error: "nothing saved: check " + strings.Join(keys, ", "), Fields: fields})
		return
	}
	if len(changes) == 0 {
		writeJSON(w, map[string]any{"message": "No changes.", "changed": []string{}, "pending": a.pendingRestart()})
		return
	}
	keys := make([]string, 0, len(changes))
	for k, v := range changes {
		if err := a.Store.SetSetting(k, v, a.actor(r)); err != nil {
			apiError(w, http.StatusInternalServerError, err.Error())
			return
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if err := a.Cfg.Apply(changes); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.Core.Audit("info", "admin.settings", a.actor(r), "", "", portal.ClientIP(r), "settings changed: "+strings.Join(keys, ", "))
	pending := a.pendingRestart()
	text := "Saved: " + strings.Join(keys, ", ") + "."
	if len(pending) > 0 {
		text += " Restart the gateway to apply " + strings.Join(pending, ", ") + "."
	}
	writeJSON(w, map[string]any{"message": text, "changed": keys, "pending": pending})
}

// settingsChanges checks a change as a whole: every key known and not fixed
// by the environment, every value valid. A value equal to the current one
// is no change.
func (a *Admin) settingsChanges(body settingsChange) (map[string]*string, map[string]string) {
	changes := map[string]*string{}
	fields := map[string]string{}
	fixed := func(k string) bool {
		if _, env := a.Cfg.EnvValue(k); env {
			fields[k] = "set in the environment: change it there"
			return true
		}
		return false
	}
	for _, k := range body.Reset {
		if _, ok := config.Lookup(k); !ok {
			fields[k] = "no such setting"
			continue
		}
		if fixed(k) {
			continue
		}
		if _, src := a.Cfg.Resolve(k); src == config.SourceAdmin {
			changes[k] = nil
		}
	}
	for k, v := range body.Set {
		d, ok := config.Lookup(k)
		if !ok {
			fields[k] = "no such setting"
			continue
		}
		if fixed(k) {
			continue
		}
		if _, both := changes[k]; both {
			fields[k] = "both set and reset"
			continue
		}
		v = strings.TrimSpace(v)
		if err := config.Validate(d, v); err != nil {
			fields[k] = err.Error()
			continue
		}
		if cur, _ := a.Cfg.Resolve(k); cur == v {
			continue
		}
		vv := v
		changes[k] = &vv
	}
	return changes, fields
}

func (a *Admin) apiRestartGateway(w http.ResponseWriter, r *http.Request) {
	if a.Hooks.RestartGateway == nil {
		apiError(w, http.StatusNotImplemented, "this gateway cannot restart itself")
		return
	}
	a.Core.Audit("warn", "admin.restart", a.actor(r), "", "", portal.ClientIP(r), "gateway restart requested")
	msg(w, "The gateway is restarting: every VPN session and mesh link drops and comes back in a moment.")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(500 * time.Millisecond) // the answer reaches the browser first
		a.Hooks.RestartGateway()
	}()
}

// --- configs ---

// ConfigView is a daemon's config file.
type ConfigView struct {
	Name       string    `json:"name"`
	Backend    string    `json:"backend"` // protocol
	Path       string    `json:"path"`
	Secret     bool      `json:"secret,omitempty"` // holds keys or passwords
	Overridden bool      `json:"overridden"`
	UpdatedAt  time.Time `json:"updated_at,omitzero"`
	UpdatedBy  string    `json:"updated_by,omitempty"`
	// Stale: the generated config changed since the override was made
	// (a setting, a new version): the override may miss that change.
	Stale bool `json:"stale,omitempty"`
}

// ConfigDetail is a config with its contents.
type ConfigDetail struct {
	ConfigView
	Generated string     `json:"generated"`
	Effective string     `json:"effective"` // what the daemon runs with
	Error     string     `json:"error,omitempty"`
	Diff      []diffLine `json:"diff"` // generated → effective, empty when they are equal
	// BaseDiff: how the generated config changed since the override was
	// made (old generated → generated); empty unless Stale.
	BaseDiff []diffLine `json:"base_diff"`
}

type diffLine struct {
	Op   string `json:"op"` // " ", "+", "-"
	Text string `json:"text"`
}

func (a *Admin) configView(name string) (ConfigView, bool) {
	f, ok := a.Configs.Get(name)
	if !ok {
		return ConfigView{}, false
	}
	v := ConfigView{Name: f.Name, Backend: f.Backend, Path: f.Path, Secret: f.Secret}
	if o, ok := a.override(name); ok {
		v.Overridden, v.UpdatedAt, v.UpdatedBy = true, o.UpdatedAt, o.UpdatedBy
		if o.Base != "" {
			gen, err := f.Generate()
			v.Stale = err == nil && gen != o.Base
		}
	}
	return v, true
}

func (a *Admin) override(name string) (store.ConfigOverride, bool) {
	ov, err := a.Store.ConfigOverrides()
	if err != nil {
		return store.ConfigOverride{}, false
	}
	o, ok := ov[name]
	return o, ok
}

// staleConfigs lists the overrides made against an older generated config.
func (a *Admin) staleConfigs() []ConfigView {
	var out []ConfigView
	if a.Configs == nil {
		return nil
	}
	for _, f := range a.Configs.Files() {
		if v, _ := a.configView(f.Name); v.Stale {
			out = append(out, v)
		}
	}
	return out
}

func (a *Admin) apiConfigs(w http.ResponseWriter, r *http.Request) {
	out := []ConfigView{}
	if a.Configs != nil {
		for _, f := range a.Configs.Files() {
			v, _ := a.configView(f.Name)
			out = append(out, v)
		}
	}
	writeJSON(w, map[string]any{"configs": out})
}

func (a *Admin) apiConfig(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	v, ok := a.configView(name)
	if !ok {
		apiError(w, http.StatusNotFound, "no config "+name)
		return
	}
	f, _ := a.Configs.Get(name)
	d := ConfigDetail{ConfigView: v, Diff: []diffLine{}, BaseDiff: []diffLine{}}
	gen, err := f.Generate()
	if err != nil {
		d.Error = "cannot generate it: " + err.Error()
	}
	d.Generated = gen
	if d.Effective, _, err = a.Configs.Effective(name); err != nil {
		d.Error = err.Error()
	}
	if d.Effective != d.Generated {
		d.Diff = diffLines(d.Generated, d.Effective)
	}
	if o, ok := a.override(name); ok && v.Stale {
		d.BaseDiff = diffLines(o.Base, d.Generated)
	}
	writeJSON(w, d)
}

func (a *Admin) apiConfigSave(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, ok := a.Configs.Get(name)
	if !ok {
		apiError(w, http.StatusNotFound, "no config "+name)
		return
	}
	var body struct {
		Content *string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || body.Content == nil {
		apiError(w, http.StatusBadRequest, "send {\"content\": \"…\"}")
		return
	}
	content := strings.ReplaceAll(*body.Content, "\r\n", "\n")
	gen, _ := f.Generate()
	over := &content
	if content == gen {
		over = nil // the same as generated: no override
	}
	if err := a.Store.SetConfigOverride(name, over, gen, a.actor(r)); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Core.Audit("info", "admin.config", a.actor(r), "", f.Backend, portal.ClientIP(r), "config "+name+" edited manually")
	a.restartFor(f.Backend)
	if over == nil {
		msg(w, name+" is the generated config again; "+config.ProtocolTitle(f.Backend)+" is restarting.")
		return
	}
	msg(w, "Saved. "+config.ProtocolTitle(f.Backend)+" is restarting with the new configuration.")
}

func (a *Admin) apiConfigReset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, ok := a.Configs.Get(name)
	if !ok {
		apiError(w, http.StatusNotFound, "no config "+name)
		return
	}
	if err := a.Store.SetConfigOverride(name, nil, "", a.actor(r)); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Core.Audit("info", "admin.config", a.actor(r), "", f.Backend, portal.ClientIP(r), "config "+name+" reset to generated")
	a.restartFor(f.Backend)
	msg(w, name+" is generated again; "+config.ProtocolTitle(f.Backend)+" is restarting.")
}

// apiConfigRebase keeps an override as it is against the current generated
// config: its changes were checked (no restart, nothing changes on disk).
func (a *Admin) apiConfigRebase(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, ok := a.Configs.Get(name)
	o, over := a.override(name)
	if !ok || !over {
		apiError(w, http.StatusNotFound, "no override of "+name)
		return
	}
	gen, err := f.Generate()
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, "cannot generate "+name+": "+err.Error())
		return
	}
	if err := a.Store.SetConfigOverride(name, &o.Content, gen, a.actor(r)); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Core.Audit("info", "admin.config", a.actor(r), "", f.Backend, portal.ClientIP(r), "override of "+name+" kept against the current generated config")
	msg(w, "The override of "+name+" is kept; it now counts as made against the current generated config.")
}

func (a *Admin) restartFor(backend string) {
	if a.Hooks.RestartBackend != nil {
		a.Hooks.RestartBackend(backend)
	}
}

// diffLines is a line diff of a and b (configs are small: an LCS table).
func diffLines(a, b string) []diffLine {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	n, m := len(al), len(bl)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else {
				dp[i][j] = max(dp[i+1][j], dp[i][j+1])
			}
		}
	}
	out := []diffLine{}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			out = append(out, diffLine{" ", al[i]})
			i++
			j++
		case i < n && (j == m || dp[i+1][j] >= dp[i][j+1]):
			out = append(out, diffLine{"-", al[i]})
			i++
		default:
			out = append(out, diffLine{"+", bl[j]})
			j++
		}
	}
	return out
}
