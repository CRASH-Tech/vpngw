package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/core"
	"vpngw/internal/oidc"
	"vpngw/internal/secret"
	"vpngw/internal/store"
	"vpngw/internal/supervisor"
	"vpngw/internal/tlsmgr"
)

type netipPrefix = netip.Prefix

func slogLogger() *log.Logger { return log.New(slogWriter{}, "", 0) }

type healthHandler struct {
	st    *store.Store
	procs []*supervisor.Process
	oc    *oidc.Client
	core  *core.Core
	tls   *tlsmgr.Manager
}

// ServeHTTP reports liveness: database reachable and all enabled
// backends running (a backend restarting for less than a minute is tolerated).
func (h *healthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	res := map[string]any{"status": "ok"}
	code := http.StatusOK
	if err := h.st.Ping(ctx); err != nil {
		res["database"] = err.Error()
		code = http.StatusServiceUnavailable
	}
	procs := map[string]string{}
	for _, p := range h.procs {
		s := p.Status()
		if s.Running {
			procs[s.Name] = "running"
		} else {
			procs[s.Name] = "down"
		}
	}
	res["backends"] = procs
	if t, err := h.oc.Health(); err != nil {
		res["idp"] = "error"
	} else if !t.IsZero() {
		res["idp_last_ok"] = t.UTC().Format(time.RFC3339)
	}
	if code != http.StatusOK {
		res["status"] = "error"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(res)
}

func metricsAuth(cfg *config.Config, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		local := ip != nil && ip.IsLoopback()
		tok := cfg.Str("METRICS_TOKEN")
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !local && (tok == "" || !secret.Equal(auth, tok)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

// metrics renders Prometheus text exposition.
func (h *healthHandler) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	var b strings.Builder
	type agg struct {
		n       int
		in, out uint64
	}
	per := map[string]*agg{}
	for _, p := range config.Protocols {
		per[p] = &agg{}
	}
	for _, s := range h.core.Sessions() {
		if a, ok := per[s.Protocol]; ok {
			a.n++
			a.in += s.BytesIn
			a.out += s.BytesOut
		}
	}
	b.WriteString("# HELP vpngw_sessions Active VPN sessions.\n# TYPE vpngw_sessions gauge\n")
	for _, p := range config.Protocols {
		fmt.Fprintf(&b, "vpngw_sessions{protocol=%q} %d\n", p, per[p].n)
	}
	b.WriteString("# HELP vpngw_session_bytes Bytes of active sessions.\n# TYPE vpngw_session_bytes gauge\n")
	for _, p := range config.Protocols {
		fmt.Fprintf(&b, "vpngw_session_bytes{protocol=%q,direction=\"in\"} %d\n", p, per[p].in)
		fmt.Fprintf(&b, "vpngw_session_bytes{protocol=%q,direction=\"out\"} %d\n", p, per[p].out)
	}
	b.WriteString("# HELP vpngw_pool_used Allocated addresses per pool.\n# TYPE vpngw_pool_used gauge\n")
	for _, p := range config.Protocols {
		if pool := h.core.IPAM.Pool(p); pool != nil {
			fmt.Fprintf(&b, "vpngw_pool_used{protocol=%q} %d\nvpngw_pool_size{protocol=%q} %d\n", p, pool.Used(), p, pool.Size())
		}
	}
	b.WriteString("# HELP vpngw_backend_up Backend process running.\n# TYPE vpngw_backend_up gauge\n")
	for _, p := range h.procs {
		up := 0
		if p.Running() {
			up = 1
		}
		fmt.Fprintf(&b, "vpngw_backend_up{backend=%q} %d\n", p.Name, up)
	}
	if t, _ := h.oc.Health(); !t.IsZero() {
		fmt.Fprintf(&b, "# HELP vpngw_idp_last_success_timestamp_seconds Last successful IdP call.\n# TYPE vpngw_idp_last_success_timestamp_seconds gauge\nvpngw_idp_last_success_timestamp_seconds %d\n", t.Unix())
	}
	if users, err := h.st.UsersWithPassword(); err == nil {
		fmt.Fprintf(&b, "# HELP vpngw_users_with_password Users holding a VPN password.\n# TYPE vpngw_users_with_password gauge\nvpngw_users_with_password %d\n", len(users))
	}
	if i := h.tls.Info(); !i.NotAfter.IsZero() {
		fmt.Fprintf(&b, "# HELP vpngw_certificate_expiry_timestamp_seconds Server certificate expiry.\n# TYPE vpngw_certificate_expiry_timestamp_seconds gauge\nvpngw_certificate_expiry_timestamp_seconds %d\n", i.NotAfter.Unix())
	}
	fmt.Fprintf(&b, "# HELP vpngw_blocked_keys Logins/IPs blocked after failures.\n# TYPE vpngw_blocked_keys gauge\nvpngw_blocked_keys %d\n", len(h.core.Limiter().BlockedKeys()))
	_, _ = w.Write([]byte(b.String()))
}
