package admin

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/portal"
)

// An export of the settings as a .env for declarative deployments (compose
// env_file, a Kubernetes Secret): every value that is not the default, the
// node key, and the neighbours from the database as TUNNEL_PEER_*. Secrets
// only when asked (?secrets=1); without them each is a comment saying it is
// set. Automatic values are comments: set, they would no longer move.

func (a *Admin) apiExportEnv(w http.ResponseWriter, r *http.Request) {
	secrets := r.URL.Query().Get("secrets") == "1"
	if sess := a.CurrentSession(r); secrets && (sess == nil || !sess.FreshAdmin(config.AdminMaxAuthAge)) {
		writeJSONStatus(w, http.StatusUnauthorized, apiErr{Error: "an export with secrets needs a recent sign-in", Login: "/login?prompt=login", Reauth: true})
		return
	}
	body := a.exportEnv(secrets)
	what := "exported the settings as .env"
	if secrets {
		what += " with secrets"
	}
	if a.Core != nil {
		level := "info"
		if secrets {
			level = "warn"
		}
		a.Core.Audit(level, "admin.settings", a.actor(r), "", "", portal.ClientIP(r), what)
	}
	name := "vpngw-" + a.Cfg.SiteName() + ".env"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(body))
}

func (a *Admin) exportEnv(secrets bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# vpngw %s, node %s, %s\n", a.Version, a.Cfg.SiteName(), time.Now().UTC().Format(time.RFC3339))
	b.WriteString("# Settings that are not at their default. Values set here are fixed: the panel cannot change them.\n")
	if !secrets {
		b.WriteString("# Secrets are left out (export with secrets to include them).\n")
	}
	group := ""
	for i := range config.Defs {
		d := &config.Defs[i]
		v, src := a.Cfg.Resolve(d.Key)
		line := ""
		switch {
		case src == config.SourceDefault && d.Key == "TUNNEL_PRIVATE_KEY" && a.Hooks.Tunnels != nil && !a.Hooks.Tunnels.KeyConfigured():
			// The generated node key: the node's identity in the mesh.
			if !secrets {
				line = "# TUNNEL_PRIVATE_KEY: generated (a secret, left out)"
			} else if k, err := a.Hooks.Tunnels.NodeKey(); err == nil {
				line = "TUNNEL_PRIVATE_KEY=" + envQuote(k) + "   # generated: keeps the node's identity"
			}
		case src == config.SourceDefault && d.Key == "METRICS_TOKEN" && a.Core != nil:
			// The generated token: Prometheus is configured with it.
			if !secrets {
				line = "# METRICS_TOKEN: generated (a secret, left out)"
			} else if t, err := a.Core.MetricsToken(); err == nil {
				line = "METRICS_TOKEN=" + envQuote(t) + "   # generated: Prometheus reads /metrics with it"
			}
		case src == config.SourceDefault:
			if auto, ok := a.autoValue(d.Key); ok && d.Kind != config.Secret {
				line = "# " + d.Key + ": automatic (" + auto + ")"
			}
		case d.Kind == config.Secret && !secrets:
			line = "# " + d.Key + ": set (a secret, left out)"
		default:
			line = d.Key + "=" + envQuote(v)
			if src == config.SourceEnv {
				if f, ok := a.Cfg.File(d.Key); ok {
					line = "# " + d.Key + ": read from " + f + " (" + d.Key + config.FileSuffix + ")"
				}
			}
		}
		if line == "" {
			continue
		}
		if d.Group != group {
			group = d.Group
			b.WriteString("\n# " + group + "\n")
		}
		b.WriteString(line + "\n")
	}
	if t := a.Hooks.Tunnels; t != nil {
		var peers []string
		for _, p := range t.Peers() {
			if p.Source == "env" {
				continue // in the environment already
			}
			pre := "TUNNEL_PEER_" + p.Name + "_"
			peers = append(peers, pre+"PUBLIC_KEY="+envQuote(p.PublicKey))
			if p.Endpoint != "" {
				peers = append(peers, pre+"ENDPOINT="+envQuote(p.Endpoint))
			}
			if p.Transport != "" {
				peers = append(peers, pre+"TRANSPORT="+envQuote(p.Transport))
			}
			if p.Disabled {
				peers = append(peers, pre+"DISABLED=true")
			}
			if p.Keepalive > 0 {
				peers = append(peers, pre+"KEEPALIVE="+strconv.Itoa(p.Keepalive))
			}
		}
		if len(peers) > 0 {
			b.WriteString("\n# Neighbours (links made in the panel or with join strings)\n")
			b.WriteString(strings.Join(peers, "\n") + "\n")
		}
	}
	return b.String()
}

var envPlain = regexp.MustCompile(`^[A-Za-z0-9_./:,@=+-]*$`)

// envQuote writes a value for a .env file: as it is when plain, else in
// single quotes (taken literally), else in double quotes with \, " and $
// escaped.
func envQuote(v string) string {
	switch {
	case envPlain.MatchString(v):
		return v
	case !strings.Contains(v, "'") && !strings.Contains(v, "\n"):
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$", "\n", `\n`)
	return `"` + r.Replace(v) + `"`
}
