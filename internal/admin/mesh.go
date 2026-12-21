package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"vpngw/internal/portal"
	"vpngw/internal/tunnels"
)

// The mesh map (Mesh): nodes, links, the users of every node.

func (a *Admin) registerMesh() {
	m := a.Mux
	m.HandleFunc("GET /admin/mesh", a.RequireAdmin(a.meshPage))
	m.HandleFunc("GET /admin/mesh/stream", a.RequireAdmin(a.meshStream))
	m.HandleFunc("GET /admin/mesh/sessions", a.RequireAdmin(a.meshSessions))
	m.HandleFunc("GET /admin/mesh/links", a.RequireAdmin(a.meshLinks))
	m.HandleFunc("GET /admin/mesh/user", a.RequireAdmin(a.meshUser))
	m.HandleFunc("GET /admin/mesh/subjects", a.RequireAdmin(a.meshSubjects))
	m.HandleFunc("GET /admin/mesh/trace", a.RequireAdmin(a.meshTrace))
	m.HandleFunc("POST /admin/mesh/positions", a.RequireAdmin(a.meshPositions))
}

func (a *Admin) meshPage(w http.ResponseWriter, r *http.Request) {
	a.Render(w, r, http.StatusOK, "admin_mesh", &portal.Page{Title: "Mesh", Nav: "mesh", Data: map[string]any{
		"SiteName": a.Hooks.Tunnels.SiteName()}})
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// meshStream sends the map every 3 s.
func (a *Admin) meshStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		b, err := json.Marshal(a.Hooks.Tunnels.Map())
		if err != nil {
			slog.Error("mesh map", "err", err)
			return
		}
		if _, err := fmt.Fprintf(w, "event: map\ndata: %s\n\n", b); err != nil {
			return
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	}
}

// meshSessions lists the VPN sessions of every node.
func (a *Admin) meshSessions(w http.ResponseWriter, r *http.Request) {
	list, errs := a.Hooks.Tunnels.MeshSessions(r.Context())
	if list == nil {
		list = []tunnels.MeshSession{}
	}
	writeJSON(w, map[string]any{"sessions": list, "errors": errs})
}

// meshLinks returns the history of a node's links (?node=<key>).
func (a *Admin) meshLinks(w http.ResponseWriter, r *http.Request) {
	h, err := a.Hooks.Tunnels.NodeLinks(r.Context(), r.URL.Query().Get("node"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"links": h})
}

// meshUser returns a user's paths, from the node they are connected to
// (?node=<key>&addr=<pool address>).
func (a *Admin) meshUser(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddr(r.URL.Query().Get("addr"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad address"})
		return
	}
	up, err := a.Hooks.Tunnels.UserPaths(r.Context(), r.URL.Query().Get("node"), addr)
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, up)
}

// meshSubjects lists who can be traced at a node (?node=<key>).
func (a *Admin) meshSubjects(w http.ResponseWriter, r *http.Request) {
	s, err := a.Hooks.Tunnels.Subjects(r.Context(), r.URL.Query().Get("node"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, s)
}

// meshTrace traces a client's traffic from its ingress node
// (?node=<key>&dst=<address or name>&login=<login>|host=<address>).
func (a *Admin) meshTrace(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	t, err := a.Hooks.Tunnels.Trace(r.Context(), q.Get("node"), tunnels.TraceQuery{Dst: q.Get("dst"), Login: q.Get("login"), Host: q.Get("host")})
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, t)
}

// meshPositions saves where the operator put nodes: {"<key>": {"x":..,"y":..}}.
func (a *Admin) meshPositions(w http.ResponseWriter, r *http.Request) {
	var pos map[string]tunnels.MapPos
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&pos); err != nil {
		http.Error(w, "bad positions", http.StatusBadRequest)
		return
	}
	if err := a.Hooks.Tunnels.SavePositions(pos); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
