// Package ui serves the web UI (web/, Vue) built into the binary: the user
// portal and sign-in at /, the admin panel at /admin/. The app routes its
// pages itself and asks the API who is signed in; the pages hold no data.
package ui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// Panel is where the admin panel lives; the router uses the same.
const Panel = "/admin/"

// Built reports whether this binary carries the UI.
func Built() bool {
	_, ok := assets()
	return ok
}

// Register serves the UI: every GET no other route takes gets the app (or a
// file of the build); the hashed assets are cached for good.
func Register(mux *http.ServeMux) {
	files, ok := assets()
	if !ok {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("This build of vpngw has no web UI: build it with `make web`, then the binary with -tags embedui (make build does both).\n"))
		})
		return
	}
	static := http.FileServer(http.FS(files))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		static.ServeHTTP(w, r)
	})
	index, _ := fs.ReadFile(files, "index.html")
	// "/" rather than "GET /": the API's catch-all /api/ takes every method.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		// A file of the build (favicon, licenses), else the app.
		if name := strings.TrimPrefix(r.URL.Path, "/"); name != "" && name != "index.html" && !strings.HasSuffix(name, "/") {
			if st, err := fs.Stat(files, path.Clean(name)); err == nil && !st.IsDir() {
				w.Header().Set("Cache-Control", "no-cache")
				static.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(index)
	})
}
