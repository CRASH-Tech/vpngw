// Package ui serves the web UI (web/, Vue) built into the binary at /ui/.
package ui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// Base is where the UI lives; the Vite build and the router use the same.
const Base = "/ui/"

// Built reports whether this binary carries the UI.
func Built() bool {
	_, ok := assets()
	return ok
}

// Register serves the UI. page guards the HTML (a signed-in admin); the
// hashed assets are public and cached for good.
func Register(mux *http.ServeMux, page func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, Base, http.StatusMovedPermanently)
	})
	files, ok := assets()
	if !ok {
		mux.HandleFunc("GET /ui/", page(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("This build of vpngw has no web UI: build it with `make web`, then the binary with -tags embedui (make build does both).\n"))
		}))
		return
	}
	static := http.StripPrefix(strings.TrimSuffix(Base, "/"), http.FileServer(http.FS(files)))
	mux.HandleFunc("GET /ui/assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		static.ServeHTTP(w, r)
	})
	index, _ := fs.ReadFile(files, "index.html")
	mux.HandleFunc("GET /ui/", page(func(w http.ResponseWriter, r *http.Request) {
		// A file of the build (favicon), else the app: it routes the path itself.
		if name := strings.TrimPrefix(r.URL.Path, Base); name != "" && name != "index.html" && !strings.HasSuffix(name, "/") {
			if st, err := fs.Stat(files, path.Clean(name)); err == nil && !st.IsDir() {
				w.Header().Set("Cache-Control", "no-cache")
				static.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(index)
	}))
}
