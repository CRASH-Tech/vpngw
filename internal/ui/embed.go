//go:build embedui

package ui

import (
	"embed"
	"io/fs"
)

// dist is the built web UI (web/, npm run build writes it here).
//
//go:embed all:dist
var dist embed.FS

func assets() (fs.FS, bool) {
	sub, err := fs.Sub(dist, "dist")
	return sub, err == nil
}
