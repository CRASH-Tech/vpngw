//go:build !embedui

package ui

import "io/fs"

// Without the embedui tag the binary has no web UI: Go builds and tests do
// not need Node.
func assets() (fs.FS, bool) { return nil, false }
