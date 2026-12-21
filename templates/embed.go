// Package templates embeds the templates of the daemons' config files.
package templates

import "embed"

// Config holds text/template sources of backend configuration files.
//
//go:embed config/*.tmpl
var Config embed.FS
