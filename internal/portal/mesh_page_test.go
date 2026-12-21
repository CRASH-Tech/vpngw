package portal

import (
	"html/template"
	"strings"
	"testing"
)

func TestMeshPageRenders(t *testing.T) {
	s := &Server{pages: map[string]*template.Template{}}
	if err := s.loadTemplates(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	p := &Page{Title: "Mesh", Nav: "mesh", Asset: "abc", Data: map[string]any{"SiteName": "gw"}}
	if err := s.pages["admin_mesh"].ExecuteTemplate(&b, "layout", p); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	for _, want := range []string{
		`id="mesh-map"`, `data-stream="/admin/mesh/stream"`, `src="/static/mesh.js?v=abc"`, "node <b>gw</b>",
		`id="mesh-users"`, `id="mesh-nets"`, `id="mesh-panel"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Error("inline script: the CSP forbids it")
	}
}
