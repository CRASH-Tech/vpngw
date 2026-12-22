package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- a minimal mmdb writer (IPv4, 24-bit records) for the tests ---

func ctrl(typ, size int) []byte {
	if typ <= 7 {
		return []byte{byte(typ<<5 | size)}
	}
	return []byte{byte(size), byte(typ - 7)}
}

func encStr(s string) []byte { return append(ctrl(2, len(s)), s...) }

func encUint(typ int, v uint64) []byte {
	var b []byte
	for v > 0 {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
	}
	return append(ctrl(typ, len(b)), b...)
}

type kv struct {
	k string
	v []byte
}

func encMap(pairs ...kv) []byte {
	out := ctrl(7, len(pairs))
	for _, p := range pairs {
		out = append(out, encStr(p.k)...)
		out = append(out, p.v...)
	}
	return out
}

// mmdb makes a database of prefix → country.
func mmdb(t *testing.T, countries map[string]string, built time.Time) []byte {
	t.Helper()
	type child struct {
		kind int // 0 empty, 1 node, 2 data
		v    int
	}
	nodes := [][2]child{{}}
	var data []byte
	for p, cc := range countries {
		pfx := netip.MustParsePrefix(p)
		off := len(data)
		data = append(data, encMap(kv{"country", encMap(kv{"iso_code", encStr(cc)})})...)
		ip := binary.BigEndian.Uint32(pfx.Addr().AsSlice())
		n := 0
		for i := 0; i < pfx.Bits(); i++ {
			bit := int(ip>>(31-i)) & 1
			if i == pfx.Bits()-1 {
				nodes[n][bit] = child{2, off}
				break
			}
			if nodes[n][bit].kind != 1 {
				nodes = append(nodes, [2]child{})
				nodes[n][bit] = child{1, len(nodes) - 1}
			}
			n = nodes[n][bit].v
		}
	}
	count := len(nodes)
	var out []byte
	rec := func(c child) []byte {
		v := count
		switch c.kind {
		case 1:
			v = c.v
		case 2:
			v = count + 16 + c.v
		}
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	for _, n := range nodes {
		out = append(out, rec(n[0])...)
		out = append(out, rec(n[1])...)
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, encMap(
		kv{"node_count", encUint(6, uint64(count))},
		kv{"record_size", encUint(5, 24)},
		kv{"ip_version", encUint(5, 4)},
		kv{"database_type", encStr("DBIP-Country-Lite")},
		kv{"languages", ctrl(11, 0)},
		kv{"binary_format_major_version", encUint(5, 2)},
		kv{"binary_format_minor_version", encUint(5, 0)},
		kv{"build_epoch", encUint(9, uint64(built.Unix()))},
		kv{"description", encMap()},
	)...)
	return out
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

var testDB = map[string]string{"81.198.0.0/16": "lv", "8.8.8.0/24": "US"}

func at(s string) netip.Addr { return netip.MustParseAddr(s) }

// --- tests ---

func TestSpecial(t *testing.T) {
	for _, s := range []string{"10.1.2.3", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.20.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"} {
		if !Special(at(s)) {
			t.Errorf("%s not special", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "95.165.4.233", "2a00:1450::1", "::ffff:8.8.8.8"} {
		if Special(at(s)) {
			t.Errorf("%s special", s)
		}
	}
}

func TestParseHost(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4": "1.2.3.4", "1.2.3.4:444": "1.2.3.4", "[2a00::1]:444": "2a00::1", "2a00::1": "2a00::1", "[::ffff:1.2.3.4]:1": "1.2.3.4"} {
		a, ok := ParseHost(in)
		if !ok || a.String() != want {
			t.Errorf("ParseHost(%q) = %v %v, want %s", in, a, ok, want)
		}
	}
	for _, in := range []string{"", "vpn.example.com:444", "vpn.example.com"} {
		if _, ok := ParseHost(in); ok {
			t.Errorf("ParseHost(%q) ok", in)
		}
	}
}

func TestCountryFromFile(t *testing.T) {
	dir := t.TempDir()
	built := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(dir, "own.mmdb")
	if err := os.WriteFile(path, mmdb(t, testDB, built), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &DB{Dir: dir}
	if d.Country(at("8.8.8.8")) != "" {
		t.Fatal("a country without a database")
	}
	if wait := d.Use(context.Background(), path); wait != 0 {
		t.Errorf("own file: renew after %v", wait)
	}
	st := d.Status()
	if st.Source != SourceFile || st.Error != "" || !st.Built.Equal(built) {
		t.Errorf("status %+v", st)
	}
	for addr, want := range map[string]string{"8.8.8.8": "US", "81.198.7.1": "LV", "1.1.1.1": "", "10.0.0.1": "", "2a00::1": "", "::ffff:8.8.8.8": "US"} {
		if got := d.Country(at(addr)); got != want {
			t.Errorf("Country(%s) = %q, want %q", addr, got, want)
		}
		if got := d.Country(at(addr)); got != want { // from the cache
			t.Errorf("cached Country(%s) = %q, want %q", addr, got, want)
		}
	}
	if d.CountryOf("8.8.8.8:51820") != "US" || d.CountryOf("vpn.example.com:444") != "" {
		t.Error("CountryOf")
	}
	d.Use(context.Background(), "off")
	if d.Country(at("8.8.8.8")) != "" || d.Status().Source != SourceOff {
		t.Error("off still answers")
	}
	d.Use(context.Background(), filepath.Join(dir, "missing.mmdb"))
	if st := d.Status(); st.Source != SourceFile || !strings.Contains(st.Error, "GEOIP_DB") {
		t.Errorf("missing file: %+v", st)
	}
}

func TestDownload(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	file := gz(mmdb(t, testDB, now))
	var hits atomic.Int32
	var current atomic.Bool // this month's file is out
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/2026-11" || r.URL.Path == "/2026-12" && current.Load() {
			_, _ = w.Write(file)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old, oldMirror := URL, MirrorURL
	URL = func(m string) string { return srv.URL + "/" + m }
	MirrorURL = srv.URL + "/mirror"
	defer func() { URL, MirrorURL = old, oldMirror }()

	dir := t.TempDir()
	var journal []string
	d := &DB{Dir: dir, now: func() time.Time { return now }, Audit: func(_, msg string) { journal = append(journal, msg) }}
	// This month's file is not out yet: last month's.
	if wait := d.Use(context.Background(), ""); wait != maxAge {
		t.Errorf("renew after %v", wait)
	}
	if st := d.Status(); st.Source != SourceDBIP || st.Error != "" || st.From != srv.URL+"/2026-11" || d.Country(at("8.8.8.8")) != "US" {
		t.Fatalf("after the download: %+v", st)
	}
	if hits.Load() != 2 {
		t.Errorf("%d requests, want 2", hits.Load())
	}
	// Fresh: nothing downloaded, a new node opens the file there.
	if err := os.Chtimes(filepath.Join(dir, fileName), now, now); err != nil {
		t.Fatal(err)
	}
	d2 := &DB{Dir: dir, now: func() time.Time { return now.Add(time.Hour) }}
	if wait := d2.Use(context.Background(), ""); wait <= 0 || wait > maxAge {
		t.Errorf("fresh file: renew after %v", wait)
	}
	if hits.Load() != 2 || d2.Country(at("81.198.1.1")) != "LV" || d2.Status().From != srv.URL+"/2026-11" {
		t.Errorf("fresh file: %d requests, %q", hits.Load(), d2.Country(at("81.198.1.1")))
	}
	// Old: downloaded again; this month's is out now.
	current.Store(true)
	d2.now = func() time.Time { return now.Add(40 * 24 * time.Hour) }
	if err := os.Chtimes(filepath.Join(dir, fileName), now, now); err != nil {
		t.Fatal(err)
	}
	if wait := d2.Use(context.Background(), ""); wait != maxAge || hits.Load() != 4 { // 2027-01 is not out
		t.Errorf("old file: renew after %v, %d requests", wait, hits.Load())
	}
	// A failed download keeps the database in use and says why.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) })
	if err := os.Chtimes(filepath.Join(dir, fileName), now, now); err != nil {
		t.Fatal(err)
	}
	d2.Audit = d.Audit
	if wait := d2.Use(context.Background(), ""); wait != retry {
		t.Errorf("failed: retry after %v", wait)
	}
	if st := d2.Status(); !strings.Contains(st.Error, "503") || d2.Country(at("8.8.8.8")) != "US" {
		t.Errorf("failed: %+v, %q", st, d2.Country(at("8.8.8.8")))
	}
	if len(journal) != 1 {
		t.Errorf("journal %q", journal)
	}
	// Garbage is not taken.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(gz([]byte("not a database"))) })
	if wait := d2.Use(context.Background(), ""); wait != retry || d2.Country(at("8.8.8.8")) != "US" {
		t.Errorf("garbage: retry after %v", wait)
	}
	// No file and no download: no countries, the reason.
	d3 := &DB{Dir: t.TempDir(), now: func() time.Time { return now }}
	d3.Use(context.Background(), "")
	if st := d3.Status(); st.Source != SourceDBIP || st.Error == "" || d3.Country(at("8.8.8.8")) != "" {
		t.Errorf("nothing: %+v", st)
	}
}

// The real database, when one is at hand: GEOIP_TEST_DB=path.
func TestRealDB(t *testing.T) {
	path := os.Getenv("GEOIP_TEST_DB")
	if path == "" {
		t.Skip("GEOIP_TEST_DB not set")
	}
	d := &DB{}
	d.Use(context.Background(), path)
	if got := d.Country(at("8.8.8.8")); got != "US" {
		t.Errorf("8.8.8.8: %q (%+v)", got, d.Status())
	}
	if got := d.Country(at("2a00:1450:4001::1")); got == "" {
		t.Errorf("an IPv6 address: no country")
	}
}

// DB-IP out of reach: the mirror (no gzip there), checked again daily while
// it is old; an older database never replaces a newer one.
func TestMirror(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	mirror := mmdb(t, testDB, now.AddDate(0, -6, 0))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(mirror)
	}))
	defer srv.Close()
	old, oldMirror := URL, MirrorURL
	URL = func(m string) string { return "http://127.0.0.1:1/" + m } // refused
	MirrorURL = srv.URL + "/mirror"
	defer func() { URL, MirrorURL = old, oldMirror }()

	dir := t.TempDir()
	d := &DB{Dir: dir, now: func() time.Time { return now }}
	if wait := d.Use(context.Background(), ""); wait != retry {
		t.Errorf("an old database: look again after %v", wait)
	}
	if st := d.Status(); st.From != MirrorURL || st.Error != "" || d.Country(at("8.8.8.8")) != "US" || hits.Load() != 1 {
		t.Fatalf("from the mirror: %+v, %d requests", d.Status(), hits.Load())
	}
	// The next day: DB-IP first again, then the mirror.
	d.now = func() time.Time { return now.Add(25 * time.Hour) }
	if err := os.Chtimes(filepath.Join(dir, fileName), now, now); err != nil {
		t.Fatal(err)
	}
	d.Use(context.Background(), "")
	if hits.Load() != 2 {
		t.Errorf("%d requests, want 2", hits.Load())
	}
	// A newer file there stays.
	newer := filepath.Join(dir, fileName)
	if err := os.WriteFile(newer, mmdb(t, map[string]string{"8.8.8.0/24": "CA"}, now), 0o644); err != nil {
		t.Fatal(err)
	}
	d2 := &DB{Dir: dir, now: func() time.Time { return now.Add(40 * 24 * time.Hour) }}
	if err := os.Chtimes(newer, now, now); err != nil {
		t.Fatal(err)
	}
	if wait := d2.Use(context.Background(), ""); wait != retry {
		t.Errorf("refused: retry after %v", wait)
	}
	if st := d2.Status(); !strings.Contains(st.Error, "older") || d2.Country(at("8.8.8.8")) != "CA" {
		t.Errorf("an older download replaced a newer file: %+v %q", st, d2.Country(at("8.8.8.8")))
	}
}

// GEOIP_DB as a URL: downloaded from there; another URL downloads again.
func TestOwnURL(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cc := strings.TrimPrefix(r.URL.Path, "/")
		_, _ = w.Write(gz(mmdb(t, map[string]string{"8.8.8.0/24": cc}, now)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	d := &DB{Dir: dir, now: func() time.Time { return now }}
	if wait := d.Use(context.Background(), srv.URL+"/DE"); wait != maxAge {
		t.Errorf("renew after %v", wait)
	}
	if st := d.Status(); st.Source != SourceURL || st.From != srv.URL+"/DE" || d.Country(at("8.8.8.8")) != "DE" {
		t.Fatalf("%+v %q", st, d.Country(at("8.8.8.8")))
	}
	d.Use(context.Background(), srv.URL+"/FR")
	if d.Country(at("8.8.8.8")) != "FR" {
		t.Errorf("another URL: %q", d.Country(at("8.8.8.8")))
	}
	// A new node with the same setting opens the file there.
	d2 := &DB{Dir: dir, now: func() time.Time { return now }}
	srv.Close()
	d2.Use(context.Background(), srv.URL+"/FR")
	if d2.Country(at("8.8.8.8")) != "FR" {
		t.Errorf("kept file: %q (%+v)", d2.Country(at("8.8.8.8")), d2.Status())
	}
}
