// Package geoip tells the country of an address from an mmdb database:
// DB-IP's free IP to Country Lite, downloaded and renewed by the node
// itself (from DB-IP, else from a mirror), or the operator's own file or
// URL (GEOIP_DB).
package geoip

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Sources of the database (Status.Source).
const (
	SourceDBIP = "db-ip" // downloaded from DB-IP or its mirror
	SourceURL  = "url"   // downloaded from GEOIP_DB
	SourceFile = "file"  // GEOIP_DB
	SourceOff  = "off"
)

const (
	fileName = "dbip-country-lite.mmdb"
	urlName  = "url.mmdb"          // downloaded from GEOIP_DB
	maxAge   = 35 * 24 * time.Hour // a new DB-IP file comes out monthly
	retry    = 24 * time.Hour      // after a failed download, and while the file is old
	stale    = 60 * 24 * time.Hour // a database built this long ago is old
	maxSize  = 64 << 20
	fetchFor = 90 * time.Second // one download
)

// URL is DB-IP's download of a month ("2006-01"); a variable for tests.
var URL = func(month string) string {
	return "https://download.db-ip.com/free/dbip-country-lite-" + month + ".mmdb.gz"
}

// MirrorURL is the same database on jsDelivr (npm @ip-location-db, CC BY
// 4.0), for networks where DB-IP's own server is out of reach; it may lag
// behind.
var MirrorURL = "https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country-mmdb/dbip-country.mmdb"

// Status is where the countries come from.
type Status struct {
	Source string    `json:"source"`          // db-ip, url, file, off
	Built  time.Time `json:"built,omitzero"`  // the database's date
	From   string    `json:"from,omitempty"`  // where it was downloaded from
	Error  string    `json:"error,omitempty"` // why there is none, or why it is not renewed
}

// DB answers lookups from the database in use; its zero value knows no
// countries. Safe for concurrent use.
type DB struct {
	Dir    string                  // where the downloaded file is kept
	Client *http.Client            // nil: http.DefaultClient
	Audit  func(level, msg string) // a journal line (optional)
	now    func() time.Time        // tests
	mu     sync.RWMutex
	r      *maxminddb.Reader
	status Status
	cache  map[netip.Addr]string
	want   string // the URL the downloaded file in use is from (GEOIP_DB)
}

// Status says where the countries come from.
func (d *DB) Status() Status {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.status
}

// Country is the ISO 3166 code (upper case) of a public address; "" when
// it is private or special, unknown, or there is no database.
func (d *DB) Country(a netip.Addr) string {
	if d == nil {
		return ""
	}
	a = a.Unmap()
	if !a.IsValid() || Special(a) {
		return ""
	}
	d.mu.RLock()
	r := d.r
	cc, ok := d.cache[a]
	d.mu.RUnlock()
	if r == nil {
		return ""
	}
	if ok {
		return cc
	}
	var rec struct {
		Country struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Registered struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"registered_country"`
		Code string `maxminddb:"country_code"` // the mirror's layout
	}
	if err := r.Lookup(a).Decode(&rec); err == nil {
		cc = rec.Country.ISO
		if cc == "" {
			cc = rec.Code
		}
		if cc == "" {
			cc = rec.Registered.ISO
		}
		cc = strings.ToUpper(cc)
	}
	d.mu.Lock()
	if d.r == r {
		if len(d.cache) > 4096 {
			d.cache = nil
		}
		if d.cache == nil {
			d.cache = map[netip.Addr]string{}
		}
		d.cache[a] = cc
	}
	d.mu.Unlock()
	return cc
}

// CountryOf is Country of the host in "host", "host:port" or "[v6]:port";
// "" when it is not an address.
func (d *DB) CountryOf(s string) string {
	a, ok := ParseHost(s)
	if !ok {
		return ""
	}
	return d.Country(a)
}

// ParseHost is the address in "addr", "addr:port" or "[addr]:port".
func ParseHost(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32", "64:ff9b::/96"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Special reports addresses that belong to no country: private, shared
// (CGNAT), loopback, link-local, documentation, multicast.
func Special(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range special {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Use opens the database for setting (GEOIP_DB): "" the downloaded one,
// "off" none, an http(s) URL one downloaded from there, else a file of
// one's own. It returns how long until the downloaded one should be
// checked again (0: never).
func (d *DB) Use(ctx context.Context, setting string) time.Duration {
	setting = strings.TrimSpace(setting)
	switch {
	case strings.EqualFold(setting, "off"):
		d.swap(nil, Status{Source: SourceOff})
		return 0
	case strings.HasPrefix(setting, "https://") || strings.HasPrefix(setting, "http://"):
		return d.keep(ctx, SourceURL, filepath.Join(d.Dir, urlName), []string{setting}, setting)
	case setting != "":
		r, err := maxminddb.Open(setting)
		if err != nil {
			d.swap(nil, Status{Source: SourceFile, Error: fmt.Sprintf("GEOIP_DB: %v", err)})
			return 0
		}
		d.swap(r, Status{Source: SourceFile, Built: built(r)})
		return 0
	}
	now := d.clock().UTC()
	urls := []string{URL(now.Format("2006-01")), URL(now.AddDate(0, 0, -now.Day()).Format("2006-01")), MirrorURL}
	return d.keep(ctx, SourceDBIP, filepath.Join(d.Dir, fileName), urls, "")
}

// keep keeps the database downloaded from the first of urls that gives
// one at path in use (for want: the setting it is for); it returns when to
// look again.
func (d *DB) keep(ctx context.Context, source, path string, urls []string, want string) time.Duration {
	if cur := d.Status(); cur.Source != source || d.reader() == nil || d.want != want { // what was downloaded before
		from, _ := os.ReadFile(path + ".from")
		r, err := maxminddb.Open(path)
		switch {
		case err != nil:
			d.swap(nil, Status{Source: source, Error: "not downloaded yet"})
		case want != "" && string(from) != want: // from another URL
			_ = r.Close()
			d.swap(nil, Status{Source: source, Error: "not downloaded yet"})
		default:
			d.swap(r, Status{Source: source, Built: built(r), From: string(from)})
		}
		d.want = want
	}
	// A recent file is kept: a month, or a day when the database is old
	// (a mirror that lags, a month DB-IP has not put out).
	if st, err := os.Stat(path); err == nil && d.reader() != nil {
		age := d.clock().Sub(st.ModTime())
		keepFor := maxAge
		if b := d.Status().Built; !b.IsZero() && d.clock().Sub(b) > stale {
			keepFor = retry
		}
		if age < keepFor {
			return min(keepFor, keepFor-age+time.Minute)
		}
	}
	from, err := d.download(ctx, path, urls)
	if err != nil {
		s := d.Status()
		s.Error = "download: " + err.Error()
		d.mu.Lock()
		d.status = s
		d.mu.Unlock()
		slog.Warn("geoip: country database not downloaded", "err", err)
		if d.Audit != nil {
			d.Audit("warn", "Country database not downloaded: "+err.Error())
		}
		return retry
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		d.swap(nil, Status{Source: source, Error: err.Error()})
		return retry
	}
	d.swap(r, Status{Source: source, Built: built(r), From: from})
	slog.Info("geoip: country database downloaded", "from", from, "built", built(r).Format("2006-01-02"))
	if d.clock().Sub(built(r)) > stale {
		return retry
	}
	return maxAge
}

// Run keeps the database of setting() in use until ctx ends: it renews
// the downloaded one, and changed is signalled when the setting changes.
func (d *DB) Run(ctx context.Context, setting func() string, changed <-chan struct{}) {
	for {
		wait := d.Use(ctx, setting())
		var tick <-chan time.Time
		var t *time.Timer
		if wait > 0 {
			t = time.NewTimer(wait)
			tick = t.C
		}
		select {
		case <-ctx.Done():
		case <-tick:
		case <-changed:
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (d *DB) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

func (d *DB) reader() *maxminddb.Reader {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.r
}

func (d *DB) swap(r *maxminddb.Reader, s Status) {
	d.mu.Lock()
	old := d.r
	d.r, d.status, d.cache = r, s, nil
	d.mu.Unlock()
	if old != nil && old != r {
		// Lookups in flight hold the old reader a moment longer.
		time.AfterFunc(time.Minute, func() { _ = old.Close() })
	}
}

func built(r *maxminddb.Reader) time.Time {
	if r == nil || r.Metadata.BuildEpoch == 0 {
		return time.Time{}
	}
	return time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC()
}

// download fetches the first of urls that gives a database, never one
// built before the one at path, and puts it there; it returns where it
// came from. After a failure that is not an answer (the server is out of
// reach), the other URLs of the same server are skipped.
func (d *DB) download(ctx context.Context, path string, urls []string) (string, error) {
	c := d.Client
	if c == nil {
		c = &http.Client{Timeout: fetchFor}
	}
	var have time.Time
	if r, err := maxminddb.Open(path); err == nil {
		have = built(r)
		_ = r.Close()
	}
	var errs []error
	down := map[string]bool{} // servers out of reach
	for _, u := range urls {
		host := u
		if pu, err := neturl.Parse(u); err == nil {
			host = pu.Host
		}
		if down[host] {
			continue
		}
		answered, err := d.fetch(ctx, c, u, path, have)
		if err == nil {
			_ = os.WriteFile(path+".from", []byte(u), 0o644)
			return u, nil
		}
		if !answered {
			down[host] = true
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return "", errors.Join(errs...)
}

// fetch downloads url (an mmdb file, gzipped or not) to path when it
// opens and is not older than have; answered: the server answered.
func (d *DB) fetch(ctx context.Context, c *http.Client, url, path string, have time.Time) (answered bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "vpngw")
	resp, err := c.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return true, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body := bufio.NewReader(io.LimitReader(resp.Body, maxSize))
	var src io.Reader = body
	if magic, _ := body.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return true, fmt.Errorf("%s: %w", url, err)
		}
		src = zr
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return true, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return true, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(src, maxSize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", url, err) // cut off on the way
	}
	if n > maxSize {
		return true, fmt.Errorf("%s: larger than %d bytes", url, maxSize)
	}
	// Only a database that opens, and is not older, replaces the one there.
	r, err := maxminddb.Open(tmp.Name())
	if err != nil {
		return true, fmt.Errorf("%s: %w", url, err)
	}
	b := built(r)
	_ = r.Close()
	if !have.IsZero() && b.Before(have) {
		return true, fmt.Errorf("%s: built %s, older than the one there (%s)", url, b.Format("2006-01-02"), have.Format("2006-01-02"))
	}
	return true, os.Rename(tmp.Name(), path)
}
