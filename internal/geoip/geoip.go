// Package geoip tells the country of an address from an mmdb database:
// DB-IP's free IP to Country Lite, downloaded and renewed by the node
// itself, or a file of the operator's own (GEOIP_DB).
package geoip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Sources of the database (Status.Source).
const (
	SourceDBIP = "db-ip" // downloaded from DB-IP
	SourceFile = "file"  // GEOIP_DB
	SourceOff  = "off"
)

const (
	fileName = "dbip-country-lite.mmdb"
	maxAge   = 35 * 24 * time.Hour // a new DB-IP file comes out monthly
	retry    = 24 * time.Hour      // after a failed download
	maxSize  = 64 << 20
)

// URL is DB-IP's download of a month ("2006-01"); a variable for tests.
var URL = func(month string) string {
	return "https://download.db-ip.com/free/dbip-country-lite-" + month + ".mmdb.gz"
}

// Status is where the countries come from.
type Status struct {
	Source string    `json:"source"`          // db-ip, file, off
	Built  time.Time `json:"built,omitzero"`  // the database's date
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
	}
	if err := r.Lookup(a).Decode(&rec); err == nil {
		cc = rec.Country.ISO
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
// "off" none, else a file of one's own. It returns how long until the
// downloaded one should be checked again (0: never).
func (d *DB) Use(ctx context.Context, setting string) time.Duration {
	setting = strings.TrimSpace(setting)
	switch {
	case strings.EqualFold(setting, "off"):
		d.swap(nil, Status{Source: SourceOff})
		return 0
	case setting != "":
		r, err := maxminddb.Open(setting)
		if err != nil {
			d.swap(nil, Status{Source: SourceFile, Error: fmt.Sprintf("GEOIP_DB: %v", err)})
			return 0
		}
		d.swap(r, Status{Source: SourceFile, Built: built(r)})
		return 0
	}
	path := filepath.Join(d.Dir, fileName)
	cur := d.Status()
	if cur.Source != SourceDBIP || d.reader() == nil { // open what was downloaded before
		if r, err := maxminddb.Open(path); err == nil {
			d.swap(r, Status{Source: SourceDBIP, Built: built(r)})
		} else {
			d.swap(nil, Status{Source: SourceDBIP, Error: "not downloaded yet"})
		}
	}
	st, err := os.Stat(path)
	if err == nil {
		if age := d.clock().Sub(st.ModTime()); age < maxAge {
			return min(maxAge, maxAge-age+time.Minute)
		}
	}
	if err := d.download(ctx, path); err != nil {
		s := d.Status()
		s.Error = "download: " + err.Error()
		d.mu.Lock()
		d.status = s
		d.mu.Unlock()
		slog.Warn("geoip: country database not downloaded", "err", err)
		if d.Audit != nil {
			d.Audit("warn", "Country database (DB-IP) not downloaded: "+err.Error())
		}
		return retry
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		d.swap(nil, Status{Source: SourceDBIP, Error: err.Error()})
		return retry
	}
	d.swap(r, Status{Source: SourceDBIP, Built: built(r)})
	slog.Info("geoip: country database downloaded", "built", built(r).Format("2006-01-02"))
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

// download fetches this month's file, or last month's while this one is
// not out, and puts it at path.
func (d *DB) download(ctx context.Context, path string) error {
	c := d.Client
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	now := d.clock().UTC()
	var errs []error
	for _, m := range []time.Time{now, now.AddDate(0, 0, -now.Day())} {
		err := d.fetch(ctx, c, URL(m.Format("2006-01")), path)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (d *DB) fetch(ctx context.Context, c *http.Client, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vpngw")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, maxSize))
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), fileName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(zr, maxSize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	if n > maxSize {
		return fmt.Errorf("%s: larger than %d bytes", url, maxSize)
	}
	// Only a file that opens replaces the one there.
	r, err := maxminddb.Open(tmp.Name())
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	_ = r.Close()
	return os.Rename(tmp.Name(), path)
}
