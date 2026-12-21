package portal

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"vpngw/internal/config"
)

func TestForwardedClient(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16"), netip.MustParsePrefix("10.0.0.1/32")}
	for _, c := range []struct {
		remote string
		xff    []string
		want   string
	}{
		{"10.244.1.5:4000", []string{"203.0.113.7"}, "203.0.113.7"},
		// The client may send its own header: only the hop the proxy added counts.
		{"10.244.1.5:4000", []string{"1.2.3.4, 203.0.113.7"}, "203.0.113.7"},
		// Chained trusted proxies are skipped.
		{"10.244.1.5:4000", []string{"203.0.113.7, 10.0.0.1"}, "203.0.113.7"},
		{"10.244.1.5:4000", []string{"203.0.113.7", "10.0.0.1"}, "203.0.113.7"},
		// Not from a trusted proxy: the header is ignored.
		{"198.51.100.1:4000", []string{"203.0.113.7"}, ""},
		{"10.244.1.5:4000", nil, ""},
		{"10.244.1.5:4000", []string{"garbage, 203.0.113.7, x"}, ""},
		{"[::ffff:10.244.1.5]:4000", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
	} {
		got, ok := forwardedClient(c.remote, c.xff, proxies)
		if c.want == "" {
			if ok {
				t.Errorf("%s %v: got %s, want none", c.remote, c.xff, got)
			}
			continue
		}
		if !ok || got.String() != c.want {
			t.Errorf("%s %v: got %s %v, want %s", c.remote, c.xff, got, ok, c.want)
		}
	}
}

func TestRealClient(t *testing.T) {
	s := &Server{Deps: Deps{Cfg: config.NewFromMap(map[string]string{"TRUSTED_PROXIES": "10.244.0.0/16"})}}
	var seen string
	h := s.RealClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = ClientIP(r) }))
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.244.3.3:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if seen != "203.0.113.9" {
		t.Fatalf("client %q, want 203.0.113.9", seen)
	}
	s.Cfg = config.NewFromMap(nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if seen != "10.244.3.3" {
		t.Fatalf("without trusted proxies: client %q, want the peer", seen)
	}
}
