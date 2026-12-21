package portal

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// RealClient takes the client's address from X-Forwarded-For when the
// request comes from one of TRUSTED_PROXIES (an Ingress controller): the
// rightmost address that is not a trusted proxy is the client. Everything
// that reads r.RemoteAddr (blocks, the journal, sessions, /metrics) then
// sees the client, not the proxy. From anyone else the header is ignored.
func (s *Server) RealClient(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if proxies := s.Cfg.TrustedProxies(); len(proxies) > 0 {
			if c, ok := forwardedClient(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), proxies); ok {
				r2 := r.Clone(r.Context())
				r2.RemoteAddr = net.JoinHostPort(c.String(), "0")
				r = r2
			}
		}
		h.ServeHTTP(w, r)
	})
}

// forwardedClient finds the client behind trusted proxies; ok is false when
// the peer is no trusted proxy or the header names no usable address.
func forwardedClient(remote string, xff []string, proxies []netip.Prefix) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !trusted(peer.Unmap(), proxies) {
		return netip.Addr{}, false
	}
	var hops []string
	for _, v := range xff {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return netip.Addr{}, false // a forged or broken chain: keep the peer
		}
		a = a.Unmap()
		if !trusted(a, proxies) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func trusted(a netip.Addr, proxies []netip.Prefix) bool {
	for _, p := range proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
