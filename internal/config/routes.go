package config

import (
	"net/netip"

	"vpngw/internal/policy"
)

// TooManyExclusions is why AnyConnect and IKEv2 refuse a login whose
// routes do not fit their limits without covering a network the user
// excluded (the portal warns on save with the same words).
const TooManyExclusions = "too many exclusions for AnyConnect and IKEv2: merge them or use OpenVPN"

// AnyConnectRoutes are the Framed-Routes of an AnyConnect session (none:
// everything through the VPN). They travel in one RADIUS packet (4096
// bytes), so they stay within 3000 bytes too. ok is false when they do
// not fit without covering a network the user excluded.
func AnyConnectRoutes(p *policy.Profile) (routes []netip.Prefix, widened, ok bool) {
	return policy.Fit(policy.SplitRoutes(p.Routes()), AnyConnectRouteLimit, 3000, p.Keep)
}

// IKEv2Selectors are the traffic selectors of an IKEv2 session
// (0.0.0.0/0 for a full tunnel); the Windows script and the strongSwan
// profile route the same networks. ok as for AnyConnectRoutes.
func IKEv2Selectors(p *policy.Profile) (ts []netip.Prefix, widened, ok bool) {
	return policy.Fit(policy.SplitRoutes(p.Allow), IKEv2RouteLimit, 0, p.Keep)
}

// FitsAnyConnectIKEv2 reports whether a profile's routes fit AnyConnect
// and IKEv2.
func FitsAnyConnectIKEv2(p *policy.Profile) bool {
	_, _, a := AnyConnectRoutes(p)
	_, _, i := IKEv2Selectors(p)
	return a && i
}
