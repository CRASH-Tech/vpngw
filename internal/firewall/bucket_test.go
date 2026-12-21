package firewall

import (
	"net/netip"
	"testing"
)

// The buckets a 5.15 kernel gave these sources ("jhash ip saddr mod 64
// seed 0x7667", counted per bucket in a network namespace).
func TestHostBucketMatchesKernel(t *testing.T) {
	for addr, want := range map[string]int{
		"10.0.0.1": 58, "10.0.0.2": 28, "192.168.1.10": 29, "172.16.5.4": 29, "1.2.3.4": 55,
		"10.201.0.10": 7, "10.201.0.11": 29, "100.64.0.1": 15, "203.0.113.77": 36, "10.255.1.2": 1,
	} {
		if got := HostBucket(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: bucket %d, the kernel's %d", addr, got, want)
		}
	}
}
