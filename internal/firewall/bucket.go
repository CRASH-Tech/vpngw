package firewall

import (
	"math/bits"
	"net/netip"
	"strconv"
)

// HostBucket returns the bucket the kernel puts a routed host in: what
// "jhash ip saddr mod 64 seed hashSeed" gives for its address (the Linux
// jhash of the 4 address bytes, scaled to the modulus as nft_jhash does).
func HostBucket(ip netip.Addr) int {
	k := ip.As4()
	a := uint32(0xdeadbeef) + 4 + hashSeed
	b, c := a, a
	a += uint32(k[3])<<24 | uint32(k[2])<<16 | uint32(k[1])<<8 | uint32(k[0])
	// __jhash_final
	c ^= b
	c -= bits.RotateLeft32(b, 14)
	a ^= c
	a -= bits.RotateLeft32(c, 11)
	b ^= a
	b -= bits.RotateLeft32(a, 25)
	c ^= b
	c -= bits.RotateLeft32(b, 16)
	a ^= c
	a -= bits.RotateLeft32(c, 4)
	b ^= a
	b -= bits.RotateLeft32(a, 14)
	c ^= b
	c -= bits.RotateLeft32(b, 24)
	return int(uint64(c) * buckets >> 32) // reciprocal_scale
}

// HostKey is the planner's key of a routed host: its bucket's.
func HostKey(ip netip.Addr) string { return hostKey(HostBucket(ip)) }

func hostKey(bucket int) string { return "host-" + strconv.Itoa(bucket) }
