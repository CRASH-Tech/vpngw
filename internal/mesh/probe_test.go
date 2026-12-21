package mesh

import (
	"testing"
	"time"
)

// runPMTU drives a search against a path that carries records up to pathMax
// (answers come back at once) and returns the result.
func runPMTU(t *testing.T, max, pathMax int) (int, int) {
	t.Helper()
	now := time.Unix(1000, 0)
	s := newPMTUSearch(max, now, 0)
	var seq uint32
	probes := 0
	for i := 0; i < 400 && !s.found; i++ {
		now = now.Add(time.Second)
		size, ok := s.next(now)
		if !ok {
			continue
		}
		probes++
		seq++
		s.pendingSeq = seq
		if size <= pathMax {
			s.answered(seq, size, now)
		}
	}
	if !s.found {
		t.Fatalf("max %d path %d: search did not end (lo %d hi %d)", max, pathMax, s.lo, s.hi)
	}
	return s.result, probes
}

func TestPMTUSearch(t *testing.T) {
	if got, probes := runPMTU(t, 1320, 1500); got != 1320 || probes != 1 {
		t.Fatalf("full MTU passes: got %d after %d probes, want 1320 after 1", got, probes)
	}
	for _, path := range []int{1200, 1000, 600} {
		got, _ := runPMTU(t, 1320, path)
		if got > path || got < path-pmtuStep {
			t.Fatalf("path %d: got %d", path, got)
		}
	}
}

// A single lost probe of a size that passes does not shrink the result.
func TestPMTUSearchToleratesLoss(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newPMTUSearch(1320, now, 0)
	size, _ := s.next(now)
	s.pendingSeq = 1
	_ = size // lost
	now = now.Add(3 * time.Second)
	size, ok := s.next(now) // the lost size is tried again
	if !ok || size != 1320 {
		t.Fatalf("retry: %d %v", size, ok)
	}
	s.pendingSeq = 2
	s.answered(2, size, now)
	if !s.found || s.result != 1320 {
		t.Fatalf("result %d found %v", s.result, s.found)
	}
}

// When the confirmed size stops passing, the search starts again below it;
// later a larger size is looked for again.
func TestPMTUSearchAdapts(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newPMTUSearch(1320, now, 0)
	s.next(now)
	s.pendingSeq = 1
	s.answered(1, 1320, now)
	path := 1100
	var seq uint32 = 1
	for i := 0; i < 2000; i++ {
		now = now.Add(time.Second)
		if i == 900 {
			path = 1320 // the path grows back
		}
		size, ok := s.next(now)
		if !ok {
			continue
		}
		seq++
		s.pendingSeq = seq
		if size <= path {
			s.answered(seq, size, now)
		}
		if i == 600 && (!s.found || s.result > 1100 || s.result < 1100-pmtuStep) {
			t.Fatalf("after shrinking: found %v result %d", s.found, s.result)
		}
	}
	if !s.found || s.result != 1320 {
		t.Fatalf("after growing back: found %v result %d", s.found, s.result)
	}
}

func TestProberLossAndState(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newProber(now, time.Second, 1320, false, 0)
	for i := 0; i < 20; i++ {
		now = now.Add(time.Second)
		seq := p.ping(now)
		if i%4 != 0 { // every fourth probe is lost
			p.pong(seq, now, now.Add(20*time.Millisecond))
		}
	}
	now = now.Add(3 * time.Second)
	if l := p.loss(now); l < 0.2 || l > 0.3 {
		t.Fatalf("loss %.2f, want 0.25", l)
	}
	if p.state(now) != StateDegraded {
		t.Fatal("25% loss must be degraded")
	}
	st := p.stats(now)
	if st.RTT != 20*time.Millisecond || st.SRTT != 20*time.Millisecond {
		t.Fatalf("rtt %v srtt %v", st.RTT, st.SRTT)
	}
	if d := p.silentFor(now); d != 3*time.Second-20*time.Millisecond {
		t.Fatalf("silent for %v", d)
	}
	// A duplicate or unknown answer changes nothing.
	p.pong(9999, now, now)
}

func TestParseEndpoints(t *testing.T) {
	eps, err := ParseEndpoints("vpn.example.com:444, tls://vpn2.example.com:8444 aead://[2001:db8::1]:443 :444", UDP)
	if err != nil {
		t.Fatal(err)
	}
	want := []Endpoint{{UDP, "vpn.example.com:444"}, {TLS, "vpn2.example.com:8444"}, {AEAD, "[2001:db8::1]:443"}, {UDP, "0.0.0.0:444"}}
	if len(eps) != len(want) {
		t.Fatalf("%v", eps)
	}
	for i := range want {
		if eps[i] != want[i] {
			t.Fatalf("%d: %v want %v", i, eps[i], want[i])
		}
	}
	for _, bad := range []string{"host", "quic://h:1", "h:0", "h:70000", "h:1 h:1"} {
		if _, err := ParseEndpoints(bad, UDP); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// A size found earlier is the result at once and is confirmed with the
// first probe; when it no longer passes, the search starts below it.
func TestPMTUSearchKnown(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newPMTUSearch(1320, now, 1200)
	if !s.found || s.result != 1200 {
		t.Fatalf("known size not taken: found %v result %d", s.found, s.result)
	}
	now = now.Add(time.Second)
	size, ok := s.next(now)
	if !ok || size != 1200 {
		t.Fatalf("first probe %d %v, want the known size", size, ok)
	}
	s.pendingSeq = 1
	s.answered(1, size, now)
	if !s.found || s.result != 1200 {
		t.Fatalf("confirmed: found %v result %d", s.found, s.result)
	}
	// The path got narrower: two losses of the known size start a search.
	s2 := newPMTUSearch(1320, now, 1200)
	for i := uint32(1); i <= 2; i++ {
		now = now.Add(3 * time.Second)
		if size, ok := s2.next(now); !ok || size != 1200 {
			t.Fatalf("probe %d: %d %v", i, size, ok)
		}
		s2.pendingSeq = i
	}
	now = now.Add(3 * time.Second)
	s2.next(now)
	if s2.found || s2.hi >= 1200 {
		t.Fatalf("lost twice: found %v hi %d", s2.found, s2.hi)
	}
	// A known size at or above the link MTU is no shortcut.
	if s3 := newPMTUSearch(1320, now, 1400); s3.found {
		t.Fatal("a known size above the link MTU was taken")
	}
}
