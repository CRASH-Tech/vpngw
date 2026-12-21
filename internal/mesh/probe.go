package mesh

import (
	"sync"
	"time"
)

// Link states.
const (
	StateUp       = "up"       // answers probes, low loss
	StateDegraded = "degraded" // answers, but loses probes or answered late
	StateDown     = "down"     // no link
	StateWaiting  = "waiting"  // no link, the site connects to us
)

const (
	probeSlots     = 64               // probes remembered for loss
	lossWindow     = 30 * time.Second // loss is counted over this window...
	lossGrace      = 2 * time.Second  // ...for probes sent at least this long ago
	degradedLoss   = 0.05             // loss above this: degraded
	pmtuMin        = 576              // assumed to pass on every path
	pmtuStep       = 8                // search precision
	pmtuWait       = 2 * time.Second  // a size probe without answer this long is lost
	pmtuRecheck    = time.Minute      // confirm the found size this often
	pmtuGrowEvery  = 10 * time.Minute // look for a larger size this often
	pmtuLostTimes  = 2                // losses of the same size before it counts as too large
	firstPongGrace = 2                // probe intervals before "no answer yet" is degraded
)

type probeSlot struct {
	seq  uint32
	sent time.Time
	got  bool
}

// prober keeps the probe statistics of one link. Times are passed in, so the
// logic is tested without a network.
type prober struct {
	mu       sync.Mutex
	interval time.Duration
	started  time.Time
	seq      uint32
	slots    [probeSlots]probeSlot
	lastPong time.Time
	rtt      time.Duration // last
	srtt     time.Duration // smoothed (1/8)

	pmtu *pmtuSearch // nil: not searched (stream transports)
}

// newProber: known is a path MTU found earlier (0: none), see newPMTUSearch.
func newProber(now time.Time, interval time.Duration, maxMTU int, searchMTU bool, known int) *prober {
	p := &prober{interval: interval, started: now}
	if searchMTU {
		p.pmtu = newPMTUSearch(maxMTU, now, known)
	}
	return p
}

// ping records a probe being sent and returns its sequence number.
func (p *prober) ping(now time.Time) uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	p.slots[p.seq%probeSlots] = probeSlot{seq: p.seq, sent: now}
	return p.seq
}

// pong records an answer to an ordinary probe sent at sent.
func (p *prober) pong(seq uint32, sent, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.slots[seq%probeSlots]
	if s.seq != seq || s.got {
		return // too old or a duplicate
	}
	s.got = true
	rtt := now.Sub(sent)
	if rtt < 0 {
		rtt = 0
	}
	p.rtt = rtt
	if p.srtt == 0 {
		p.srtt = rtt
	} else {
		p.srtt += (rtt - p.srtt) / 8
	}
	if now.After(p.lastPong) {
		p.lastPong = now
	}
}

// silentFor is how long the link has not answered (since it started if it
// never did).
func (p *prober) silentFor(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	last := p.lastPong
	if last.IsZero() {
		last = p.started
	}
	return now.Sub(last)
}

// loss is the share of probes lost among those sent in the window (old
// enough for their answer to have arrived).
func (p *prober) loss(now time.Time) float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lossLocked(now)
}

func (p *prober) lossLocked(now time.Time) float64 {
	sent, lost := 0, 0
	for _, s := range p.slots {
		if s.seq == 0 || now.Sub(s.sent) < lossGrace || now.Sub(s.sent) > lossWindow {
			continue
		}
		sent++
		if !s.got {
			lost++
		}
	}
	if sent == 0 {
		return 0
	}
	return float64(lost) / float64(sent)
}

// state is up or degraded (a dead link is closed, not reported).
func (p *prober) state(now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lossLocked(now) > degradedLoss {
		return StateDegraded
	}
	last := p.lastPong
	if last.IsZero() {
		last = p.started
	}
	if now.Sub(last) > time.Duration(firstPongGrace+1)*p.interval {
		return StateDegraded
	}
	return StateUp
}

type probeStats struct {
	RTT, SRTT time.Duration
	Loss      float64
	LastPong  time.Time
	PathMTU   int // 0 = not measured
	Searching bool
}

func (p *prober) stats(now time.Time) probeStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := probeStats{RTT: p.rtt, SRTT: p.srtt, Loss: p.lossLocked(now), LastPong: p.lastPong}
	if p.pmtu != nil {
		st.PathMTU, st.Searching = p.pmtu.result, !p.pmtu.found
	}
	return st
}

// pmtuNext returns the record size to probe now, if any.
func (p *prober) pmtuNext(now time.Time) (int, uint32, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pmtu == nil {
		return 0, 0, false
	}
	size, ok := p.pmtu.next(now)
	if !ok {
		return 0, 0, false
	}
	p.seq++
	p.pmtu.pendingSeq = p.seq
	return size, p.seq, true
}

// pmtuPong records the answer to a size probe.
func (p *prober) pmtuPong(seq uint32, size int, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pmtu != nil {
		p.pmtu.answered(seq, size, now)
	}
}

// pathMTU is the MTU the path carries (the link MTU until measured).
func (p *prober) pathMTU() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pmtu == nil || p.pmtu.result == 0 {
		return 0
	}
	return p.pmtu.result
}

// pmtuSearch finds the largest record that crosses the path, by bisection
// between pmtuMin and the link MTU. It starts with the link MTU (on most
// paths it passes at once), confirms the result every minute and looks for a
// larger one every ten. A size counts as too large only after it was lost
// twice, so ordinary loss does not shrink the MTU.
type pmtuSearch struct {
	max     int
	lo, hi  int  // lo passes; sizes above hi do not
	found   bool // lo is the result (searching otherwise)
	triedHi bool // hi was probed in this search
	result  int  // the last result; 0 until the first one

	pending     int // size in flight; 0 = none
	pendingSeq  uint32
	pendingSent time.Time
	lostSize    int // size lost last time and how often in a row
	lostTimes   int
	nextCheck   time.Time
	nextGrow    time.Time
}

// newPMTUSearch starts a search up to max. A size found earlier below max
// (known) is taken as the result at once and confirmed with the first
// probe; a larger one is looked for as usual, every ten minutes.
func newPMTUSearch(max int, now time.Time, known int) *pmtuSearch {
	s := &pmtuSearch{max: max, lo: pmtuMin, hi: max}
	if known >= pmtuMin && known < max {
		s.found, s.result, s.lo = true, known, known
		s.nextCheck, s.nextGrow = now, now.Add(pmtuGrowEvery)
	}
	return s
}

// next decides the size to probe now (false: wait).
func (s *pmtuSearch) next(now time.Time) (int, bool) {
	if s.pending != 0 {
		if now.Sub(s.pendingSent) < pmtuWait {
			return 0, false
		}
		s.lost(s.pending, now)
	}
	var size int
	switch {
	case !s.found:
		switch {
		case s.lostSize != 0:
			size = s.lostSize // once more before believing it is too large
		case !s.triedHi:
			size, s.triedHi = s.hi, true // the largest candidate first
		default:
			size = (s.lo + s.hi + 1) / 2
		}
	case now.After(s.nextGrow) && s.result < s.max:
		s.found, s.lo, s.hi, s.triedHi = false, s.result, s.max, false
		return s.next(now)
	case now.After(s.nextCheck):
		size = s.result
	default:
		return 0, false
	}
	s.pending, s.pendingSent = size, now
	return size, true
}

func (s *pmtuSearch) lost(size int, now time.Time) {
	s.pending = 0
	if s.lostSize == size {
		s.lostTimes++
	} else {
		s.lostSize, s.lostTimes = size, 1
	}
	if s.lostTimes < pmtuLostTimes {
		return
	}
	s.lostSize, s.lostTimes = 0, 0
	if s.found {
		// The confirmed size no longer passes: search below it.
		s.found, s.lo, s.hi, s.triedHi = false, pmtuMin, size-1, false
		return
	}
	s.hi = size - 1
	s.settle(now)
}

func (s *pmtuSearch) answered(seq uint32, size int, now time.Time) {
	if s.pending == 0 || seq != s.pendingSeq {
		return
	}
	s.pending = 0
	if s.lostSize == size {
		s.lostSize, s.lostTimes = 0, 0
	}
	if size > s.lo {
		s.lo = size
	}
	if s.found {
		s.nextCheck = now.Add(pmtuRecheck)
		return
	}
	s.settle(now)
}

// settle ends the search once lo and hi meet.
func (s *pmtuSearch) settle(now time.Time) {
	if s.hi < s.lo {
		s.hi = s.lo
	}
	if s.hi-s.lo >= pmtuStep {
		return
	}
	s.found, s.result = true, s.lo
	s.nextCheck, s.nextGrow = now.Add(pmtuRecheck), now.Add(pmtuGrowEvery)
}
