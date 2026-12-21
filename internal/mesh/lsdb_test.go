package mesh

import (
	"encoding/json"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
)

func pubOf(t *testing.T) keys.PublicKey { return genKey(t).Public() }

func rec(t *testing.T, k keys.PublicKey, name string, seq int64, links ...RecordLink) []byte {
	t.Helper()
	b, err := json.Marshal(Record{Key: k.String(), Name: name, Seq: seq, Addr: "10.255.1.1", Links: links})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lnk(k keys.PublicKey, rttMs int64) RecordLink {
	return RecordLink{Key: k.String(), State: StateUp, RTT: rttMs * 1000, MTU: 1300}
}

func TestLSDBMergeAndExpire(t *testing.T) {
	self, a := pubOf(t), pubOf(t)
	d := newLSDB()
	now := time.Unix(1000, 0)
	if _, ok, err := d.merge(rec(t, a, "A", 5), self, now); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if _, ok, _ := d.merge(rec(t, a, "A", 5), self, now); ok {
		t.Fatal("the same seq again counts as new")
	}
	if _, ok, _ := d.merge(rec(t, a, "A", 4), self, now); ok {
		t.Fatal("an older record replaced a newer one")
	}
	if _, ok, _ := d.merge(rec(t, self, "SELF", 9), self, now); ok {
		t.Fatal("our own record was stored")
	}
	if _, _, err := d.merge([]byte(`{"k":"x"}`), self, now); err == nil {
		t.Fatal("bad record accepted")
	}
	if _, ok, _ := d.merge(rec(t, a, "A", 6), self, now.Add(time.Minute)); !ok {
		t.Fatal("newer record refused")
	}
	if d.expire(now.Add(30*time.Minute), time.Hour, func(keys.PublicKey) bool { return false }) {
		t.Fatal("expired too early")
	}
	if d.expire(now.Add(2*time.Hour), time.Hour, func(keys.PublicKey) bool { return true }) {
		t.Fatal("a reachable node's record expired")
	}
	if !d.expire(now.Add(2*time.Hour), time.Hour, func(keys.PublicKey) bool { return false }) || len(d.records()) != 0 {
		t.Fatal("an unreachable node's old record stays")
	}
}

func TestLSDBSummaries(t *testing.T) {
	self, other, a, b, c := pubOf(t), pubOf(t), pubOf(t), pubOf(t), pubOf(t)
	now := time.Unix(1000, 0)
	ours, theirs := newLSDB(), newLSDB()
	ours.merge(rec(t, a, "A", 5), self, now)
	ours.merge(rec(t, b, "B", 5), self, now)
	theirs.merge(rec(t, b, "B", 7), other, now) // newer B
	theirs.merge(rec(t, c, "C", 1), other, now) // C unknown to us
	theirs.merge(rec(t, self, "SELF", 1), other, now)
	send, request := ours.compare(theirs.summary(other, 3), self, 2)
	has := func(ks []keys.PublicKey, k keys.PublicKey) bool {
		for _, x := range ks {
			if x == k {
				return true
			}
		}
		return false
	}
	if !has(send, a) || !has(send, self) || has(send, b) || len(send) != 2 {
		t.Fatalf("send %v", send)
	}
	wants := map[recordKey]bool{}
	for _, r := range request {
		wants[r] = true
	}
	if !wants[shortKey(b)] || !wants[shortKey(c)] || !wants[shortKey(other)] || len(request) != 3 {
		t.Fatalf("request %v", request)
	}
	if k, ok := ours.byShort(shortKey(a)); !ok || k != a {
		t.Fatal("byShort")
	}
}

// self — A (10 ms) — C, self — B (30 ms) — C, B — C cheap.
func TestShortestPaths(t *testing.T) {
	self, a, b, c, d := pubOf(t), pubOf(t), pubOf(t), pubOf(t), pubOf(t)
	now := time.Unix(1000, 0)
	db := newLSDB()
	db.merge(rec(t, a, "A", 1, lnk(self, 10), lnk(c, 10)), self, now)
	db.merge(rec(t, b, "B", 1, lnk(self, 30), lnk(c, 1)), self, now)
	db.merge(rec(t, c, "C", 1, lnk(a, 10), lnk(b, 1), lnk(d, 1)), self, now)
	// D announces nothing back: the link C–D is one-sided, D unreachable.
	db.merge(rec(t, d, "D", 1), self, now)
	own := []edge{{to: a, cost: linkCost(StateUp, 10000, 0), mtu: 1300}, {to: b, cost: linkCost(StateUp, 30000, 0), mtu: 1200}}
	routes := shortestPaths(self, own, db.records(), nil)
	if r := routes[c]; r.next != a || r.hops != 2 || r.mtu != 1300 {
		t.Fatalf("to C: %+v", r)
	}
	if r := routes[b]; r.next != b || r.hops != 1 {
		t.Fatalf("to B: %+v", r)
	}
	if _, ok := routes[d]; ok {
		t.Fatal("D reachable over a one-sided link")
	}
	// A gets a little slower: the path via B is not 20 % better, stay on A.
	db.merge(rec(t, a, "A", 2, lnk(self, 10), lnk(c, 25)), self, now)
	routes = shortestPaths(self, own, db.records(), routes)
	if r := routes[c]; r.next != a {
		t.Fatalf("flapped to %+v", r)
	}
	// A loses C: via B.
	db.merge(rec(t, a, "A", 3, lnk(self, 10)), self, now)
	routes = shortestPaths(self, own, db.records(), routes)
	if r := routes[c]; r.next != b || r.hops != 2 || r.mtu != 1200 {
		t.Fatalf("to C after A lost it: %+v", r)
	}
	// Our link to B goes down: C via A again only if A has it; here none.
	routes = shortestPaths(self, own[:1], db.records(), routes)
	if _, ok := routes[c]; ok {
		t.Fatal("C reachable without a path")
	}
}
