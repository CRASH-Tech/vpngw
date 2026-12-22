package mesh

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
)

// A new key reaches the neighbour over the link: it checks, then stores
// it; the node restarted with the new key links again. A neighbour that
// refuses says why; one without a link is listed as down.
func TestRekeyOverTheLink(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	bAddr := freePort(t, "udp")
	bPeers := []PeerConfig{{Name: "A", PublicKey: ka.Public(), PSK: DerivePSK("s"), Interface: "gp-a"}}
	stored := make(chan keys.PublicKey, 1)
	// Set by the test, read by B's handler: the link orders them, which the
	// race detector cannot see.
	var refuse atomic.Value
	refuse.Store("")
	ds, logs := &devices{}, &logBuf{}
	cfg := fastConfig("B", kb, "10.255.7.1/32", ds, logs)
	cfg.Listen, cfg.TLSHost = []Endpoint{{UDP, bAddr}}, "node.example"
	// The handler is set before the node runs, as tunnels does.
	b := startNodeWith(t, cfg, bPeers, ds, logs, func(n *Node) {
		n.OnRekey = func(name string, old, next keys.PublicKey, apply bool) (string, func()) {
			if name != "A" || old != ka.Public() {
				return "unexpected " + name, nil
			}
			if why := refuse.Load().(string); why != "" {
				return why, nil
			}
			return "", func() {
				if apply {
					_ = n.SetPeers([]PeerConfig{{Name: "A", PublicKey: next, PSK: DerivePSK("s"), Interface: "gp-a"}})
					stored <- next
				}
			}
		}
	})
	aPeers := []PeerConfig{
		{Name: "B", PublicKey: kb.Public(), PSK: DerivePSK("s"), Interface: "gp-b", Endpoints: []Endpoint{{UDP, bAddr}}},
		{Name: "C", PublicKey: genKey(t).Public(), Interface: "gp-c"}, // connects to A: never does
	}
	a := runNode(t, "A", "10.255.250.1/32", ka, nil, aPeers, nil)
	waitFor(t, "link A-B", 3*time.Second, func() bool { return peerStatus(a.Node, "B").State == StateUp })

	ctx := context.Background()
	ka2 := genKey(t)
	refuse.Store("declared in the environment")
	rs := a.Rekey(ctx, ka2.Public(), false)
	if len(rs) != 2 || rs[0].Name != "B" || rs[0].OK || rs[0].Why != "declared in the environment" || rs[1].Name != "C" || !rs[1].Down {
		t.Fatalf("refused check: %+v", rs)
	}
	refuse.Store("")
	if rs := a.Rekey(ctx, ka2.Public(), false); !rs[0].OK {
		t.Fatalf("check: %+v", rs)
	}
	select {
	case <-stored:
		t.Fatal("a check stored the key")
	case <-time.After(300 * time.Millisecond):
	}
	if rs := a.Rekey(ctx, ka2.Public(), true); !rs[0].OK {
		t.Fatalf("apply: %+v", rs)
	}
	select {
	case k := <-stored:
		if k != ka2.Public() {
			t.Fatalf("stored %s", k)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the neighbour did not store the new key")
	}
	a.halt()
	a2 := runNode(t, "A", "10.255.250.1/32", ka2, nil, aPeers, func(c *Config) { c.PrevKey = ka.Public().String() })
	waitFor(t, "link with the new key", 5*time.Second, func() bool { return peerStatus(a2.Node, "B").State == StateUp })
	defer func() {
		if t.Failed() {
			t.Logf("B:\n%s\nA2:\n%s", b.logs, a2.logs)
		}
	}()
	expectPacket(t, a2.devs.get(t, "gp-b"), b.devs.get(t, "gp-a"), "a to b with the new key")
	// B knows A only by the new key; the old record is gone.
	waitFor(t, "B drops the old record", 3*time.Second, func() bool {
		for _, s := range b.Nodes() {
			if s.Key == ka.Public().String() {
				return false
			}
		}
		return true
	})
}

// A record naming a previous key drops that key's record, and a late copy
// of the old record is not taken again.
func TestRecordPrevRetires(t *testing.T) {
	d := newLSDB()
	self, old, next := genKey(t).Public(), genKey(t).Public(), genKey(t).Public()
	now := time.Now()
	rec := func(k keys.PublicKey, seq int64, prev string) []byte {
		return []byte(`{"k":"` + k.String() + `","n":"x","s":` + itoa(seq) + `,"a":"10.255.1.1","pk":"` + prev + `"}`)
	}
	if _, ok, err := d.merge(rec(old, 1, ""), self, now); !ok || err != nil {
		t.Fatalf("old record: %v %v", ok, err)
	}
	if _, ok, _ := d.merge(rec(next, 2, old.String()), self, now); !ok {
		t.Fatal("new record not taken")
	}
	if _, ok := d.get(old); ok {
		t.Fatal("the old record stayed")
	}
	if _, ok, _ := d.merge(rec(old, 3, ""), self, now); ok {
		t.Fatal("a copy of the retired key's record was taken again")
	}
	d.expire(now.Add(2*time.Hour), time.Hour, func(keys.PublicKey) bool { return true })
	if _, ok, _ := d.merge(rec(old, 4, ""), self, now.Add(2*time.Hour)); !ok {
		t.Fatal("a retired key is remembered for ever")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
