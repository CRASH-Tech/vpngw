package mesh

import (
	"context"
	"encoding/binary"
	"sync"
	"time"

	"vpngw/internal/mesh/keys"
)

// A new node key is handed to the neighbours over the links themselves: the
// link's Noise session proves which neighbour speaks, so no PSK or
// signature is needed. A check asks whether the neighbour can take the new
// key (it refuses when its link to this node is declared where it cannot be
// changed); an apply makes it store the new key. The node then restarts
// with the new key and its record names the old one (Record.Prev), so the
// other nodes drop the old record at once.
//
// Message: type(1) | id(4) | apply(1) | new key(32); answer: type(1) |
// id(4) | ok(1) | why (text).

const (
	msgRekey    = 7
	msgRekeyAck = 8

	rekeyWait = 5 * time.Second
)

// RekeyHandler decides on a neighbour's new key (Node.OnRekey): why is ""
// when it is accepted; done, if set, runs once the answer is on its way (it
// stores the key: the link to the old key ends then).
type RekeyHandler func(neighbour string, old, new keys.PublicKey, apply bool) (why string, done func())

// RekeyResult is a neighbour's answer to a new key.
type RekeyResult struct {
	Name string
	OK   bool
	Why  string // refused: its reason; not reached: why not
	Down bool   // no link now: it was not told
}

type rekeyWaiters struct {
	mu   sync.Mutex
	next uint32
	wait map[uint32]chan RekeyResult
}

// Rekey tells every neighbour with a link that this node's key becomes
// next (apply), or asks whether it could (!apply), and returns their
// answers in the order of the neighbours.
func (n *Node) Rekey(ctx context.Context, next keys.PublicKey, apply bool) []RekeyResult {
	peers := n.set.Load().peers
	out := make([]RekeyResult, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		out[i].Name = p.name
		l := p.active()
		if l == nil {
			out[i].Down, out[i].Why = true, "no link now"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = n.rekeyOne(ctx, l, next, apply)
		}()
	}
	wg.Wait()
	return out
}

func (n *Node) rekeyOne(ctx context.Context, l *link, next keys.PublicKey, apply bool) RekeyResult {
	w := &n.rekeys
	w.mu.Lock()
	if w.wait == nil {
		w.wait = map[uint32]chan RekeyResult{}
	}
	w.next++
	id := w.next
	ch := make(chan RekeyResult, 1)
	w.wait[id] = ch
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.wait, id)
		w.mu.Unlock()
	}()
	msg := make([]byte, 0, 38)
	msg = append(msg, msgRekey)
	msg = binary.BigEndian.AppendUint32(msg, id)
	msg = append(msg, b2b(apply))
	msg = append(msg, next[:]...)
	if err := l.sess.WriteControl(msg, 0); err != nil {
		return RekeyResult{Name: l.p.name, Why: "send failed: " + err.Error()}
	}
	t := time.NewTimer(rekeyWait)
	defer t.Stop()
	select {
	case r := <-ch:
		r.Name = l.p.name
		return r
	case <-t.C:
		return RekeyResult{Name: l.p.name, Why: "no answer (an older vpngw, or the link went down)"}
	case <-ctx.Done():
		return RekeyResult{Name: l.p.name, Why: ctx.Err().Error()}
	}
}

func b2b(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// gotRekey answers a neighbour's new key.
func (n *Node) gotRekey(l *link, msg []byte) {
	if len(msg) != 1+4+1+32 {
		return
	}
	id := msg[1:5]
	apply := msg[5] == 1
	var next keys.PublicKey
	copy(next[:], msg[6:])
	why, done := "this node does not take new keys of its neighbours", func() {}
	switch {
	case next == l.p.pub || next == n.PublicKey() || next == (keys.PublicKey{}):
		why, done = "not a new key", nil
	case n.OnRekey != nil:
		why, done = n.OnRekey(l.p.name, l.p.pub, next, apply)
	}
	ans := append([]byte{msgRekeyAck}, id...)
	ans = append(ans, b2b(why == ""))
	ans = append(ans, why...)
	_ = l.sess.WriteControl(ans, 0)
	if why == "" && apply && done != nil {
		n.cfg.Logf("[%s] the neighbour has a new key %s", l.p.name, next)
		// Give the answer time to leave before the link to the old key ends.
		// The old key's record goes first, so its TUN's name is free for
		// the new key.
		old := l.p.pub
		time.AfterFunc(200*time.Millisecond, func() {
			n.db.retire(old, time.Now())
			done()
		})
	}
}

func (n *Node) gotRekeyAck(msg []byte) {
	if len(msg) < 6 {
		return
	}
	id := binary.BigEndian.Uint32(msg[1:5])
	r := RekeyResult{OK: msg[5] == 1, Why: string(msg[6:])}
	w := &n.rekeys
	w.mu.Lock()
	ch := w.wait[id]
	w.mu.Unlock()
	if ch != nil {
		select {
		case ch <- r:
		default:
		}
	}
}
