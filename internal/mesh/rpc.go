package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"vpngw/internal/mesh/keys"
)

// Queries between nodes (any two, not only neighbours): a request and its
// answer travel as control messages, passed on hop by hop towards the
// destination node like frames, cut into parts that fit any link and put
// together at the end. They carry what the panel of one node shows about
// another (its VPN sessions, a user's paths, the history of its links).
//
// Message: type(1) | ttl(1) | dst(4) | src(4) | id(4) | kind(1) | part(2) |
// parts(2) | data; dst and src are overlay addresses. A request's data is
// "method\n" + body; an answer's is the body, or an error text.

const msgRPC = 6

const (
	rpcRequest = 1
	rpcAnswer  = 2
	rpcFailed  = 3

	rpcHeader   = 19
	rpcChunk    = 900  // data per message: fits every link
	rpcMaxParts = 1200 // about 1 MB
	rpcAssembly = 30 * time.Second
	rpcPending  = 64 // messages being put together at once
	rpcBurst    = 8  // parts sent without a pause
)

// ErrUnreachable: no path to the node now.
var ErrUnreachable = errors.New("the node is unreachable")

// QueryHandler answers a query of another node (Node.OnQuery): from is the
// asking node, method and body what it asks.
type QueryHandler func(from NodeRef, method string, body []byte) ([]byte, error)

// NodeRef names a node.
type NodeRef struct {
	Name string
	Key  keys.PublicKey
}

type rpcKey struct {
	src  uint32
	id   uint32
	kind byte
}

type rpcParts struct {
	parts [][]byte
	got   int
	first time.Time
}

type rpcResult struct {
	data []byte
	err  error
}

type rpcState struct {
	mu      sync.Mutex
	nextID  uint32
	pending map[rpcKey]*rpcParts
	waiting map[uint32]chan rpcResult
}

// Query asks the node with key method with body and returns its answer. The
// request is sent again once if no answer came within half the time ctx
// allows (at most 5 s): a part may have been lost.
func (n *Node) Query(ctx context.Context, key keys.PublicKey, method string, body []byte) ([]byte, error) {
	if strings.ContainsRune(method, '\n') {
		return nil, errors.New("bad method")
	}
	if key == n.PublicKey() {
		if n.OnQuery == nil {
			return nil, errors.New("no queries here")
		}
		return n.OnQuery(NodeRef{Name: n.cfg.Name, Key: key}, method, body)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	payload := append([]byte(method+"\n"), body...)
	for attempt := 0; ; attempt++ {
		r := n.remotes.Load().byKey[key]
		if r == nil || r.rt.Load() == nil || r.addr.Load() == 0 {
			return nil, ErrUnreachable
		}
		id, ch := n.rpcWait()
		wait := 5 * time.Second
		if dl, _ := ctx.Deadline(); time.Until(dl)/2 < wait && attempt == 0 {
			wait = time.Until(dl) / 2
		}
		err := n.sendRPC(r.addr.Load(), u32(n.tunIP), id, rpcRequest, payload)
		if err == nil {
			t := time.NewTimer(wait)
			select {
			case res := <-ch:
				t.Stop()
				return res.data, res.err
			case <-ctx.Done():
				err = ctx.Err()
			case <-t.C:
				err = fmt.Errorf("%s did not answer", r.name)
			}
			t.Stop()
		}
		n.rpcForget(id)
		if attempt == 1 || ctx.Err() != nil {
			return nil, err
		}
	}
}

func (n *Node) rpcWait() (uint32, chan rpcResult) {
	s := &n.rpc
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waiting == nil {
		s.waiting = map[uint32]chan rpcResult{}
	}
	s.nextID++
	ch := make(chan rpcResult, 1)
	s.waiting[s.nextID] = ch
	return s.nextID, ch
}

func (n *Node) rpcForget(id uint32) {
	n.rpc.mu.Lock()
	delete(n.rpc.waiting, id)
	n.rpc.mu.Unlock()
}

// sendRPC cuts data into messages and sends them towards dst.
func (n *Node) sendRPC(dst, src, id uint32, kind byte, data []byte) error {
	parts := (len(data) + rpcChunk - 1) / rpcChunk
	if parts == 0 {
		parts = 1
	}
	if parts > rpcMaxParts {
		return errors.New("message too large")
	}
	for i := 0; i < parts; i++ {
		chunk := data[min(i*rpcChunk, len(data)):min((i+1)*rpcChunk, len(data))]
		msg := make([]byte, rpcHeader, rpcHeader+len(chunk))
		msg[0], msg[1] = msgRPC, frameTTL
		binary.BigEndian.PutUint32(msg[2:6], dst)
		binary.BigEndian.PutUint32(msg[6:10], src)
		binary.BigEndian.PutUint32(msg[10:14], id)
		msg[14] = kind
		binary.BigEndian.PutUint16(msg[15:17], uint16(i))
		binary.BigEndian.PutUint16(msg[17:19], uint16(parts))
		if err := n.forwardRPC(dst, append(msg, chunk...)); err != nil {
			return err
		}
		if i%rpcBurst == rpcBurst-1 {
			time.Sleep(time.Millisecond) // datagrams sent in one burst overflow buffers on the way
		}
	}
	return nil
}

// forwardRPC sends a message to the next node towards dst.
func (n *Node) forwardRPC(dst uint32, msg []byte) error {
	r := n.remotes.Load().byAddr[dst]
	if r == nil {
		return ErrUnreachable
	}
	rs := r.rt.Load()
	if rs == nil {
		return ErrUnreachable
	}
	l := rs.next.active()
	if l == nil {
		return ErrUnreachable
	}
	return l.sess.WriteControl(msg, 0)
}

// gotRPC handles a query message: passes it on, or puts it together and
// answers it (requests) or hands it to the waiting Query (answers).
func (n *Node) gotRPC(msg []byte) {
	if len(msg) < rpcHeader {
		return
	}
	dst := binary.BigEndian.Uint32(msg[2:6])
	if dst != u32(n.tunIP) {
		if msg[1] <= 1 {
			return
		}
		fwd := append([]byte(nil), msg...)
		fwd[1]--
		_ = n.forwardRPC(dst, fwd)
		return
	}
	src := binary.BigEndian.Uint32(msg[6:10])
	k := rpcKey{src: src, id: binary.BigEndian.Uint32(msg[10:14]), kind: msg[14]}
	part, parts := int(binary.BigEndian.Uint16(msg[15:17])), int(binary.BigEndian.Uint16(msg[17:19]))
	if parts == 0 || parts > rpcMaxParts || part >= parts {
		return
	}
	data := n.assemble(k, part, parts, msg[rpcHeader:])
	if data == nil {
		return
	}
	switch k.kind {
	case rpcRequest:
		r := n.remotes.Load().byAddr[src]
		if r == nil || n.OnQuery == nil {
			return
		}
		method, body, _ := strings.Cut(string(data), "\n")
		go func() {
			out, err := n.OnQuery(NodeRef{Name: r.name, Key: r.key}, method, []byte(body))
			kind := byte(rpcAnswer)
			if err != nil {
				kind, out = rpcFailed, []byte(err.Error())
			}
			if err := n.sendRPC(src, u32(n.tunIP), k.id, kind, out); err != nil && !errors.Is(err, ErrUnreachable) {
				n.cfg.Logf("[%s] answer to %s: %v", r.name, method, err)
			}
		}()
	case rpcAnswer, rpcFailed:
		n.rpc.mu.Lock()
		ch := n.rpc.waiting[k.id]
		delete(n.rpc.waiting, k.id)
		n.rpc.mu.Unlock()
		if ch == nil {
			return
		}
		res := rpcResult{data: data}
		if k.kind == rpcFailed {
			res = rpcResult{err: errors.New(string(data))}
		}
		ch <- res
	}
}

// assemble stores a part and returns the whole data once every part is in.
func (n *Node) assemble(k rpcKey, part, parts int, chunk []byte) []byte {
	if parts == 1 {
		return append([]byte(nil), chunk...)
	}
	s := &n.rpc
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.pending == nil {
		s.pending = map[rpcKey]*rpcParts{}
	}
	for pk, p := range s.pending {
		if now.Sub(p.first) > rpcAssembly {
			delete(s.pending, pk)
		}
	}
	p := s.pending[k]
	if p == nil {
		if len(s.pending) >= rpcPending {
			return nil
		}
		p = &rpcParts{parts: make([][]byte, parts), first: now}
		s.pending[k] = p
	}
	if len(p.parts) != parts || p.parts[part] != nil {
		return nil
	}
	p.parts[part] = append([]byte(nil), chunk...)
	p.got++
	if p.got < parts {
		return nil
	}
	delete(s.pending, k)
	var out []byte
	for _, c := range p.parts {
		out = append(out, c...)
	}
	return out
}
