package mesh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// startAnswering starts a mesh node that answers queries.
func (m *meshNode) startAnswering(t *testing.T, peers []PeerConfig, h QueryHandler) {
	t.Helper()
	ds, logs := &devices{}, &logBuf{}
	cfg := fastConfig(m.name, m.key, m.addr+"/32", ds, logs)
	cfg.Listen = []Endpoint{m.ep}
	m.testNode = startNodeWith(t, cfg, peers, ds, logs, func(n *Node) { n.OnQuery = h })
}

// A — B — C: A asks C through B; answers of any size come back whole.
func TestQueryThroughTransit(t *testing.T) {
	a, b, c := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2"), newMeshNode(t, "C", "10.255.0.3")
	big := bytes.Repeat([]byte("0123456789"), 50_000) // 500 kB: hundreds of parts
	answer := func(name string) QueryHandler {
		return func(from NodeRef, method string, body []byte) ([]byte, error) {
			switch method {
			case "echo":
				return []byte(fmt.Sprintf("%s answers %s: %s", name, from.Name, body)), nil
			case "big":
				return big, nil
			case "slow":
				time.Sleep(time.Second)
				return nil, nil
			}
			return nil, errors.New("unknown method " + method)
		}
	}
	b.startAnswering(t, []PeerConfig{a.neighbour(false), c.neighbour(false)}, answer("B"))
	c.startAnswering(t, []PeerConfig{b.neighbour(true)}, answer("C"))
	a.startAnswering(t, []PeerConfig{b.neighbour(true)}, answer("A"))
	a.SetSessions(3)
	waitFor(t, "C reachable from A", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Addr.IsValid() && nodeStatus(c.Node, "A").Reachable
	})
	ctx := context.Background()
	got, err := a.Query(ctx, c.key.Public(), "echo", []byte("hello"))
	if err != nil || string(got) != "C answers A: hello" {
		t.Fatalf("echo: %q, %v", got, err)
	}
	if got, err := a.Query(ctx, a.key.Public(), "echo", []byte("me")); err != nil || string(got) != "A answers A: me" {
		t.Fatalf("own node: %q, %v", got, err)
	}
	got, err = c.Query(ctx, a.key.Public(), "big", nil)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("big answer: %d bytes, %v", len(got), err)
	}
	if _, err := a.Query(ctx, c.key.Public(), "nope", nil); err == nil || err.Error() != "unknown method nope" {
		t.Fatalf("failing handler: %v", err)
	}
	// Session counts travel in the records.
	waitFor(t, "A's sessions at C", 5*time.Second, func() bool { return nodeStatus(c.Node, "A").Sessions == 3 })

	// C goes away: unreachable at once, no waiting.
	c.halt()
	waitFor(t, "C unreachable", 5*time.Second, func() bool { return !nodeStatus(a.Node, "C").Reachable })
	start := time.Now()
	if _, err := a.Query(ctx, c.key.Public(), "echo", nil); !errors.Is(err, ErrUnreachable) || time.Since(start) > time.Second {
		t.Fatalf("unreachable: %v after %s", err, time.Since(start))
	}
	// B answers too late: the question times out.
	short, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := a.Query(short, b.key.Public(), "slow", nil); err == nil || !strings.Contains(err.Error(), "did not answer") && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no answer: %v", err)
	}
}
