package mesh

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"
)

// clientHello is the initiator's payload in handshake message 1. Field names
// are those of protocol version 1, which ignores the new ones.
type clientHello struct {
	Timestamp int64  `json:"ts"`
	Name      string `json:"name,omitempty"`
	Version   int    `json:"v,omitempty"`   // 0 = 1
	MTU       int    `json:"mtu,omitempty"` // 0 = not told
	// Join asks to join the mesh: the initiator's key is then a join key
	// from an invitation of the responder, not its own.
	Join *JoinRequest `json:"join,omitempty"`
	Pad  []byte       `json:"pad,omitempty"` // random bytes to vary the message length
}

// serverHello is the responder's payload in handshake message 2.
type serverHello struct {
	MTU     int         `json:"mtu"`
	Version int         `json:"v,omitempty"`
	Name    string      `json:"name,omitempty"`
	Join    *JoinAnswer `json:"join,omitempty"` // the answer to a join request
	Pad     []byte      `json:"pad,omitempty"`
}

// versionError says that the other node is too old for a link.
func versionError(v int) *Reason {
	return &Reason{Kind: "version", Text: fmt.Sprintf("the site runs an older vpngw (protocol %d, this one %d): update it", v, ProtocolVersion)}
}

// allowedClockSkew bounds how far a clientHello timestamp may be from now
// (replayed handshakes are refused).
const allowedClockSkew = 90 * time.Second

func randBytes(max int) []byte {
	var l [2]byte
	_, _ = rand.Read(l[:])
	n := int(binary.BigEndian.Uint16(l[:])) % (max + 1)
	if n == 0 {
		return nil
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func marshal(v any) []byte { b, _ := json.Marshal(v); return b }

func newClientHello(name string, mtu int, join *JoinRequest) []byte {
	return marshal(clientHello{Timestamp: time.Now().Unix(), Name: name, Version: ProtocolVersion, MTU: mtu, Join: join, Pad: randBytes(200)})
}

func parseClientHello(b []byte) (*clientHello, error) {
	h := &clientHello{}
	if err := json.Unmarshal(b, h); err != nil {
		return nil, fmt.Errorf("client hello: %w", err)
	}
	d := time.Since(time.Unix(h.Timestamp, 0))
	if d < 0 {
		d = -d
	}
	if d > allowedClockSkew {
		return nil, fmt.Errorf("clocks differ by %s (allowed %s): check NTP on both sites", d.Round(time.Second), allowedClockSkew)
	}
	return h, nil
}

func parseServerHello(b []byte) (*serverHello, error) {
	h := &serverHello{}
	if err := json.Unmarshal(b, h); err != nil {
		return nil, fmt.Errorf("server hello: %w", err)
	}
	return h, nil
}

func version(v int) int {
	if v <= 0 {
		return 1
	}
	return v
}

// linkMTU is the MTU both sides can use: the smaller one (a side that did not
// tell its MTU is assumed to use ours).
func linkMTU(ours, theirs int) int {
	if theirs > 0 && theirs < ours {
		return theirs
	}
	return ours
}

// Control messages: type(1) | seq(4) | sent(8, the pinger's clock, echoed) |
// size(2, the record size of a path MTU probe; 0 = an ordinary probe).
const (
	msgPing = 1
	msgPong = 2

	probeLen = 15
)

type probeMsg struct {
	typ  byte
	seq  uint32
	sent int64
	size uint16
}

func (m probeMsg) encode() []byte {
	b := make([]byte, probeLen)
	b[0] = m.typ
	binary.BigEndian.PutUint32(b[1:5], m.seq)
	binary.BigEndian.PutUint64(b[5:13], uint64(m.sent))
	binary.BigEndian.PutUint16(b[13:15], m.size)
	return b
}

func decodeProbe(b []byte) (probeMsg, bool) {
	if len(b) < probeLen || (b[0] != msgPing && b[0] != msgPong) {
		return probeMsg{}, false
	}
	return probeMsg{typ: b[0], seq: binary.BigEndian.Uint32(b[1:5]), sent: int64(binary.BigEndian.Uint64(b[5:13])),
		size: binary.BigEndian.Uint16(b[13:15])}, true
}
