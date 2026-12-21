package noise

import "encoding/binary"

// Kind is what a decrypted record carries.
type Kind uint8

const (
	// KindNone is a keepalive, cover traffic or a record this version does not
	// know: the reader skips it.
	KindNone Kind = iota
	// KindIP is an IP packet (padding stripped).
	KindIP
	// KindControl is a message between the two nodes (see WriteControl).
	KindControl
)

// controlMarker starts a control record: marker(1) | length(2) | message |
// padding. Its version nibble is 0, like cover traffic, so a node that does
// not know control records skips it.
const controlMarker = 0x01

// classify returns what a record's plaintext carries and its content.
func classify(payload []byte) (Kind, []byte) {
	if pkt, ok := extractIPPacket(payload); ok {
		return KindIP, pkt
	}
	if len(payload) >= 3 && payload[0] == controlMarker {
		n := int(binary.BigEndian.Uint16(payload[1:3]))
		if 3+n <= len(payload) {
			return KindControl, payload[3 : 3+n]
		}
	}
	return KindNone, nil
}

// controlPayload frames msg as a control record. With size > 0 the record is
// padded to exactly size bytes (path MTU probes); otherwise it gets random
// padding within maxPayload like an IP packet.
func controlPayload(msg []byte, size, maxPad, maxPayload int) []byte {
	n := 3 + len(msg)
	pad := 0
	if size > n {
		pad = size - n
	}
	out := make([]byte, n, n+pad)
	out[0] = controlMarker
	binary.BigEndian.PutUint16(out[1:3], uint16(len(msg)))
	copy(out[3:], msg)
	if size > 0 {
		return append(out, make([]byte, pad)...)
	}
	return append(out, randPad(padLimit(maxPad, maxPayload, n))...)
}
