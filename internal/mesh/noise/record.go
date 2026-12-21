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
	// KindFrame is an IP packet between two nodes that are not neighbours,
	// with its frame header (see WriteFrame); the content is header+packet.
	KindFrame
)

// FrameHeader is the size of a frame header: marker(1) | ttl(1) | dst(4) |
// src(4), the nodes' overlay addresses.
const FrameHeader = 10

// frameMarker starts a frame record.
const frameMarker = 0x02

// controlMarker starts a control record: marker(1) | length(2) | message |
// padding. Its version nibble is 0, like cover traffic, so a node that does
// not know control records skips it.
const controlMarker = 0x01

// classify returns what a record's plaintext carries and its content.
func classify(payload []byte) (Kind, []byte) {
	if pkt, ok := extractIPPacket(payload); ok {
		return KindIP, pkt
	}
	if len(payload) >= FrameHeader+20 && payload[0] == frameMarker {
		if pkt, ok := extractIPPacket(payload[FrameHeader:]); ok {
			return KindFrame, payload[:FrameHeader+len(pkt)]
		}
		return KindNone, nil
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

// framePayload is a frame record: header (whose first byte is set to the
// marker) and packet, with random padding within maxPayload.
func framePayload(hdr [FrameHeader]byte, pkt []byte, maxPad, maxPayload int) []byte {
	hdr[0] = frameMarker
	n := FrameHeader + len(pkt)
	out := make([]byte, 0, n+maxPad)
	out = append(out, hdr[:]...)
	out = append(out, pkt...)
	return append(out, randPad(padLimit(maxPad, maxPayload, n))...)
}
