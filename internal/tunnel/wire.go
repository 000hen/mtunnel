package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// The negotiate stream speaks a hand-written binary codec, not gob: a 4-byte big-endian length, then
// a payload starting with wireVersion. wire_golden_test.go pins its bytes.
const (
	maxFrameSize    = 256 << 10
	wireVersion     = 1
	maxICEFieldLen  = 256
	maxCandidateLen = 4096
	maxCandidates   = 64
)

var (
	errFrameTooLarge  = errors.New("negotiate message too large")
	errInvalidMessage = errors.New("invalid negotiate message")
)

// Path is the data path a session settled on, as events and logs name it.
type Path string

const (
	PathPunch  Path = "punch"
	PathLibp2p Path = "libp2p"
)

// pathSet is the paths one side offers, one bit each; both sides settle on the intersection.
// Unknown bits are never shared, so they are ignored.
type pathSet uint8

const (
	punchPath  pathSet = 0x01
	libp2pPath pathSet = 0x02
)

// Hello's Fingerprint pins the sender's QUIC certificate for this run. It is trusted only because
// this stream is authenticated by libp2p to the peer the token names.
type Hello struct {
	Paths            pathSet
	Fingerprint      [32]byte
	PunchAttempts    uint8
	HandshakeTimeout time.Duration // whole milliseconds on the wire, at most MaxHandshakeTimeout
}

type PunchInfo struct {
	ICEUfrag, ICEPwd string
	ICECandidates    []string
}

// Outcome is one side's verdict, on an ICE punch attempt or on the punched path's QUIC handshake.
type Outcome struct {
	OK bool
}

// Both sides use the smaller request, zero meaning one, so they retry in lockstep.
func EffectivePunchAttempts(local, peer uint8) uint8 {
	return min(max(local, 1), max(peer, 1))
}

// Both sides wait out the longer handshake bound, so neither gives up on a handshake the other is
// still running.
func EffectiveHandshakeTimeout(local, peer time.Duration) time.Duration {
	return max(local, peer)
}

// swap sends before it receives, so the stream must buffer one frame (net.Pipe deadlocks). After a
// context error the caller must reset the stream and never use it for negotiation again.
func swap(ctx context.Context, rw io.ReadWriter, local message, peer decoder) error {
	return async(ctx, func() error {
		if err := writeFrame(rw, local); err != nil {
			return err
		}
		return readFrame(rw, peer)
	})
}

// async lets ctx abandon op; the caller's stream reset is what unblocks op.
func async(ctx context.Context, op func() error) error {
	done := make(chan error, 1)
	go func() { done <- op() }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func writeFrame(w io.Writer, m message) error {
	payload, err := encodePayload(m)
	if err != nil {
		return err
	}
	if len(payload) > maxFrameSize {
		return fmt.Errorf("%w: %d bytes", errFrameTooLarge, len(payload))
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...))
	return err
}

func readFrame(r io.Reader, m decoder) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size > maxFrameSize {
		return fmt.Errorf("%w: %d bytes", errFrameTooLarge, size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return decodePayload(payload, m)
}

// Each message's code method both encodes and decodes it; encode is its by-value entry point.
type message interface{ encode(*codec) }

type decoder interface{ code(*codec) }

func (h Hello) encode(c *codec)     { h.code(c) }
func (p PunchInfo) encode(c *codec) { p.code(c) }
func (o Outcome) encode(c *codec)   { o.code(c) }
func (k control) encode(c *codec)   { k.code(c) }

func encodePayload(m message) ([]byte, error) {
	c := codec{b: []byte{wireVersion}}
	m.encode(&c)
	return c.b, c.err
}

func decodePayload(p []byte, m decoder) error {
	c := codec{b: p, reading: true}
	var version byte
	if c.byte(&version); c.err == nil && version != wireVersion {
		c.fail("unsupported codec version: %d", version)
	}
	m.code(&c)
	if c.err == nil && len(c.b) != 0 {
		c.fail("trailing payload bytes")
	}
	return c.err
}

func (h *Hello) code(c *codec) {
	c.byte((*byte)(&h.Paths))
	c.fixed(h.Fingerprint[:])
	c.byte(&h.PunchAttempts)
	c.millis(&h.HandshakeTimeout, MaxHandshakeTimeout)
}

func (p *PunchInfo) code(c *codec) {
	c.string(&p.ICEUfrag, maxICEFieldLen)
	c.string(&p.ICEPwd, maxICEFieldLen)
	n := c.count(len(p.ICECandidates), maxCandidates, "ICE candidates")
	if c.reading {
		p.ICECandidates = make([]string, n)
	}
	for i := range p.ICECandidates[:n] {
		c.string(&p.ICECandidates[i], maxCandidateLen)
	}
}

func (o *Outcome) code(c *codec) { c.bool(&o.OK) }

// control frames follow negotiation on the same stream. Bye's kind is not a valid boolean, so a
// peer still negotiating fails to decode it as an Outcome rather than taking it for a verdict.
type control struct {
	kind byte
}

const controlBye = 2

// Decoding skips whatever follows the kind, so a future kind may carry a body.
func (k *control) code(c *codec) {
	c.byte(&k.kind)
	if c.reading {
		c.take(len(c.b))
	}
}

// codec reads or writes b field by field and keeps the first error, so a message's code method
// runs straight through either way.
type codec struct {
	b       []byte
	reading bool
	err     error
}

func (c *codec) fail(format string, args ...any) {
	if c.err == nil {
		c.err = fmt.Errorf("%w: "+format, append([]any{errInvalidMessage}, args...)...)
	}
}

func (c *codec) take(n int) []byte {
	if c.err == nil && n > len(c.b) {
		c.fail("truncated payload")
	}
	if c.err != nil {
		return nil
	}
	b := c.b[:n]
	c.b = c.b[n:]
	return b
}

func (c *codec) byte(v *byte) {
	if !c.reading {
		c.b = append(c.b, *v)
	} else if b := c.take(1); b != nil {
		*v = b[0]
	}
}

func (c *codec) fixed(b []byte) {
	if !c.reading {
		c.b = append(c.b, b...)
		return
	}
	copy(b, c.take(len(b)))
}

func (c *codec) bool(v *bool) {
	var b byte
	if *v {
		b = 1
	}
	if c.byte(&b); b > 1 {
		c.fail("invalid boolean %d", b)
	}
	if c.reading {
		*v = b == 1
	}
}

// count codes a list length, refused above limit before anything is allocated for it.
func (c *codec) count(n, limit int, what string) int {
	b := byte(min(n, 255))
	if c.byte(&b); int(b) > limit || n > limit {
		c.fail("too many %s: %d", what, max(n, int(b)))
	}
	if c.err != nil {
		return 0
	}
	return int(b)
}

// millis codes a duration as u32 milliseconds, refused above limit.
func (c *codec) millis(d *time.Duration, limit time.Duration) {
	if !c.reading {
		if *d < 0 || *d > limit {
			c.fail("duration %v outside 0 to %v", *d, limit)
			return
		}
		c.b = binary.BigEndian.AppendUint32(c.b, uint32(*d/time.Millisecond))
		return
	}
	b := c.take(4)
	if b == nil {
		return
	}
	if v := time.Duration(binary.BigEndian.Uint32(b)) * time.Millisecond; v > limit {
		c.fail("duration %v exceeds %v", v, limit)
	} else {
		*d = v
	}
}

func (c *codec) string(v *string, limit int) {
	if !c.reading {
		if len(*v) > limit {
			c.fail("string length %d exceeds %d", len(*v), limit)
		}
		c.b = append(binary.BigEndian.AppendUint16(c.b, uint16(len(*v))), *v...)
		return
	}
	b := c.take(2)
	if b == nil {
		return
	}
	if n := int(binary.BigEndian.Uint16(b)); n > limit {
		c.fail("string length %d exceeds %d", n, limit)
	} else {
		*v = string(c.take(n))
	}
}
