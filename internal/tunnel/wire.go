package tunnel

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"mtunnel-libp2p/internal/carrier"
)

// The negotiate stream speaks a hand-written binary codec, not gob: a 4-byte big-endian length, then
// a payload starting with wireVersion. wire_golden_test.go pins its bytes.
const (
	maxFrameSize     = 256 << 10
	wireVersion      = 1
	maxTierLen       = 32
	maxCredentialLen = 64
	maxICEFieldLen   = 256
	maxCandidateLen  = 4096
	maxCandidates    = 64
)

var (
	errFrameTooLarge  = errors.New("negotiate message too large")
	errInvalidMessage = errors.New("invalid negotiate message")
)

var cascadeOrder = append(carrier.IDs(), carrier.Libp2p)

// Hello's Credentials are trusted because this stream is Noise-authenticated to the peer the
// token names; each rides beside its tier on the wire, so only advertised tiers carry one.
type Hello struct {
	SupportedTiers []carrier.ID
	Credentials    map[carrier.ID][]byte
	// RequiredTier forbids falling back to the floor when set.
	RequiredTier  carrier.ID
	PunchAttempts uint8
}

type PunchInfo struct {
	ICEUfrag, ICEPwd string
	ICECandidates    []string
}

type PunchOutcome struct {
	OK bool
}

// Commit hands the rung its lifetime; Tier libp2p means the client fell to the floor.
type Attempt struct {
	Tier   carrier.ID
	Commit bool
}

// Both sides use the smaller request, zero meaning one, so they retry in lockstep.
func EffectivePunchAttempts(local, peer uint8) uint8 {
	return min(max(local, 1), max(peer, 1))
}

// RequiredCascade is the ladder both sides walk. It ends with the floor unless a tier is required.
func RequiredCascade(local, peer Hello) ([]carrier.ID, error) {
	if local.RequiredTier != "" && peer.RequiredTier != "" && local.RequiredTier != peer.RequiredTier {
		return nil, fmt.Errorf("required tiers disagree: %q and %q", local.RequiredTier, peer.RequiredTier)
	}
	required := cmp.Or(local.RequiredTier, peer.RequiredTier)
	if required == "" {
		return SharedCascade(local.SupportedTiers, peer.SupportedTiers), nil
	}
	if required == carrier.Libp2p || !slices.Contains(cascadeOrder, required) ||
		!slices.Contains(local.SupportedTiers, required) || !slices.Contains(peer.SupportedTiers, required) {
		return nil, fmt.Errorf("required tier %q is not mutually supported", required)
	}
	return []carrier.ID{required}, nil
}

func SharedCascade(local, peer []carrier.ID) []carrier.ID {
	var shared []carrier.ID
	for _, t := range cascadeOrder[:len(cascadeOrder)-1] {
		if slices.Contains(local, t) && slices.Contains(peer, t) {
			shared = append(shared, t)
		}
	}
	return append(shared, carrier.Libp2p)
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

func send(ctx context.Context, w io.Writer, m message) error {
	return async(ctx, func() error { return writeFrame(w, m) })
}

func receive(ctx context.Context, r io.Reader, m decoder) error {
	return async(ctx, func() error { return readFrame(r, m) })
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

func (h Hello) encode(c *codec)        { h.code(c) }
func (p PunchInfo) encode(c *codec)    { p.code(c) }
func (o PunchOutcome) encode(c *codec) { o.code(c) }
func (a Attempt) encode(c *codec)      { a.code(c) }
func (k control) encode(c *codec)      { k.code(c) }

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
	n := c.count(len(h.SupportedTiers), len(cascadeOrder), "supported tiers")
	if c.reading {
		h.SupportedTiers = make([]carrier.ID, n)
	}
	for i := range h.SupportedTiers[:n] {
		t := &h.SupportedTiers[i]
		c.tier(t)
		credential := string(h.Credentials[*t])
		c.string(&credential, maxCredentialLen)
		if c.reading && credential != "" {
			if h.Credentials == nil {
				h.Credentials = map[carrier.ID][]byte{}
			}
			h.Credentials[*t] = []byte(credential)
		}
	}
	c.tier(&h.RequiredTier)
	c.byte(&h.PunchAttempts)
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

func (o *PunchOutcome) code(c *codec) { c.bool(&o.OK) }

func (a *Attempt) code(c *codec) {
	c.tier(&a.Tier)
	c.bool(&a.Commit)
}

// control frames are sent only after negotiation has finished: Bye's frame is byte-identical to
// PunchOutcome{OK: true}, so a peer still negotiating would read it as a landed punch.
type control struct {
	kind byte
}

const controlBye = 1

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

func (c *codec) tier(v *carrier.ID) {
	s := string(*v)
	if c.string(&s, maxTierLen); c.reading {
		*v = carrier.ID(s)
	}
}
