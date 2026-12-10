package tunnel

import (
	"bytes"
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
	maxFrameSize    = 256 << 10
	wireVersion     = 1
	maxTierLen      = 32
	maxICEFieldLen  = 256
	maxCandidateLen = 4096
	maxCandidates   = 64
)

var (
	errFrameTooLarge  = errors.New("negotiate message too large")
	errInvalidMessage = errors.New("invalid negotiate message")
)

var cascadeOrder = func() []carrier.ID {
	var ids []carrier.ID
	for _, c := range carrier.All(carrier.Identity{}, carrier.Config{}) {
		ids = append(ids, c.ID())
	}
	return append(ids, carrier.Libp2p)
}()

type Hello struct {
	SupportedTiers  []carrier.ID
	WireGuardPubKey [32]byte
	// RequiredTier forbids falling back to the floor when set.
	RequiredTier carrier.ID
	// PunchProbe is always sent false; the byte stays for older peers.
	PunchProbe    bool
	PunchAttempts uint8
}

// PunchInfo carries the QUIC fingerprint: pinning to it is sound because this stream is Noise-authenticated.
type PunchInfo struct {
	ICEUfrag, ICEPwd    string
	ICECandidates       []string
	QUICCertFingerprint []byte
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

func TierRequired(local, peer Hello) bool {
	return local.RequiredTier != "" || peer.RequiredTier != ""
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

// Swaps send before they receive, so the stream must buffer one frame (net.Pipe deadlocks).
// After a context error the caller must reset the stream and never reuse the Exchange.
type Exchange struct {
	rw io.ReadWriter
}

func NewExchange(rw io.ReadWriter) *Exchange { return &Exchange{rw: rw} }

func (x *Exchange) Negotiate(ctx context.Context, local Hello) (carrier.ID, Hello, error) {
	peer, err := swap(ctx, x, local, "hello")
	if err != nil {
		return "", Hello{}, err
	}
	cascade, err := RequiredCascade(local, peer)
	if err != nil {
		return "", Hello{}, err
	}
	return cascade[0], peer, nil
}

func (x *Exchange) ExchangePunchOutcome(ctx context.Context, ok bool) (bool, error) {
	peer, err := swap(ctx, x, PunchOutcome{OK: ok}, "punch outcome")
	return ok && peer.OK, err
}

func (x *Exchange) SendAttempt(ctx context.Context, a Attempt) error {
	_, err := async(ctx, func() (struct{}, error) { return struct{}{}, x.send(a, "attempt") })
	return err
}

func (x *Exchange) ReceiveAttempt(ctx context.Context) (Attempt, error) {
	return async(ctx, func() (Attempt, error) { return receive[Attempt](x, "attempt") })
}

func swap[T message, P decodable[T]](ctx context.Context, x *Exchange, local T, what string) (T, error) {
	return async(ctx, func() (T, error) {
		if err := x.send(local, what); err != nil {
			var zero T
			return zero, err
		}
		return receive[T, P](x, what)
	})
}

// async lets ctx abandon op; the caller's stream reset is what unblocks op.
func async[T any](ctx context.Context, op func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := op()
		done <- result{v, err}
	}()
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		if r.err != nil {
			return zero, r.err
		}
		return r.v, nil
	}
}

func (x *Exchange) send(m message, what string) error {
	if err := writeFrame(x.rw, m); err != nil {
		return fmt.Errorf("send %s: %w", what, err)
	}
	return nil
}

func receive[T any, P decodable[T]](x *Exchange, what string) (T, error) {
	var m T
	if err := readFrame(x.rw, P(&m)); err != nil {
		return m, fmt.Errorf("receive %s: %w", what, err)
	}
	return m, nil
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

type message interface{ encode(*writer) }

type decoder interface{ decode(*reader) }

type decodable[T any] interface {
	*T
	decoder
}

func encodePayload(m message) ([]byte, error) {
	w := writer{b: []byte{wireVersion}}
	m.encode(&w)
	return w.b, w.err
}

func decodePayload(p []byte, m decoder) error {
	r := reader{p: p}
	if v := r.byte(); r.err == nil && v != wireVersion {
		r.fail("unsupported codec version: %d", v)
	}
	if r.err == nil {
		m.decode(&r)
	}
	if r.err == nil && len(r.p) != 0 {
		r.fail("trailing payload bytes")
	}
	return r.err
}

func (h Hello) encode(w *writer) {
	if len(h.SupportedTiers) > len(cascadeOrder) {
		w.fail("too many supported tiers: %d", len(h.SupportedTiers))
		return
	}
	w.byte(byte(len(h.SupportedTiers)))
	for _, t := range h.SupportedTiers {
		w.string(string(t), maxTierLen)
	}
	w.b = append(w.b, h.WireGuardPubKey[:]...)
	w.string(string(h.RequiredTier), maxTierLen)
	w.bool(h.PunchProbe)
	w.byte(h.PunchAttempts)
}

func (h *Hello) decode(r *reader) {
	n := r.byte()
	if int(n) > len(cascadeOrder) {
		r.fail("too many supported tiers: %d", n)
		return
	}
	h.SupportedTiers = make([]carrier.ID, n)
	for i := range h.SupportedTiers {
		h.SupportedTiers[i] = carrier.ID(r.string(maxTierLen))
	}
	copy(h.WireGuardPubKey[:], r.bytes(len(h.WireGuardPubKey)))
	h.RequiredTier = carrier.ID(r.string(maxTierLen))
	h.PunchProbe = r.bool()
	h.PunchAttempts = r.byte()
}

func (p PunchInfo) encode(w *writer) {
	if len(p.ICECandidates) > maxCandidates {
		w.fail("too many ICE candidates: %d", len(p.ICECandidates))
		return
	}
	if n := len(p.QUICCertFingerprint); n != 0 && n != 32 {
		w.fail("invalid QUIC certificate fingerprint length: %d", n)
		return
	}
	w.string(p.ICEUfrag, maxICEFieldLen)
	w.string(p.ICEPwd, maxICEFieldLen)
	w.byte(byte(len(p.ICECandidates)))
	for _, c := range p.ICECandidates {
		w.string(c, maxCandidateLen)
	}
	w.byte(byte(len(p.QUICCertFingerprint)))
	w.b = append(w.b, p.QUICCertFingerprint...)
}

func (p *PunchInfo) decode(r *reader) {
	p.ICEUfrag = r.string(maxICEFieldLen)
	p.ICEPwd = r.string(maxICEFieldLen)
	n := r.byte()
	if n > maxCandidates {
		r.fail("too many ICE candidates: %d", n)
		return
	}
	p.ICECandidates = make([]string, n)
	for i := range p.ICECandidates {
		p.ICECandidates[i] = r.string(maxCandidateLen)
	}
	if n := r.byte(); n != 0 && n != 32 {
		r.fail("invalid QUIC certificate fingerprint length: %d", n)
	} else if n == 32 {
		p.QUICCertFingerprint = bytes.Clone(r.bytes(32))
	}
}

func (o PunchOutcome) encode(w *writer)  { w.bool(o.OK) }
func (o *PunchOutcome) decode(r *reader) { o.OK = r.bool() }

func (a Attempt) encode(w *writer) {
	w.string(string(a.Tier), maxTierLen)
	w.bool(a.Commit)
}

func (a *Attempt) decode(r *reader) {
	a.Tier = carrier.ID(r.string(maxTierLen))
	a.Commit = r.bool()
}

// control frames are sent only after negotiation has finished, so an older peer never reads one.
type control struct {
	kind byte
}

const controlBye = 1

func (c control) encode(w *writer) { w.byte(c.kind) }

// decode skips whatever follows the kind, so a future kind may carry a body.
func (c *control) decode(r *reader) {
	c.kind = r.byte()
	r.bytes(len(r.p))
}

// writer and reader keep the first error, so message codecs read straight through.
type writer struct {
	b   []byte
	err error
}

func (w *writer) fail(format string, args ...any) { w.err = cmp.Or(w.err, invalid(format, args...)) }
func (w *writer) byte(v byte)                     { w.b = append(w.b, v) }

func (w *writer) bool(v bool) {
	if v {
		w.byte(1)
	} else {
		w.byte(0)
	}
}

func (w *writer) string(s string, limit int) {
	if len(s) > limit {
		w.fail("string length %d exceeds %d", len(s), limit)
		return
	}
	w.b = append(binary.BigEndian.AppendUint16(w.b, uint16(len(s))), s...)
}

type reader struct {
	p   []byte
	err error
}

func (r *reader) fail(format string, args ...any) { r.err = cmp.Or(r.err, invalid(format, args...)) }

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.p) {
		r.fail("truncated payload")
		return nil
	}
	b := r.p[:n]
	r.p = r.p[n:]
	return b
}

func (r *reader) byte() byte {
	if b := r.bytes(1); len(b) == 1 {
		return b[0]
	}
	return 0
}

func (r *reader) bool() bool {
	v := r.byte()
	if v > 1 {
		r.fail("invalid boolean %d", v)
	}
	return v == 1
}

func (r *reader) string(limit int) string {
	b := r.bytes(2)
	if b == nil {
		return ""
	}
	n := int(binary.BigEndian.Uint16(b))
	if n > limit {
		r.fail("string length %d exceeds %d", n, limit)
		return ""
	}
	return string(r.bytes(n))
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInvalidMessage}, args...)...)
}
