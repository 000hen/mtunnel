package quicnet

import (
	"bytes"
	"encoding/hex"
	"errors"
	mrand "math/rand/v2"
	"testing"
	"time"
)

// testLimit is the datagram limit quic-go reports at a 1280-byte packet size.
const testLimit = 1243

// capture is a datagramSender that records each frame instead of sending it.
func capture(limit int) (*datagramSender, *[][]byte) {
	var frames [][]byte
	return &datagramSender{
		limit: limit,
		send: func(frame []byte) error {
			frames = append(frames, append([]byte(nil), frame...))
			return nil
		},
	}, &frames
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

var fragmentGoldens = []string{
	"01006869",
	"01412c78",
	"0201000000070005000268656c",
	"020100000007000501026c6f",
}

func TestFragmentGoldens(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		flow    uint64
		payload string
		want    string
	}{
		{0, "hi", "01006869"},
		{300, "x", "01412c78"},
	} {
		d, frames := capture(testLimit)
		if err := d.write(tc.flow, []byte(tc.payload)); err != nil {
			t.Fatalf("write: %v", err)
		}
		if len(*frames) != 1 || hex.EncodeToString((*frames)[0]) != tc.want {
			t.Errorf("whole flow %d %q = %x, want [%s]", tc.flow, tc.payload, *frames, tc.want)
		}
	}

	hello := []byte("hello")
	for index, want := range []string{"0201000000070005000268656c", "020100000007000501026c6f"} {
		start, end := fragmentSpan(len(hello), 2, index)
		got := appendFragment(nil, 1, 7, len(hello), index, 2, hello[start:end])
		if hex.EncodeToString(got) != want {
			t.Errorf("fragment %d of %q = %x, want %s", index, hello, got, want)
		}
	}

	r := newReassembler()
	for _, tc := range []struct {
		frame string
		flow  uint64
		want  string
	}{
		{"01006869", 0, "hi"},
		{"01412c78", 300, "x"},
		{"0201000000070005000268656c", 0, ""},
		{"020100000007000501026c6f", 1, "hello"},
	} {
		flow, payload, ok := r.accept(mustHex(t, tc.frame), time.Unix(0, 0))
		if ok != (tc.want != "") || (ok && (flow != tc.flow || string(payload) != tc.want)) {
			t.Errorf("accept(%s) = %d %q %v, want %d %q", tc.frame, flow, payload, ok, tc.flow, tc.want)
		}
	}
}

func TestFragmentRoundTrip(t *testing.T) {
	t.Parallel()
	const flow = 1
	wholeMax := testLimit - 2
	for _, size := range []int{0, 1, wholeMax, wholeMax + 1, 1400, 4000, maxUDPPayload} {
		payload := randomBytes(t, size)
		d, frames := capture(testLimit)
		if err := d.write(flow, payload); err != nil {
			t.Fatalf("write %d bytes: %v", size, err)
		}
		if whole := size <= wholeMax; whole != (len(*frames) == 1 && (*frames)[0][0] == kindWhole) {
			t.Errorf("%d bytes: %d frames, want whole = %v", size, len(*frames), whole)
		}
		if len(*frames) > maxFragments {
			t.Errorf("%d bytes: %d frames, more than %d", size, len(*frames), maxFragments)
		}
		r := newReassembler()
		var got []byte
		completions := 0
		for _, frame := range *frames {
			if len(frame) > testLimit {
				t.Fatalf("%d bytes: a %d-byte frame exceeds the %d limit", size, len(frame), testLimit)
			}
			if gotFlow, p, ok := r.accept(frame, time.Unix(0, 0)); ok {
				completions++
				got = p
				if gotFlow != flow {
					t.Errorf("%d bytes: flow %d, want %d", size, gotFlow, flow)
				}
			}
		}
		if completions != 1 || !bytes.Equal(got, payload) {
			t.Errorf("%d bytes: %d completions, payload intact %v", size, completions, bytes.Equal(got, payload))
		}
		if r.reserved != 0 || len(r.partials) != 0 {
			t.Errorf("%d bytes: %d partials and %d bytes left reserved", size, len(r.partials), r.reserved)
		}
	}
}

// Fragments of interleaved datagrams, shuffled and partly duplicated, still yield each datagram
// exactly once.
func TestFragmentPermutationsAndDuplicates(t *testing.T) {
	t.Parallel()
	rng := mrand.New(mrand.NewPCG(4, 2))
	for round := range 200 {
		d, frames := capture(testLimit)
		want := map[uint64][]byte{}
		for flow := range uint64(4) {
			payload := make([]byte, rng.IntN(6000))
			for i := range payload {
				payload[i] = byte(rng.Uint32())
			}
			want[flow] = payload
			if err := d.write(flow, payload); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		stream := append([][]byte(nil), *frames...)
		for _, frame := range *frames {
			if rng.IntN(4) == 0 {
				stream = append(stream, frame)
			}
		}
		rng.Shuffle(len(stream), func(i, j int) { stream[i], stream[j] = stream[j], stream[i] })

		r := newReassembler()
		got := map[uint64]int{}
		for _, frame := range stream {
			flow, payload, ok := r.accept(frame, time.Unix(0, 0))
			if !ok {
				continue
			}
			got[flow]++
			if !bytes.Equal(payload, want[flow]) {
				t.Fatalf("round %d: flow %d reassembled wrongly", round, flow)
			}
		}
		for flow := range want {
			// A duplicate of a whole datagram is a fresh datagram, as a duplicated UDP packet is.
			if got[flow] < 1 {
				t.Fatalf("round %d: flow %d never completed", round, flow)
			}
		}
	}
}

func TestFragmentLossDropsWholeDatagram(t *testing.T) {
	t.Parallel()
	d, frames := capture(testLimit)
	if err := d.write(1, randomBytes(t, 4000)); err != nil {
		t.Fatalf("write: %v", err)
	}
	t0 := time.Unix(0, 0)
	r := newReassembler()
	for i, frame := range *frames {
		if i == 1 {
			continue
		}
		if _, _, ok := r.accept(frame, t0); ok {
			t.Fatal("a datagram missing a fragment completed")
		}
	}
	// The next fragment past the TTL expires the partial.
	d2, frames2 := capture(testLimit)
	d2.seq.Store(100)
	if err := d2.write(2, randomBytes(t, 4000)); err != nil {
		t.Fatalf("write: %v", err)
	}
	r.accept((*frames2)[0], t0.Add(reassemblyTTL))
	if _, stale := r.partials[partialKey{flow: 1, seq: 1}]; stale {
		t.Error("the incomplete datagram outlived the TTL")
	}
}

func TestFragmentExpiry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		delay    time.Duration
		complete bool
	}{
		{reassemblyTTL - time.Nanosecond, true},
		{reassemblyTTL, false},
	} {
		d, frames := capture(testLimit)
		if err := d.write(1, randomBytes(t, 2000)); err != nil {
			t.Fatalf("write: %v", err)
		}
		t0 := time.Unix(100, 0)
		r := newReassembler()
		r.accept((*frames)[0], t0)
		_, _, ok := r.accept((*frames)[1], t0.Add(tc.delay))
		if ok != tc.complete {
			t.Errorf("second fragment after %v: complete = %v, want %v", tc.delay, ok, tc.complete)
		}
	}
}

func TestReassemblyMemoryCap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		total int
	}{
		{"largest payloads hit the byte cap", maxUDPPayload},
		{"small payloads hit the count cap", 100},
	} {
		r := newReassembler()
		t0 := time.Unix(0, 0)
		var last []byte
		for seq := range uint32(200) {
			start, end := fragmentSpan(tc.total, 2, 0)
			chunk := make([]byte, end-start)
			r.accept(appendFragment(nil, 0, seq, tc.total, 0, 2, chunk), t0.Add(time.Duration(seq)))
			if len(r.partials) > maxPartials || r.reserved > maxReservedBytes {
				t.Fatalf("%s: %d partials holding %d bytes", tc.name, len(r.partials), r.reserved)
			}
			start, end = fragmentSpan(tc.total, 2, 1)
			last = appendFragment(nil, 0, seq, tc.total, 1, 2, make([]byte, end-start))
		}
		// Eviction takes the oldest, so the newest partial can still complete.
		if _, _, ok := r.accept(last, t0.Add(200)); !ok {
			t.Errorf("%s: the newest datagram was evicted", tc.name)
		}
	}
}

func TestMalformedDatagramsAreDropped(t *testing.T) {
	t.Parallel()
	frag := func(total, index, count, chunk int) []byte {
		return appendFragment(nil, 1, 9, total, index, count, make([]byte, chunk))
	}
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"empty", nil},
		{"unknown kind", []byte{0x03, 0x00, 'x'}},
		{"kind zero", []byte{0x00, 0x00, 'x'}},
		{"no flow", []byte{kindWhole}},
		{"truncated flow varint", []byte{kindWhole, 0x41}},
		{"non-minimal flow varint", []byte{kindWhole, 0x40, 0x01, 'x'}},
		{"truncated fragment header", []byte{kindFragment, 0x01, 0, 0, 0, 9, 0, 10, 0}},
		{"total above the UDP maximum", frag(maxUDPPayload+1, 0, 64, 1024)},
		{"count of one", frag(10, 0, 1, 10)},
		{"count of zero", frag(10, 0, 0, 10)},
		{"count above the fragment cap", frag(6500, 0, 65, 100)},
		{"count above total", frag(3, 0, 4, 1)},
		{"index equal to count", frag(10, 2, 2, 5)},
		{"chunk shorter than its span", frag(10, 0, 2, 4)},
		{"chunk longer than its span", frag(10, 1, 2, 6)},
	} {
		r := newReassembler()
		if _, _, ok := r.accept(tc.frame, time.Unix(0, 0)); ok {
			t.Errorf("%s: accepted", tc.name)
		}
		if len(r.partials) != 0 || r.reserved != 0 {
			t.Errorf("%s: allocated a partial", tc.name)
		}
	}

	// A fragment that reuses an in-flight key with another shape cannot belong to it.
	r := newReassembler()
	r.accept(appendFragment(nil, 1, 9, 10, 0, 2, make([]byte, 5)), time.Unix(0, 0))
	for _, shape := range [][]byte{
		appendFragment(nil, 1, 9, 12, 1, 2, make([]byte, 6)),
		appendFragment(nil, 1, 9, 10, 1, 3, make([]byte, 3)),
	} {
		if _, _, ok := r.accept(shape, time.Unix(0, 0)); ok || r.partials[partialKey{1, 9}].have != 1 {
			t.Errorf("a fragment of another shape joined the partial: %x", shape)
		}
	}
}

func TestOversizeWriteIsRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		limit int
		size  int
	}{
		{"above the UDP maximum", testLimit, maxUDPPayload + 1},
		{"more fragments than the cap", 1000, maxUDPPayload},
		{"limit too small for a fragment header", 10, 20},
	} {
		d, frames := capture(tc.limit)
		if err := d.write(1, make([]byte, tc.size)); !errors.Is(err, errDatagramTooLarge) {
			t.Errorf("%s: write = %v, want errDatagramTooLarge", tc.name, err)
		}
		if len(*frames) != 0 {
			t.Errorf("%s: %d frames sent", tc.name, len(*frames))
		}
	}
}

// FuzzAcceptDatagram feeds a sequence of datagrams, each prefixed by its one-byte length, with the
// clock advancing a millisecond per datagram. No input may panic or break a cap.
func FuzzAcceptDatagram(f *testing.F) {
	var all []byte
	for _, g := range fragmentGoldens {
		b, _ := hex.DecodeString(g)
		f.Add(append([]byte{byte(len(b))}, b...))
		all = append(append(all, byte(len(b))), b...)
	}
	f.Add(all)
	f.Fuzz(func(t *testing.T, input []byte) {
		r := newReassembler()
		now := time.Unix(0, 0)
		for len(input) > 0 {
			n := min(int(input[0]), len(input)-1)
			datagram := input[1 : 1+n]
			input = input[1+n:]
			now = now.Add(time.Millisecond)
			if _, payload, ok := r.accept(datagram, now); ok && len(payload) > maxUDPPayload {
				t.Fatalf("delivered %d bytes, above the UDP maximum", len(payload))
			}
			reserved := 0
			for _, p := range r.partials {
				reserved += len(p.buf)
			}
			if len(r.partials) > maxPartials || r.reserved > maxReservedBytes || reserved != r.reserved {
				t.Fatalf("%d partials, %d bytes reserved, %d bytes held", len(r.partials), r.reserved, reserved)
			}
		}
	})
}
