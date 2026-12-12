package quicnet

import (
	"bytes"
	"encoding/hex"
	mrand "math/rand/v2"
	"slices"
	"testing"
	"time"
)

// quic-go's datagram limit at a 1280-byte packet size.
const testLimit = 1243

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

var fragmentGoldens = []string{
	"01006869",
	"01412c78",
	"0201000000070005000268656c",
	"020100000007000501026c6f",
}

func TestFragmentGoldens(t *testing.T) {
	t.Parallel()
	var got []string
	for _, w := range []struct {
		flow    uint64
		payload string
	}{{0, "hi"}, {300, "x"}} {
		d, frames := capture(testLimit)
		if err := d.write(w.flow, []byte(w.payload)); err != nil || len(*frames) != 1 {
			t.Fatalf("write flow %d %q: %v, %d frames", w.flow, w.payload, err, len(*frames))
		}
		got = append(got, hex.EncodeToString((*frames)[0]))
	}
	hello := []byte("hello")
	for index := range 2 {
		start, end := fragmentSpan(len(hello), 2, index)
		got = append(got, hex.EncodeToString(appendFragment(nil, 1, 7, len(hello), index, 2, hello[start:end])))
	}
	if !slices.Equal(got, fragmentGoldens) {
		t.Errorf("frames = %q, want %q", got, fragmentGoldens)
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
		frame, _ := hex.DecodeString(tc.frame)
		flow, payload, ok := r.accept(frame, time.Unix(0, 0))
		if ok != (tc.want != "") || (ok && (flow != tc.flow || string(payload) != tc.want)) {
			t.Errorf("accept(%s) = %d %q %v, want %d %q", tc.frame, flow, payload, ok, tc.flow, tc.want)
		}
	}
}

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

// A datagram completes only once every fragment arrives, the last within 300 ms of the first.
func TestIncompleteDatagramsAreDropped(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		lost     int           // index of a fragment never delivered, or -1
		late     time.Duration // delay of the last fragment
		complete bool
	}{
		{"every fragment just in time", -1, 300*time.Millisecond - time.Nanosecond, true},
		{"last fragment too late", -1, 300 * time.Millisecond, false},
		{"one fragment lost", 1, 0, false},
	} {
		d, frames := capture(testLimit)
		if err := d.write(1, randomBytes(t, 4000)); err != nil {
			t.Fatalf("write: %v", err)
		}
		r := newReassembler()
		t0, ok := time.Unix(100, 0), false
		for i, frame := range *frames {
			if i == len(*frames)-1 {
				t0 = t0.Add(tc.late)
			}
			if i != tc.lost {
				_, _, ok = r.accept(frame, t0)
			}
		}
		if ok != tc.complete {
			t.Errorf("%s: complete = %v, want %v", tc.name, ok, tc.complete)
		}
	}
}

// Eviction takes the oldest partial, so exactly the newest that fit 64 partials and 1 MiB complete.
func TestReassemblyCaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		total, kept int
	}{
		{"largest payloads hit the byte cap", maxUDPPayload, (1 << 20) / maxUDPPayload},
		{"small payloads hit the count cap", 100, 64},
	} {
		frag := func(seq uint32, index int) []byte {
			start, end := fragmentSpan(tc.total, 2, index)
			return appendFragment(nil, 0, seq, tc.total, index, 2, make([]byte, end-start))
		}
		const sent = 200
		r := newReassembler()
		t0 := time.Unix(0, 0)
		for seq := range uint32(sent) {
			r.accept(frag(seq, 0), t0.Add(time.Duration(seq)))
		}
		oldestKept := uint32(sent - tc.kept)
		if _, _, ok := r.accept(frag(oldestKept, 1), t0.Add(sent)); !ok {
			t.Errorf("%s: the oldest of the newest %d datagrams was evicted", tc.name, tc.kept)
		}
		if _, _, ok := r.accept(frag(oldestKept-1, 1), t0.Add(sent)); ok {
			t.Errorf("%s: a datagram older than the newest %d outlived the cap", tc.name, tc.kept)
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

// Each datagram is prefixed by its one-byte length; the clock advances a millisecond per datagram.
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
