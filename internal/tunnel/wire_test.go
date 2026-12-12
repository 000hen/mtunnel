package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEffectivePunchAttempts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		local, peer, want uint8
	}{
		{local: 4, peer: 0, want: 1},
		{local: 0, peer: 4, want: 1},
		{local: 0, peer: 0, want: 1},
		{local: 2, peer: 2, want: 2},
		{local: 5, peer: 2, want: 2},
		{local: 1, peer: 9, want: 1},
	}
	for _, tt := range tests {
		got := EffectivePunchAttempts(tt.local, tt.peer)
		if got != tt.want {
			t.Errorf("EffectivePunchAttempts(%d, %d) = %d, want %d", tt.local, tt.peer, got, tt.want)
		}
		// Both sides compute this independently; asymmetry would desynchronise the retry.
		if mirrored := EffectivePunchAttempts(tt.peer, tt.local); mirrored != got {
			t.Errorf("EffectivePunchAttempts is not symmetric: %d from the other side, want %d", mirrored, got)
		}
	}
}

func TestEffectiveHandshakeTimeout(t *testing.T) {
	t.Parallel()
	tests := []struct {
		local, peer, want time.Duration
	}{
		{local: 6 * time.Second, peer: 6 * time.Second, want: 6 * time.Second},
		{local: 6 * time.Second, peer: 20 * time.Second, want: 20 * time.Second},
		{local: 6 * time.Second, peer: 0, want: 6 * time.Second},
	}
	for _, tt := range tests {
		got := EffectiveHandshakeTimeout(tt.local, tt.peer)
		if got != tt.want {
			t.Errorf("EffectiveHandshakeTimeout(%v, %v) = %v, want %v", tt.local, tt.peer, got, tt.want)
		}
		// Both sides compute this independently; asymmetry would let one give up mid-handshake.
		if mirrored := EffectiveHandshakeTimeout(tt.peer, tt.local); mirrored != got {
			t.Errorf("EffectiveHandshakeTimeout is not symmetric: %v from the other side, want %v", mirrored, got)
		}
	}
}

func TestReadFrameRejectsOversizeFrame(t *testing.T) {
	t.Parallel()

	wire := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, maxFrameSize+1))
	if err := readFrame(wire, &Outcome{}); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("readFrame error = %v, want errFrameTooLarge", err)
	}
}

func TestReadFrameRejectsMalformedFrame(t *testing.T) {
	t.Parallel()

	wire := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, 2))
	wire.Write([]byte{wireVersion, 2}) // OK must be 0 or 1.
	if err := readFrame(wire, &Outcome{}); !errors.Is(err, errInvalidMessage) {
		t.Fatalf("readFrame error = %v, want errInvalidMessage", err)
	}
}

func TestDecodeRejectsMalformedPayloads(t *testing.T) {
	t.Parallel()

	validHello, err := encodePayload(Hello{Paths: libp2pPath, PunchAttempts: 1, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	overlongHandshake := binary.BigEndian.AppendUint32(slices.Clone(validHello[:len(validHello)-4]), uint32(MaxHandshakeTimeout/time.Millisecond)+1)
	tests := []struct {
		name string
		data []byte
		into decoder
	}{
		{name: "wrong version", data: []byte{2, 1}, into: &Outcome{}},
		{name: "empty payload", data: nil, into: &Outcome{}},
		{name: "outcome invalid boolean", data: []byte{wireVersion, 2}, into: &Outcome{}},
		{name: "outcome trailing bytes", data: []byte{wireVersion, 1, 0}, into: &Outcome{}},
		{name: "hello trailing bytes", data: append(validHello, 0x01), into: &Hello{}},
		{name: "hello truncated", data: validHello[:len(validHello)-1], into: &Hello{}},
		{name: "hello truncated fingerprint", data: []byte{wireVersion, 0x03, 0xAA}, into: &Hello{}},
		{name: "hello handshake timeout above the maximum", data: overlongHandshake, into: &Hello{}},
		{name: "punch info huge candidate count", data: []byte{wireVersion, 0, 0, 0, 0, 0xFF}, into: &PunchInfo{}},
		{name: "punch info oversized candidate", data: []byte{wireVersion, 0, 0, 0, 0, 1, 0xFF, 0xFF}, into: &PunchInfo{}},
		{name: "punch info trailing bytes", data: []byte{wireVersion, 0, 0, 0, 0, 0, 1, 0}, into: &PunchInfo{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := decodePayload(tt.data, tt.into); !errors.Is(err, errInvalidMessage) {
				t.Fatalf("decodePayload(%x) = %v, want errInvalidMessage", tt.data, err)
			}
		})
	}
}

func TestWriteFrameRejectsOversizedField(t *testing.T) {
	t.Parallel()

	for _, m := range []message{
		PunchInfo{ICEUfrag: strings.Repeat("u", maxICEFieldLen+1)},
		Hello{HandshakeTimeout: MaxHandshakeTimeout + time.Millisecond},
	} {
		var wire bytes.Buffer
		if err := writeFrame(&wire, m); !errors.Is(err, errInvalidMessage) {
			t.Fatalf("writeFrame(%T) error = %v, want errInvalidMessage", m, err)
		}
		if wire.Len() != 0 {
			t.Fatalf("writeFrame wrote %d bytes for an oversized %T", wire.Len(), m)
		}
	}
}

func TestCodecRoundTrip(t *testing.T) {
	t.Parallel()

	for _, want := range []message{
		Hello{Paths: punchPath | libp2pPath, Fingerprint: pinnedBytes(0x10), PunchAttempts: 3, HandshakeTimeout: MaxHandshakeTimeout},
		Outcome{OK: true},
		PunchInfo{
			ICEUfrag:      "ufrag",
			ICEPwd:        "password",
			ICECandidates: []string{"candidate:1 1 udp ...", "candidate:2 1 udp ..."},
		},
	} {
		payload, err := encodePayload(want)
		if err != nil {
			t.Fatalf("encode %T: %v", want, err)
		}
		got := reflect.New(reflect.TypeOf(want))
		if err := decodePayload(payload, got.Interface().(decoder)); err != nil {
			t.Fatalf("decode %T: %v", want, err)
		}
		if !reflect.DeepEqual(got.Elem().Interface(), want) {
			t.Fatalf("round trip = %+v, want %+v", got.Elem().Interface(), want)
		}
	}
}

// TestExchangeBothPhases runs Hello then PunchInfo over one Exchange, as the real
// handshake does; framing must not let one phase consume the next one's bytes.
func TestExchangeBothPhases(t *testing.T) {
	t.Parallel()
	aConn, bConn := connPair(t)

	aHello := Hello{Paths: punchPath | libp2pPath, Fingerprint: pinnedBytes(0xAA), PunchAttempts: 2}
	bHello := Hello{Paths: libp2pPath, Fingerprint: pinnedBytes(0xBB), PunchAttempts: 1}
	aInfo := PunchInfo{ICEUfrag: "aaaa", ICEPwd: "apwd", ICECandidates: []string{"a-cand"}}
	bInfo := PunchInfo{ICEUfrag: "bbbb", ICEPwd: "bpwd", ICECandidates: []string{"b-cand"}}

	type outcome struct {
		peerHello Hello
		peerInfo  PunchInfo
		err       error
	}
	run := func(conn net.Conn, hello Hello, info PunchInfo) <-chan outcome {
		out := make(chan outcome, 1)
		go func() {
			var o outcome
			x := conn
			if o.err = swap(context.Background(), x, hello, &o.peerHello); o.err == nil {
				o.err = swap(context.Background(), x, info, &o.peerInfo)
			}
			out <- o
		}()
		return out
	}

	aOut := run(aConn, aHello, aInfo)
	bOut := run(bConn, bHello, bInfo)
	a := <-aOut
	b := <-bOut

	if a.err != nil || b.err != nil {
		t.Fatalf("exchange errors: a=%v b=%v", a.err, b.err)
	}
	if !reflect.DeepEqual(a.peerHello, bHello) || !reflect.DeepEqual(b.peerHello, aHello) {
		t.Errorf("peer hellos = %+v / %+v, want %+v / %+v", a.peerHello, b.peerHello, bHello, aHello)
	}
	if !reflect.DeepEqual(a.peerInfo, bInfo) || !reflect.DeepEqual(b.peerInfo, aInfo) {
		t.Errorf("peer punch info = %+v / %+v, want %+v / %+v", a.peerInfo, b.peerInfo, bInfo, aInfo)
	}
}

func TestExchangeContextCancel(t *testing.T) {
	t.Parallel()
	conn, peer := connPair(t)

	// Drain the local Hello so the write completes, then never reply.
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	ctx, cancel := context.WithCancel(context.Background())
	go cancel()

	err := swap(ctx, conn, Hello{Paths: libp2pPath}, &Hello{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("swap error = %v, want context.Canceled", err)
	}
}
