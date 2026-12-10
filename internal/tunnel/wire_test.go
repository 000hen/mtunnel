package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"

	"mtunnel-libp2p/internal/carrier"
)

func TestSharedCascade(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		local []carrier.ID
		peer  []carrier.ID
		want  []carrier.ID
	}{
		{
			name:  "both floor only",
			local: []carrier.ID{carrier.Libp2p},
			peer:  []carrier.ID{carrier.Libp2p},
			want:  []carrier.ID{carrier.Libp2p},
		},
		{
			name:  "everything shared gives the full ladder",
			local: []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
			peer:  []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
			want:  []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
		},
		{
			name:  "a tier only one side supports is not a rung",
			local: []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
			peer:  []carrier.ID{carrier.QUIC, carrier.Libp2p},
			want:  []carrier.ID{carrier.QUIC, carrier.Libp2p},
		},
		{
			name:  "incompatible forcing leaves only the floor",
			local: []carrier.ID{carrier.WireGuard, carrier.Libp2p},
			peer:  []carrier.ID{carrier.QUIC, carrier.Libp2p},
			want:  []carrier.ID{carrier.Libp2p},
		},
		{
			name:  "slice order does not change cascade order",
			local: []carrier.ID{carrier.Libp2p, carrier.QUIC, carrier.WireGuard},
			peer:  []carrier.ID{carrier.QUIC, carrier.WireGuard, carrier.Libp2p},
			want:  []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
		},
		{
			name:  "the floor is appended even when nobody advertised it",
			local: []carrier.ID{carrier.QUIC},
			peer:  []carrier.ID{carrier.QUIC},
			want:  []carrier.ID{carrier.QUIC, carrier.Libp2p},
		},
		{
			name:  "an unknown tier is not a rung",
			local: []carrier.ID{"carrier-pigeon", carrier.Libp2p},
			peer:  []carrier.ID{"carrier-pigeon", carrier.Libp2p},
			want:  []carrier.ID{carrier.Libp2p},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := SharedCascade(tt.local, tt.peer)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("SharedCascade(%v, %v) = %v, want %v", tt.local, tt.peer, got, tt.want)
			}
			// Both sides must walk the same ladder without another round trip.
			if mirrored := SharedCascade(tt.peer, tt.local); !reflect.DeepEqual(mirrored, got) {
				t.Errorf("SharedCascade is not symmetric: %v from the other side, want %v", mirrored, got)
			}
		})
	}
}

func TestRequiredCascade(t *testing.T) {
	t.Parallel()

	auto := Hello{SupportedTiers: []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p}}
	forcedWireGuard := Hello{SupportedTiers: []carrier.ID{carrier.WireGuard, carrier.Libp2p}, RequiredTier: carrier.WireGuard}
	forcedQUIC := Hello{SupportedTiers: []carrier.ID{carrier.QUIC, carrier.Libp2p}, RequiredTier: carrier.QUIC}

	cascade, err := RequiredCascade(auto, forcedWireGuard)
	if err != nil {
		t.Fatalf("RequiredCascade(auto, forced) = %v", err)
	}
	if want := []carrier.ID{carrier.WireGuard}; !reflect.DeepEqual(cascade, want) {
		t.Fatalf("RequiredCascade(auto, forced) = %v, want %v", cascade, want)
	}
	if !TierRequired(auto, forcedWireGuard) {
		t.Fatal("TierRequired(auto, forced) = false, want true")
	}
	if _, err := RequiredCascade(forcedWireGuard, forcedQUIC); err == nil {
		t.Fatal("RequiredCascade(disagreeing forced tiers) succeeded")
	}
	if _, err := RequiredCascade(Hello{SupportedTiers: []carrier.ID{carrier.Libp2p}, RequiredTier: carrier.WireGuard}, auto); err == nil {
		t.Fatal("RequiredCascade(unsupported required tier) succeeded")
	}
}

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

func TestExchangePunchOutcome(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		client     bool
		host       bool
		wantAgreed bool
	}{
		{name: "both landed", client: true, host: true, wantAgreed: true},
		{name: "neither landed", client: false, host: false, wantAgreed: false},
		{name: "client landed, host did not", client: true, host: false, wantAgreed: false},
		{name: "host landed, client did not", client: false, host: true, wantAgreed: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clientConn, hostConn := connPair(t)
			client := NewExchange(clientConn)
			host := NewExchange(hostConn)
			ctx := context.Background()

			type outcome struct {
				agreed bool
				err    error
			}
			hostDone := make(chan outcome, 1)
			go func() {
				agreed, err := host.ExchangePunchOutcome(ctx, tt.host)
				hostDone <- outcome{agreed, err}
			}()

			clientAgreed, err := client.ExchangePunchOutcome(ctx, tt.client)
			if err != nil {
				t.Fatalf("client ExchangePunchOutcome: %v", err)
			}
			got := <-hostDone
			if got.err != nil {
				t.Fatalf("host ExchangePunchOutcome: %v", got.err)
			}
			if clientAgreed != tt.wantAgreed {
				t.Errorf("client agreed = %v, want %v", clientAgreed, tt.wantAgreed)
			}
			if got.agreed != clientAgreed {
				t.Errorf("host agreed = %v, client agreed = %v - the two sides disagree", got.agreed, clientAgreed)
			}
		})
	}
}

func TestExchangeAttempt(t *testing.T) {
	t.Parallel()

	clientConn, hostConn := connPair(t)
	client := NewExchange(clientConn)
	host := NewExchange(hostConn)
	ctx := context.Background()

	sent := []Attempt{{Tier: carrier.WireGuard}, {Tier: carrier.WireGuard, Commit: true}, {Tier: carrier.QUIC}, {Tier: carrier.Libp2p}}
	errs := make(chan error, 1)
	go func() {
		for _, a := range sent {
			if err := client.SendAttempt(ctx, a); err != nil {
				errs <- err
				return
			}
		}
		errs <- nil
	}()

	for i, want := range sent {
		got, err := host.ReceiveAttempt(ctx)
		if err != nil {
			t.Fatalf("receive attempt %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("attempt %d = %+v, want %+v", i, got, want)
		}
	}
	if err := <-errs; err != nil {
		t.Fatalf("send attempts: %v", err)
	}
}

func TestReceiveAttemptHonoursContext(t *testing.T) {
	t.Parallel()

	_, hostConn := connPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := NewExchange(hostConn).ReceiveAttempt(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReceiveAttempt = %v, want context.Canceled", err)
	}
}

func TestReceiveAttemptRejectsOversizeFrame(t *testing.T) {
	t.Parallel()

	wire := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, maxFrameSize+1))
	if _, err := NewExchange(wire).ReceiveAttempt(context.Background()); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("ReceiveAttempt error = %v, want errFrameTooLarge", err)
	}
}

func TestReceiveAttemptRejectsMalformedFrame(t *testing.T) {
	t.Parallel()

	wire := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, 2))
	wire.Write([]byte{wireVersion, 2}) // Commit must be 0 or 1.
	if _, err := NewExchange(wire).ReceiveAttempt(context.Background()); !errors.Is(err, errInvalidMessage) {
		t.Fatalf("ReceiveAttempt error = %v, want errInvalidMessage", err)
	}
}

func TestDecodeRejectsMalformedPayloads(t *testing.T) {
	t.Parallel()

	validHello, err := encodePayload(Hello{SupportedTiers: []carrier.ID{carrier.Libp2p}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		into decoder
	}{
		{name: "wrong version", data: []byte{2, 1}, into: &PunchOutcome{}},
		{name: "empty payload", data: nil, into: &PunchOutcome{}},
		{name: "attempt trailing bytes", data: []byte{wireVersion, 0, 0, 0, 0}, into: &Attempt{}},
		{name: "outcome invalid boolean", data: []byte{wireVersion, 2}, into: &PunchOutcome{}},
		{name: "outcome trailing bytes", data: []byte{wireVersion, 1, 0}, into: &PunchOutcome{}},
		// The counts are checked before allocating, so tiny inputs stay tiny.
		{name: "hello huge tier count", data: []byte{wireVersion, 0xFF}, into: &Hello{}},
		{name: "hello oversized tier name", data: []byte{wireVersion, 1, 0xFF, 0xFF}, into: &Hello{}},
		{name: "hello oversized credential", data: []byte{wireVersion, 1, 0, 1, 'q', 0xFF, 0xFF}, into: &Hello{}},
		{name: "hello trailing bytes", data: append(validHello, 0x01), into: &Hello{}},
		{name: "hello truncated", data: validHello[:len(validHello)-1], into: &Hello{}},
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

func TestSendAttemptRejectsOversizedTier(t *testing.T) {
	t.Parallel()

	var wire bytes.Buffer
	err := NewExchange(&wire).SendAttempt(context.Background(), Attempt{Tier: carrier.ID(make([]byte, maxFrameSize))})
	if !errors.Is(err, errInvalidMessage) {
		t.Fatalf("SendAttempt error = %v, want errInvalidMessage", err)
	}
	if wire.Len() != 0 {
		t.Fatalf("SendAttempt wrote %d bytes for an oversized message", wire.Len())
	}
}

func TestCodecRoundTrip(t *testing.T) {
	t.Parallel()

	for _, want := range []message{
		Hello{
			SupportedTiers: []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
			Credentials:    map[carrier.ID][]byte{carrier.WireGuard: {1, 2, 3, 30: 0xFF}, carrier.QUIC: {0xDE, 0xAD}},
			PunchAttempts:  3,
		},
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

	aHello := Hello{SupportedTiers: []carrier.ID{carrier.WireGuard, carrier.Libp2p}, Credentials: map[carrier.ID][]byte{carrier.WireGuard: {0xAA}}}
	bHello := Hello{SupportedTiers: []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p}, Credentials: map[carrier.ID][]byte{carrier.WireGuard: {0xBB}}}
	aInfo := PunchInfo{ICEUfrag: "aaaa", ICEPwd: "apwd", ICECandidates: []string{"a-cand"}}
	bInfo := PunchInfo{ICEUfrag: "bbbb", ICEPwd: "bpwd", ICECandidates: []string{"b-cand"}}

	type outcome struct {
		tier      carrier.ID
		peerHello Hello
		peerInfo  PunchInfo
		err       error
	}
	run := func(conn net.Conn, hello Hello, info PunchInfo) <-chan outcome {
		out := make(chan outcome, 1)
		go func() {
			x := NewExchange(conn)
			tier, peerHello, err := x.Negotiate(context.Background(), hello)
			if err != nil {
				out <- outcome{err: err}
				return
			}
			peerInfo, err := swap(context.Background(), x, info, "punch info")
			out <- outcome{tier: tier, peerHello: peerHello, peerInfo: peerInfo, err: err}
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
	if a.tier != carrier.WireGuard || b.tier != carrier.WireGuard {
		t.Fatalf("resolved tiers = a %q / b %q, want wireguard on both", a.tier, b.tier)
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

	_, _, err := NewExchange(conn).Negotiate(ctx, Hello{SupportedTiers: []carrier.ID{carrier.Libp2p}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Negotiate error = %v, want context.Canceled", err)
	}
}
