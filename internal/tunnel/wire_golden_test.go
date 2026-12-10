package tunnel

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"mtunnel-libp2p/internal/carrier"
)

func pinnedBytes(start byte) (b [32]byte) {
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// TestFramesArePinned fixes every negotiate frame byte for byte, length prefix
// included. Generation-2 builds in the field speak exactly these bytes, so a
// difference here is a wire break, never a test to update.
func TestFramesArePinned(t *testing.T) {
	t.Parallel()

	fingerprint := pinnedBytes(0xa0)
	tests := []struct {
		name string
		msg  message
		want string
	}{
		{
			name: "hello auto",
			msg: Hello{
				SupportedTiers:  []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p},
				WireGuardPubKey: pinnedBytes(0),
				PunchAttempts:   2,
			},
			want: "0000003f0103000977697265677561726400047175696300066c6962703270000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000002",
		},
		{
			name: "hello forced quic",
			msg: Hello{
				SupportedTiers:  []carrier.ID{carrier.QUIC, carrier.Libp2p},
				WireGuardPubKey: pinnedBytes(0x40),
				RequiredTier:    carrier.QUIC,
				PunchAttempts:   1,
			},
			want: "00000038010200047175696300066c6962703270404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0004717569630001",
		},
		{
			name: "hello probe",
			msg:  Hello{SupportedTiers: []carrier.ID{carrier.Libp2p}, PunchProbe: true},
			want: "0000002e010100066c6962703270000000000000000000000000000000000000000000000000000000000000000000000100",
		},
		{
			name: "punch info",
			msg: PunchInfo{
				ICEUfrag: "ufrag",
				ICEPwd:   "password",
				ICECandidates: []string{
					"candidate:1 1 udp 2130706431 192.0.2.1 50000 typ host",
					"candidate:2 1 udp 1694498815 198.51.100.7 61000 typ srflx raddr 0.0.0.0 rport 0",
				},
				QUICCertFingerprint: fingerprint[:],
			},
			want: "000000bc0100057566726167000870617373776f726402003563616e6469646174653a312031207564702032313330373036343331203139322e302e322e312035303030302074797020686f7374004f63616e6469646174653a322031207564702031363934343938383135203139382e35312e3130302e3720363130303020747970207372666c7820726164647220302e302e302e302072706f7274203020a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		},
		{
			name: "punch info without fingerprint",
			msg:  PunchInfo{ICEUfrag: "u", ICEPwd: "p", ICECandidates: []string{}},
			want: "00000009010001750001700000",
		},
		{name: "punch outcome ok", msg: PunchOutcome{OK: true}, want: "000000020101"},
		{name: "punch outcome failed", msg: PunchOutcome{OK: false}, want: "000000020100"},
		{name: "attempt wireguard", msg: Attempt{Tier: carrier.WireGuard}, want: "0000000d01000977697265677561726400"},
		{name: "attempt commit quic", msg: Attempt{Tier: carrier.QUIC, Commit: true}, want: "000000080100047175696301"},
		{name: "attempt libp2p", msg: Attempt{Tier: carrier.Libp2p}, want: "0000000a0100066c696270327000"},
		{name: "bye", msg: control{kind: controlBye}, want: "000000020101"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var wire bytes.Buffer
			if err := writeFrame(&wire, tt.msg); err != nil {
				t.Fatalf("encode: %v", err)
			}
			if got := hex.EncodeToString(wire.Bytes()); got != tt.want {
				t.Fatalf("frame =\n%s\nwant\n%s", got, tt.want)
			}

			golden, err := hex.DecodeString(tt.want)
			if err != nil {
				t.Fatalf("golden: %v", err)
			}
			decoded := reflect.New(reflect.TypeOf(tt.msg))
			if err := readFrame(bytes.NewBuffer(golden), decoded.Interface().(decoder)); err != nil {
				t.Fatalf("decode golden: %v", err)
			}
			if got := decoded.Elem().Interface(); !reflect.DeepEqual(got, tt.msg) {
				t.Fatalf("decode golden = %+v, want %+v", got, tt.msg)
			}
		})
	}
}

func TestCascadeOrderIsPinned(t *testing.T) {
	t.Parallel()

	want := []carrier.ID{carrier.WireGuard, carrier.QUIC, carrier.Libp2p}
	if !reflect.DeepEqual(cascadeOrder, want) {
		t.Fatalf("cascadeOrder = %v, want %v", cascadeOrder, want)
	}
}
