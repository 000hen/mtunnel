package carrier

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	wgMTU                 = 1420
	wgKeepalive           = 25 // seconds, initiator only
	handshakePollInterval = 25 * time.Millisecond
	// Decrypted packets wait here for Recv; overflow drops, as a full NIC queue would.
	wgQueue = 1024
)

var errNoPeerKey = errors.New("wireguard: peer advertised no usable public key")

type wireGuard struct {
	private, public [32]byte
	cfg             Config
}

func newWireGuard(cfg Config) (Carrier, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate WireGuard keypair: %w", err)
	}
	w := &wireGuard{cfg: cfg}
	copy(w.private[:], key.Bytes())
	copy(w.public[:], key.PublicKey().Bytes())
	return w, nil
}

func (*wireGuard) ID() ID { return WireGuard }

func (w *wireGuard) Credential() []byte { return w.public[:] }

func (w *wireGuard) Dial(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error) {
	return w.start(ctx, substrate, peerCredential, true)
}

func (w *wireGuard) Serve(ctx context.Context, substrate net.Conn, peerCredential []byte) (Pipe, error) {
	return w.start(ctx, substrate, peerCredential, false)
}

// Only the client initiates: two simultaneous initiators stall until the 5s retransmit.
func (w *wireGuard) start(ctx context.Context, substrate net.Conn, peerCredential []byte, initiate bool) (Pipe, error) {
	if len(peerCredential) != len(w.public) {
		return nil, errNoPeerKey
	}
	t := newChanTUN()
	bind := &wgBind{conn: substrate}
	d := &wgDevice{dev: device.NewDevice(t, bind, newWGLogger(w.cfg.Diagnostic)), tun: t, bind: bind}
	err := d.dev.IpcSet(ipcConfig(w.private[:], peerCredential, initiate))
	if err == nil {
		err = d.dev.Up()
	}
	if err == nil && initiate {
		err = d.waitHandshake(ctx, w.cfg.handshakeTimeout())
	}
	if err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("wireguard: %w", err)
	}
	return d, nil
}

// wgDevice is the WireGuard pipe: its TUN is a channel pair, so Send hands the device plaintext
// packets to encrypt and Recv returns the packets it decrypted.
type wgDevice struct {
	dev       *device.Device
	tun       *chanTUN
	bind      *wgBind
	closeOnce sync.Once
}

func (d *wgDevice) waitHandshake(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(handshakePollInterval)
	defer ticker.Stop()
	for {
		state, err := d.dev.IpcGet()
		if err != nil {
			return fmt.Errorf("read device state: %w", err)
		}
		for line := range strings.SplitSeq(state, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			if key == "last_handshake_time_sec" && value != "" && value != "0" {
				return nil
			}
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return fmt.Errorf("wait for handshake: %w", ctx.Err())
		}
	}
}

func (d *wgDevice) Send(packet []byte) error {
	select {
	case d.tun.out <- append([]byte(nil), packet...):
		return nil
	case <-d.tun.closed:
		return net.ErrClosed
	}
}

func (d *wgDevice) Recv() ([]byte, error) {
	select {
	case p := <-d.tun.in:
		return p, nil
	case <-d.tun.closed:
		return nil, net.ErrClosed
	}
}

// Down before Close: device.Close closes the TUN while peers may still send on it.
func (d *wgDevice) Close() error {
	d.closeOnce.Do(func() {
		_ = d.dev.Down()
		d.dev.Close()
		_ = d.bind.conn.Close()
	})
	return nil
}

// chanTUN is the device's TUN. It never emits EventUp: the device comes up only on Up.
type chanTUN struct {
	in, out   chan []byte
	events    chan tun.Event
	closed    chan struct{}
	closeOnce sync.Once
}

var _ tun.Device = (*chanTUN)(nil)

func newChanTUN() *chanTUN {
	return &chanTUN{
		in:     make(chan []byte, wgQueue),
		out:    make(chan []byte),
		events: make(chan tun.Event),
		closed: make(chan struct{}),
	}
}

func (t *chanTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.out:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *chanTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		select {
		case <-t.closed:
			return 0, os.ErrClosed
		case t.in <- append([]byte(nil), buf[offset:]...):
		default:
		}
	}
	return len(bufs), nil
}

func (t *chanTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *chanTUN) File() *os.File           { return nil }
func (t *chanTUN) MTU() (int, error)        { return wgMTU, nil }
func (t *chanTUN) Name() (string, error)    { return "mtunnel", nil }
func (t *chanTUN) Events() <-chan tun.Event { return t.events }
func (t *chanTUN) BatchSize() int           { return 1 }

// ipcConfig omits set=1, which IpcSet rejects. The keepalive is what makes Up speak. The single
// peer is allowed every IPv4 address: addressing belongs to the session netstack, not the pipe.
func ipcConfig(private, peer []byte, initiate bool) string {
	var s strings.Builder
	fmt.Fprintf(&s, "private_key=%s\n", hex.EncodeToString(private))
	fmt.Fprintf(&s, "public_key=%s\n", hex.EncodeToString(peer))
	s.WriteString("allowed_ip=0.0.0.0/0\n")
	fmt.Fprintf(&s, "endpoint=%s\n", wgEndpoint{}.DstToString())
	if initiate {
		fmt.Fprintf(&s, "persistent_keepalive_interval=%d\n", wgKeepalive)
	}
	return s.String()
}

func newWGLogger(diagnostic bool) *device.Logger {
	verbose := func(string, ...any) {}
	if diagnostic {
		verbose = func(format string, args ...any) {
			slog.Debug("tunnel_wireguard", "message", fmt.Sprintf(format, args...))
		}
	}
	return &device.Logger{
		Verbosef: verbose,
		Errorf: func(format string, args ...any) {
			slog.Warn("tunnel_wireguard", "message", fmt.Sprintf(format, args...))
		},
	}
}
