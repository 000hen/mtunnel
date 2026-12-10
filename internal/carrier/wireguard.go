package carrier

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"mtunnel-libp2p/internal/endpoint"
)

const (
	wgMTU                 = 1420
	wgPort                = 51820
	wgKeepalive           = 25 // seconds, initiator only: see wgConfig.Initiate
	handshakePollInterval = 25 * time.Millisecond
	maxVirtualDatagram    = 65535
)

var (
	wgHostAddr   = netip.MustParseAddr("10.64.0.1")
	wgClientAddr = netip.MustParseAddr("10.64.0.2")
	errNoPeerKey = errors.New("wireguard: peer advertised no public key")
)

type wireGuard struct {
	id  Identity
	cfg Config
}

func (wireGuard) ID() ID { return WireGuard }

func (w wireGuard) Dial(ctx context.Context, substrate net.Conn, p Peer) (Link, error) {
	dev, err := newWGDevice(substrate, wgConfig{
		PrivateKey:    w.id.WireGuardPrivate,
		PeerPublicKey: p.WireGuardKey,
		Local:         wgClientAddr,
		Peer:          wgHostAddr,
		Initiate:      true,
		Diagnostic:    w.cfg.Diagnostic,
	})
	if err != nil {
		return Link{}, err
	}
	link := Link{Close: dev.Close}
	if p.Datagram {
		mux, err := dev.NewUDPMux(wgClientAddr, wgHostAddr, true)
		if err != nil {
			return failed(dev.Close, err)
		}
		link.Opener, link.Close = mux, closeAll(mux.Close, dev.Close)
	} else {
		link.Opener = wgOpener{dev: dev, dest: netip.AddrPortFrom(wgHostAddr, wgPort)}
	}
	if err := dev.Up(); err != nil {
		return failed(link.Close, err)
	}
	if err := dev.WaitHandshake(ctx, w.cfg.handshakeTimeout()); err != nil {
		return failed(link.Close, err)
	}
	return link, nil
}

// Serve listens before Up: the client dials as soon as its handshake lands.
func (w wireGuard) Serve(_ context.Context, substrate net.Conn, p Peer) (Link, error) {
	dev, err := newWGDevice(substrate, wgConfig{
		PrivateKey:    w.id.WireGuardPrivate,
		PeerPublicKey: p.WireGuardKey,
		Local:         wgHostAddr,
		Peer:          wgClientAddr,
		Diagnostic:    w.cfg.Diagnostic,
	})
	if err != nil {
		return Link{}, err
	}
	var link Link
	if p.Datagram {
		mux, err := dev.NewUDPMux(wgHostAddr, wgClientAddr, false)
		if err != nil {
			return failed(dev.Close, err)
		}
		link.Acceptor, link.Close = mux, closeAll(mux.Close, dev.Close)
	} else {
		ln, err := dev.ListenTCP(netip.AddrPortFrom(wgHostAddr, wgPort))
		if err != nil {
			return failed(dev.Close, err)
		}
		link.Acceptor, link.Close = wgAcceptor{ln}, closeAll(ln.Close, dev.Close)
	}
	if err := dev.Up(); err != nil {
		return failed(link.Close, err)
	}
	return link, nil
}

type wgOpener struct {
	dev  *wgDevice
	dest netip.AddrPort
}

func (o wgOpener) OpenStream(ctx context.Context) (endpoint.Stream, error) {
	c, err := o.dev.DialTCP(ctx, o.dest)
	if err != nil {
		return nil, err
	}
	return endpoint.ConnStream{Conn: c}, nil
}

type wgAcceptor struct{ ln net.Listener }

func (a wgAcceptor) AcceptStream(context.Context) (endpoint.Stream, error) {
	c, err := a.ln.Accept()
	if err != nil {
		return nil, err
	}
	return endpoint.ConnStream{Conn: c}, nil
}

type wgConfig struct {
	PrivateKey, PeerPublicKey [32]byte
	Local, Peer               netip.Addr
	// Initiate is client-only: two simultaneous initiators stall until the 5s retransmit.
	Initiate   bool
	Diagnostic bool
}

type wgDevice struct {
	dev       *device.Device
	tnet      *netstack.Net
	bind      *wgBind
	closeOnce sync.Once
}

func newWGDevice(substrate net.Conn, cfg wgConfig) (*wgDevice, error) {
	if cfg.PeerPublicKey == ([32]byte{}) {
		return nil, errNoPeerKey
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cfg.Local}, nil, wgMTU)
	if err != nil {
		return nil, fmt.Errorf("create netstack TUN: %w", err)
	}
	bind := newBind(substrate)
	dev := device.NewDevice(tunDev, bind, newWGLogger(cfg.Diagnostic))
	if err := dev.IpcSet(ipcConfig(cfg, bind)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure WireGuard device: %w", err)
	}
	return &wgDevice{dev: dev, tnet: tnet, bind: bind}, nil
}

func (d *wgDevice) Up() error {
	if err := d.dev.Up(); err != nil {
		return fmt.Errorf("bring WireGuard device up: %w", err)
	}
	return nil
}

func (d *wgDevice) WaitHandshake(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(handshakePollInterval)
	defer ticker.Stop()
	for {
		state, err := d.dev.IpcGet()
		if err != nil {
			return fmt.Errorf("read WireGuard device state: %w", err)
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
			return fmt.Errorf("wait for WireGuard handshake: %w", ctx.Err())
		}
	}
}

func (d *wgDevice) ListenTCP(addr netip.AddrPort) (net.Listener, error) {
	ln, err := d.tnet.ListenTCPAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listen on virtual %s: %w", addr, err)
	}
	return ln, nil
}

func (d *wgDevice) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	c, err := d.tnet.DialContextTCPAddrPort(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("dial virtual %s: %w", addr, err)
	}
	return c, nil
}

func (d *wgDevice) NewUDPMux(local, peer netip.Addr, dialing bool) (*udpMux, error) {
	conn, err := d.tnet.DialUDPAddrPort(netip.AddrPortFrom(local, wgPort), netip.AddrPortFrom(peer, wgPort))
	if err != nil {
		return nil, fmt.Errorf("open virtual UDP conn %s -> %s: %w", local, peer, err)
	}
	m := &udpMux{conn: conn}
	m.flowMux = newFlowMux(muxConfig{Send: m.send, Recv: m.recv, Dialing: dialing})
	return m, nil
}

// Down before Close: device.Close closes the TUN while peers may still send on it.
func (d *wgDevice) Close() error {
	d.closeOnce.Do(func() {
		_ = d.dev.Down()
		d.dev.Close()
	})
	if d.bind.Abandoned() {
		return fmt.Errorf("%w: wireguard", ErrSubstrateAbandoned)
	}
	return nil
}

type udpMux struct {
	*flowMux
	conn      net.Conn
	closeOnce sync.Once
}

func (m *udpMux) send(msg []byte) error {
	_, err := m.conn.Write(msg)
	return err
}

func (m *udpMux) recv() ([]byte, error) {
	buf := make([]byte, maxVirtualDatagram)
	n, err := m.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (m *udpMux) Close() error {
	var err error
	m.closeOnce.Do(func() {
		_ = m.flowMux.Close()
		err = m.conn.Close()
	})
	return err
}

// ipcConfig omits set=1, which IpcSet rejects. The keepalive is what makes Up speak.
func ipcConfig(cfg wgConfig, b *wgBind) string {
	var s strings.Builder
	fmt.Fprintf(&s, "private_key=%s\n", hex.EncodeToString(cfg.PrivateKey[:]))
	fmt.Fprintf(&s, "public_key=%s\n", hex.EncodeToString(cfg.PeerPublicKey[:]))
	fmt.Fprintf(&s, "allowed_ip=%s/%d\n", cfg.Peer, cfg.Peer.BitLen())
	fmt.Fprintf(&s, "endpoint=%s\n", b.Endpoint().DstToString())
	if cfg.Initiate {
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
