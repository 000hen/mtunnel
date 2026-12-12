package quicnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// QUIC announces a stream only with its first STREAM frame, and quic-go sends none for an empty
// write. The client therefore opens every stream with this byte: without it, the host would never
// learn of a conn whose service speaks first, and so would never dial that service.
const openMarker byte = 0x00

const streamAbortCode quic.StreamErrorCode = 0

var errBadOpenMarker = errors.New("quicnet: stream did not start with the open marker")

func openStream(ctx context.Context, conn *quic.Conn) (net.Conn, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("quicnet: open stream: %w", err)
	}
	c := newStreamConn(s, conn)
	if _, err := s.Write([]byte{openMarker}); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("quicnet: open stream: %w", err)
	}
	return c, nil
}

// streamListener accepts the client's streams as the host's TCP conns.
type streamListener struct {
	conn   *quic.Conn
	ctx    context.Context
	cancel context.CancelFunc
}

func newStreamListener(conn *quic.Conn) *streamListener {
	ctx, cancel := context.WithCancel(conn.Context())
	return &streamListener{conn: conn, ctx: ctx, cancel: cancel}
}

// Accept never reads: the open marker is consumed by the conn's first Read, so a stream whose
// first bytes are delayed holds up only itself.
func (l *streamListener) Accept() (net.Conn, error) {
	s, err := l.conn.AcceptStream(l.ctx)
	if err != nil {
		if l.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, fmt.Errorf("quicnet: accept stream: %w", err)
	}
	c := newStreamConn(s, l.conn)
	c.awaitMarker.Store(true)
	return c, nil
}

func (l *streamListener) Close() error {
	l.cancel()
	return nil
}

func (l *streamListener) Addr() net.Addr { return l.conn.LocalAddr() }

// streamConn is one TCP conn as one bidirectional QUIC stream.
type streamConn struct {
	stream        *quic.Stream
	local, remote net.Addr
	awaitMarker   atomic.Bool
	finSent       atomic.Bool
}

func newStreamConn(s *quic.Stream, conn *quic.Conn) *streamConn {
	return &streamConn{stream: s, local: conn.LocalAddr(), remote: conn.RemoteAddr()}
}

func (c *streamConn) Read(p []byte) (int, error) {
	if c.awaitMarker.CompareAndSwap(true, false) {
		var marker [1]byte
		if _, err := io.ReadFull(c.stream, marker[:]); err != nil {
			return 0, err
		}
		if marker[0] != openMarker {
			_ = c.Close()
			return 0, errBadOpenMarker
		}
	}
	return c.stream.Read(p)
}

func (c *streamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }

// CloseWrite sends FIN; everything written before it is still delivered.
func (c *streamConn) CloseWrite() error {
	c.finSent.Store(true)
	return c.stream.Close()
}

// Close abandons what the peer still sends. It aborts sending as well, unless CloseWrite already
// sent FIN: quic-go's CancelWrite after FIN discards the tail the peer has not acknowledged yet.
func (c *streamConn) Close() error {
	c.stream.CancelRead(streamAbortCode)
	if !c.finSent.Load() {
		c.stream.CancelWrite(streamAbortCode)
	}
	return nil
}

func (c *streamConn) LocalAddr() net.Addr                { return c.local }
func (c *streamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
