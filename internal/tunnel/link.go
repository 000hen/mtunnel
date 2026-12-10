package tunnel

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	reopenInterval = time.Second
	byeTimeout     = time.Second
	sessionTag     = "mtunnel-session"
)

const (
	linkBye    = "bye"
	linkGone   = "gone"
	linkClosed = "closed"
)

// errLegacyPeer: the peer predates the control protocol, so only its disconnect ends the session.
var errLegacyPeer = errors.New("peer does not speak the control protocol")

type ctrlStream interface {
	io.ReadWriteCloser
	Reset() error
	SetWriteDeadline(time.Time) error
}

// link starts as the negotiate stream and is replaced whenever that stream dies while the peer stays
// connected: migrating from a relay to a direct connection resets every stream on the old one.
type link struct {
	mu      sync.Mutex
	cur     ctrlStream
	changed chan struct{} // closed and replaced on every adopt
	stop    chan struct{}
	closed  bool
}

func newLink(s ctrlStream) *link {
	return &link{cur: s, changed: make(chan struct{}), stop: make(chan struct{})}
}

// With reopen, a lost stream is replaced from this side every reopenInterval; without, run waits for the peer.
func (l *link) run(ctx context.Context, gone <-chan struct{}, reopen func(context.Context) (ctrlStream, error)) string {
	for {
		l.mu.Lock()
		s, changed := l.cur, l.changed
		l.mu.Unlock()

		failed := make(chan error, 1)
		go func() { failed <- awaitBye(s) }()
		var retry <-chan time.Time

	wait:
		for {
			select {
			case err := <-failed:
				if err == nil {
					l.close()
					return linkBye
				}
				if reopen != nil {
					retry = time.After(reopenInterval)
				}
			case <-retry:
				next, err := reopen(ctx)
				switch {
				case errors.Is(err, errLegacyPeer):
					reopen = nil
				case err != nil:
					retry = time.After(reopenInterval)
				default:
					l.adopt(next)
				}
			case <-changed:
				break wait
			case <-gone:
				l.close()
				return linkGone
			case <-l.stop:
				return linkClosed
			case <-ctx.Done():
				return linkClosed
			}
		}
	}
}

func awaitBye(s ctrlStream) error {
	for {
		var c control
		if err := readFrame(s, &c); err != nil {
			return err
		}
		if c.kind == controlBye {
			return nil
		}
	}
}

// adopt resets the stream s supersedes; a closed link answers s with Bye instead.
func (l *link) adopt(s ctrlStream) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		sendBye(s)
		return
	}
	old := l.cur
	l.cur = s
	close(l.changed)
	l.changed = make(chan struct{})
	l.mu.Unlock()
	_ = old.Reset()
}

func (l *link) bye() {
	if s := l.shut(); s != nil {
		sendBye(s)
	}
}

func (l *link) close() {
	if s := l.shut(); s != nil {
		_ = s.Reset()
	}
}

func (l *link) shut() ctrlStream {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.stop)
	return l.cur
}

func sendBye(s ctrlStream) {
	_ = s.SetWriteDeadline(time.Now().Add(byeTimeout))
	_ = writeFrame(s, control{kind: controlBye})
	_ = s.Close()
}
