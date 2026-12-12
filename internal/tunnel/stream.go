package tunnel

import (
	"context"
	"io"
	"log"
	"sync"
	"time"
)

const reopenInterval = time.Second

// stream is what the session needs of a libp2p stream; tests substitute plain conns.
type stream interface {
	io.ReadWriteCloser
	Reset() error
	SetWriteDeadline(time.Time) error
}

type resettable interface {
	comparable
	Reset() error
}

// slot holds the current stream of a long-lived session channel. libp2p resets every stream when
// it migrates a session from a relay to a direct connection, so a lost stream is replaced rather
// than fatal: the client reopens one (keepOpen) and the host adopts whatever the client opens.
type slot[S resettable] struct {
	mu      sync.Mutex
	cur     S
	changed chan struct{} // closed and replaced on every adopt, closed for good by shut
	closed  bool
	lost    chan struct{}
	refuse  func(S) // answers a stream adopted after shut
}

func newSlot[S resettable](cur S, refuse func(S)) *slot[S] {
	return &slot[S]{cur: cur, changed: make(chan struct{}), lost: make(chan struct{}, 1), refuse: refuse}
}

func (sl *slot[S]) adopt(s S) {
	sl.mu.Lock()
	if sl.closed {
		sl.mu.Unlock()
		sl.refuse(s)
		return
	}
	old := sl.cur
	sl.cur = s
	close(sl.changed)
	sl.changed = make(chan struct{})
	sl.mu.Unlock()
	var none S
	if old != none {
		_ = old.Reset()
	}
}

// lose retires s only if it is still current: a late failure must not retire its replacement.
func (sl *slot[S]) lose(s S) {
	sl.mu.Lock()
	if sl.cur != s {
		sl.mu.Unlock()
		return
	}
	var none S
	sl.cur = none
	sl.mu.Unlock()
	_ = s.Reset()
	select {
	case sl.lost <- struct{}{}:
	default:
	}
}

// peek returns the current stream, the zero S while none is up.
func (sl *slot[S]) peek() (s S, closed bool) {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return sl.cur, sl.closed
}

// wait returns the current stream, waiting out a gap; ok is false once the slot is shut or
// cancel is closed. A nil cancel waits until the slot is shut.
func (sl *slot[S]) wait(cancel <-chan struct{}) (s S, ok bool) {
	var none S
	for {
		sl.mu.Lock()
		s, closed, changed := sl.cur, sl.closed, sl.changed
		sl.mu.Unlock()
		switch {
		case closed:
			return none, false
		case s != none:
			return s, true
		}
		select {
		case <-changed:
		case <-cancel:
			return none, false
		}
	}
}

// shut resets the stream the slot held, or hands it to end instead when end is non-nil.
func (sl *slot[S]) shut(end func(S)) {
	sl.mu.Lock()
	var none S
	s := sl.cur
	if !sl.closed {
		sl.cur, sl.closed = none, true
		close(sl.changed)
	}
	sl.mu.Unlock()
	switch {
	case s == none:
	case end != nil:
		end(s)
	default:
		_ = s.Reset()
	}
}

// keepOpen replaces sl's stream whenever it is lost, until ctx ends. Opens are paced reopenInterval
// apart, measured from the previous open, or from the loss when afterLoss is set: a relay-to-direct
// migration resets streams before the new connection can carry one, and a peer that accepts and
// drops streams would otherwise spin it.
func keepOpen[S resettable](ctx context.Context, sl *slot[S], afterLoss bool, open func(context.Context) (S, error)) {
	var last time.Time
	for {
		select {
		case <-sl.lost:
		case <-ctx.Done():
			return
		}
		if afterLoss {
			last = time.Now()
		}
		for {
			select {
			case <-time.After(time.Until(last.Add(reopenInterval))):
			case <-ctx.Done():
				return
			}
			s, err := open(ctx)
			last = time.Now()
			if err == nil {
				sl.adopt(s)
				break
			}
			if ctx.Err() != nil {
				return
			}
			log.Printf("Failed to reopen session stream, retrying in %s: %v", reopenInterval, err)
		}
	}
}
