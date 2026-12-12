package tunnel

import "time"

const (
	byeTimeout = time.Second
	sessionTag = "mtunnel-session"
)

// link is a session's control link. It starts as the negotiate stream; a stream adopted after the
// link closed is answered with Bye.
type link struct{ *slot[stream] }

func newLink(s stream) *link { return &link{newSlot(s, sendBye)} }

// run reads the link until the peer says Bye (true) or the link is closed locally (false).
func (l *link) run() bool {
	for {
		s, ok := l.wait(nil)
		if !ok {
			return false
		}
		if awaitBye(s) == nil {
			l.close()
			return true
		}
		l.lose(s)
	}
}

func awaitBye(s stream) error {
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

func (l *link) bye()   { l.shut(sendBye) }
func (l *link) close() { l.shut(nil) }

func sendBye(s stream) {
	_ = s.SetWriteDeadline(time.Now().Add(byeTimeout))
	_ = writeFrame(s, control{kind: controlBye})
	_ = s.Close()
}
