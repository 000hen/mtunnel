package endpoint

import "sync"

// NewDatagramStream presents a message substrate as a byte Stream, buffering a message's unread
// tail for the UDP framing's two ReadFulls. closeFn must release a blocked recv.
func NewDatagramStream(recv func() ([]byte, error), send func([]byte) error, closeFn func() error) Stream {
	return &datagramStream{recv: recv, send: send, closeFn: closeFn}
}

type datagramStream struct {
	recv    func() ([]byte, error)
	send    func([]byte) error
	closeFn func() error

	pending []byte
	err     error

	closeOnce sync.Once
	closeErr  error
}

func (d *datagramStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Empty messages are skipped: returning (0, nil) reads as no progress to io.ReadFull.
	for len(d.pending) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		msg, err := d.recv()
		if err != nil {
			d.err = err
			return 0, err
		}
		d.pending = msg
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}

func (d *datagramStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := d.send(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *datagramStream) Close() error {
	d.closeOnce.Do(func() {
		if d.closeFn != nil {
			d.closeErr = d.closeFn()
		}
	})
	return d.closeErr
}

func (d *datagramStream) Reset() error { return d.Close() }
