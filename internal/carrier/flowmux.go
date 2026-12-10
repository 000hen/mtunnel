package carrier

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"mtunnel-libp2p/internal/endpoint"
)

// flowMux carries UDP flows over one lossy message channel as [flow ID u32][kind][payload]; FIN is retried until FIN_ACK.
const (
	muxHeader      = 5
	inboundBacklog = 64
	flowQueue      = 64 // overflow drops: one receive loop serves every flow

	defaultFINRetryInterval = time.Second
	defaultFINRetryCount    = 3
	defaultIdleTimeout      = 2 * time.Minute
	defaultTombstoneTTL     = time.Minute
	defaultMaxPending       = 1024
	defaultMaxTombstones    = 1024
)

type frameKind byte

const (
	frameData frameKind = iota
	frameFIN
	frameFINAck
)

type muxConfig struct {
	Send    func([]byte) error // must not retain the slice: it is pooled
	Recv    func() ([]byte, error)
	Dialing bool // even flow IDs; exactly one side sets it

	FINRetryInterval time.Duration
	FINRetryCount    int
	IdleTimeout      time.Duration
	TombstoneTTL     time.Duration
	MaxPending       int
	MaxTombstones    int
}

type flowMux struct {
	cfg muxConfig

	mu         sync.Mutex
	flows      map[uint32]*flow
	pending    map[uint32]*pendingFIN
	tombstones map[uint32]time.Time
	next       uint32
	closed     bool
	sendMu     sync.Mutex

	inbound chan *flow

	recvDone chan struct{}
	recvErr  error

	maintStop chan struct{}
	maintDone chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
}

type pendingFIN struct {
	next    time.Time
	retries int
}

var _ endpoint.Opener = (*flowMux)(nil)

func newFlowMux(cfg muxConfig) *flowMux {
	cfg.FINRetryInterval = orDefault(cfg.FINRetryInterval, defaultFINRetryInterval)
	cfg.FINRetryCount = orDefault(cfg.FINRetryCount, defaultFINRetryCount)
	cfg.IdleTimeout = orDefault(cfg.IdleTimeout, defaultIdleTimeout)
	cfg.TombstoneTTL = orDefault(cfg.TombstoneTTL, defaultTombstoneTTL)
	cfg.MaxPending = orDefault(cfg.MaxPending, defaultMaxPending)
	cfg.MaxTombstones = orDefault(cfg.MaxTombstones, defaultMaxTombstones)
	var first uint32 = 1
	if cfg.Dialing {
		first = 0
	}
	m := &flowMux{
		cfg:        cfg,
		flows:      make(map[uint32]*flow),
		pending:    make(map[uint32]*pendingFIN),
		tombstones: make(map[uint32]time.Time),
		next:       first,
		inbound:    make(chan *flow, inboundBacklog),
		recvDone:   make(chan struct{}),
		maintStop:  make(chan struct{}),
		maintDone:  make(chan struct{}),
	}
	go m.receive()
	go m.maintain()
	return m
}

func (m *flowMux) OpenStream(context.Context) (endpoint.Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, fmt.Errorf("flowmux: open flow: %w", net.ErrClosed)
	}
	id := m.next
	m.next += 2
	f := newFlow(id, m)
	m.flows[id] = f
	return f.stream(), nil
}

func (m *flowMux) AcceptStream(ctx context.Context) (endpoint.Stream, error) {
	select {
	case f := <-m.inbound:
		return f.stream(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.recvDone:
		select {
		case f := <-m.inbound:
			return f.stream(), nil
		default:
		}
		if m.recvErr != nil {
			return nil, fmt.Errorf("flowmux: accept flow: %w", m.recvErr)
		}
		return nil, net.ErrClosed
	}
}

func (m *flowMux) Done() <-chan struct{} { return m.recvDone }

func (m *flowMux) Close() error {
	m.closeOnce.Do(func() {
		m.stopMaintenance()
		m.shutAll(net.ErrClosed)
	})
	return nil
}

func (m *flowMux) receive() {
	defer close(m.recvDone)
	for {
		msg, err := m.cfg.Recv()
		if err != nil {
			m.recvErr = err
			m.stopMaintenance()
			m.shutAll(err)
			return
		}
		m.handle(msg)
	}
}

func (m *flowMux) handle(msg []byte) {
	if len(msg) < muxHeader {
		return
	}
	id := binary.BigEndian.Uint32(msg[:4])
	payload := msg[muxHeader:]

	switch frameKind(msg[4]) {
	case frameFIN:
		if len(payload) != 0 {
			return
		}
		if f := m.takeAndTombstone(id); f != nil {
			f.shut(io.EOF)
		}
		_ = m.sendControl(id, frameFINAck)
		return
	case frameFINAck:
		if len(payload) == 0 {
			m.acknowledgeFIN(id)
		}
		return
	case frameData:
		if len(payload) == 0 {
			return
		}
	default:
		return
	}

	f, fresh := m.lookupOrCreate(id)
	if f == nil {
		return
	}
	if fresh {
		select {
		case m.inbound <- f:
		default:
			m.remove(f)
			return
		}
	}
	f.deliver(payload)
}

// lookupOrCreate refuses the local half of the ID space, which OpenStream owns.
func (m *flowMux) lookupOrCreate(id uint32) (f *flow, fresh bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, false
	}
	if f, ok := m.flows[id]; ok {
		return f, false
	}
	if _, closed := m.tombstones[id]; closed {
		return nil, false
	}
	if (id&1 == 0) == m.cfg.Dialing {
		return nil, false
	}
	f = newFlow(id, m)
	m.flows[id] = f
	return f, true
}

func (m *flowMux) takeAndTombstone(id uint32) *flow {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addTombstoneLocked(id, time.Now().Add(m.cfg.TombstoneTTL))
	f := m.flows[id]
	delete(m.flows, id)
	return f
}

func (m *flowMux) acknowledgeFIN(id uint32) {
	m.mu.Lock()
	delete(m.pending, id)
	m.mu.Unlock()
}

func (m *flowMux) beginFIN(id uint32) error {
	m.mu.Lock()
	if !m.closed && len(m.pending) < m.cfg.MaxPending {
		m.pending[id] = &pendingFIN{next: time.Now().Add(m.cfg.FINRetryInterval)}
	}
	m.mu.Unlock()
	return m.sendControl(id, frameFIN)
}

func (m *flowMux) addTombstoneLocked(id uint32, until time.Time) {
	if _, exists := m.tombstones[id]; !exists && len(m.tombstones) >= m.cfg.MaxTombstones {
		for evict := range m.tombstones {
			delete(m.tombstones, evict)
			break
		}
	}
	m.tombstones[id] = until
}

func (m *flowMux) remove(f *flow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, ok := m.flows[f.id]; ok && current == f {
		delete(m.flows, f.id)
	}
}

func (m *flowMux) shutAll(cause error) {
	m.mu.Lock()
	m.closed = true
	live := make([]*flow, 0, len(m.flows))
	for _, f := range m.flows {
		live = append(live, f)
	}
	m.flows = make(map[uint32]*flow)
	m.pending = make(map[uint32]*pendingFIN)
	m.tombstones = make(map[uint32]time.Time)
	m.mu.Unlock()

	for _, f := range live {
		f.shut(cause)
	}
}

func (m *flowMux) stopMaintenance() {
	m.stopOnce.Do(func() {
		close(m.maintStop)
		<-m.maintDone
	})
}

func (m *flowMux) maintain() {
	interval := m.cfg.FINRetryInterval
	if idle := m.cfg.IdleTimeout / 2; idle > 0 && idle < interval {
		interval = idle
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer close(m.maintDone)
	for {
		select {
		case <-m.maintStop:
			return
		case now := <-ticker.C:
			m.maintenance(now)
		}
	}
}

func (m *flowMux) maintenance(now time.Time) {
	var (
		retry []uint32
		idle  []*flow
	)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	for id, until := range m.tombstones {
		if !now.Before(until) {
			delete(m.tombstones, id)
		}
	}
	for id, pending := range m.pending {
		if now.Before(pending.next) {
			continue
		}
		if pending.retries >= m.cfg.FINRetryCount {
			delete(m.pending, id)
			continue
		}
		pending.retries++
		pending.next = now.Add(m.cfg.FINRetryInterval)
		retry = append(retry, id)
	}
	for id, f := range m.flows {
		if now.Sub(f.lastActivity) < m.cfg.IdleTimeout {
			continue
		}
		delete(m.flows, id)
		m.addTombstoneLocked(id, now.Add(m.cfg.TombstoneTTL))
		idle = append(idle, f)
		if len(m.pending) < m.cfg.MaxPending {
			m.pending[id] = &pendingFIN{next: now.Add(m.cfg.FINRetryInterval)}
		}
	}
	m.mu.Unlock()

	for _, f := range idle {
		f.shut(net.ErrClosed)
		_ = m.sendControl(f.id, frameFIN)
	}
	for _, id := range retry {
		_ = m.sendControl(id, frameFIN)
	}
}

func (m *flowMux) sendControl(id uint32, kind frameKind) error {
	var frame [muxHeader]byte
	binary.BigEndian.PutUint32(frame[:4], id)
	frame[4] = byte(kind)
	return m.sendFrame(frame[:])
}

func (m *flowMux) sendFrame(frame []byte) error {
	m.sendMu.Lock()
	defer m.sendMu.Unlock()
	return m.cfg.Send(frame)
}

func (m *flowMux) touch(f *flow) {
	m.mu.Lock()
	if current, ok := m.flows[f.id]; ok && current == f {
		f.lastActivity = time.Now()
	}
	m.mu.Unlock()
}

func orDefault[T int | time.Duration](v, def T) T {
	if v > 0 {
		return v
	}
	return def
}

type flow struct {
	id  uint32
	mux *flowMux

	packets chan []byte

	once   sync.Once
	closed chan struct{}
	err    error

	lastActivity time.Time
}

func newFlow(id uint32, m *flowMux) *flow {
	return &flow{
		id:           id,
		mux:          m,
		packets:      make(chan []byte, flowQueue),
		closed:       make(chan struct{}),
		lastActivity: time.Now(),
	}
}

func (f *flow) stream() endpoint.Stream {
	return endpoint.NewDatagramStream(f.recv, f.send, f.close)
}

func (f *flow) shut(cause error) {
	f.once.Do(func() {
		f.err = cause
		close(f.closed)
	})
}

func (f *flow) deliver(payload []byte) {
	f.mux.touch(f)
	select {
	case f.packets <- payload:
	default:
	}
}

func (f *flow) recv() ([]byte, error) {
	select {
	case p := <-f.packets:
		return p, nil
	case <-f.closed:
		select {
		case p := <-f.packets:
			return p, nil
		default:
			return nil, f.err
		}
	}
}

func (f *flow) send(payload []byte) error {
	select {
	case <-f.closed:
		return net.ErrClosed
	default:
	}
	bufp := framePool.Get().(*[]byte)
	frame := binary.BigEndian.AppendUint32((*bufp)[:0], f.id)
	frame = append(frame, byte(frameData))
	frame = append(frame, payload...)
	err := f.mux.sendFrame(frame)
	*bufp = frame[:0]
	framePool.Put(bufp)
	if err != nil {
		return fmt.Errorf("flowmux: send on flow %d: %w", f.id, err)
	}
	f.mux.touch(f)
	return nil
}

var framePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, muxHeader+2048)
		return &b
	},
}

func (f *flow) close() error {
	var first bool
	f.once.Do(func() {
		first = true
		f.err = net.ErrClosed
		close(f.closed)
	})
	if !first {
		return nil
	}
	f.mux.remove(f)
	return f.mux.beginFIN(f.id)
}
