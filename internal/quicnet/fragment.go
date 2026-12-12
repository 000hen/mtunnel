package quicnet

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
)

// One DATAGRAM frame must fit one QUIC packet, so a UDP payload too large for one is split into
// fragments and reassembled on the far side.
//
//	whole:    kind 0x01 | flow varint | payload
//	fragment: kind 0x02 | flow varint | seq u32 | total u16 | index u8 | count u8 | payload
//
// The ALPN versions this format; it carries no version of its own.
const (
	kindWhole    byte = 0x01
	kindFragment byte = 0x02

	fragmentFields = 4 + 2 + 1 + 1

	maxUDPPayload = 65507
	maxFragments  = 64

	maxPartials      = 64
	maxReservedBytes = 1 << 20
	reassemblyTTL    = 300 * time.Millisecond
)

// Every frame fits one packet, so one packet-sized buffer serves a whole write.
var framePool = sync.Pool{New: func() any { b := make([]byte, 0, maxPacketSize); return &b }}

var errDatagramTooLarge = errors.New("quicnet: datagram too large to send")

// datagramSender frames UDP payloads into DATAGRAM frames of at most limit bytes: whole when one
// fits, otherwise split into near-equal fragments. Safe for concurrent use.
type datagramSender struct {
	send  func(frame []byte) error // must not retain frame
	limit int
	seq   atomic.Uint32
}

func (d *datagramSender) write(flow uint64, payload []byte) error {
	if len(payload) > maxUDPPayload {
		return errDatagramTooLarge
	}
	buf := framePool.Get().(*[]byte)
	defer framePool.Put(buf)
	header := 1 + quicvarint.Len(flow)
	if header+len(payload) <= d.limit {
		return d.send(appendWhole((*buf)[:0], flow, payload))
	}
	room := d.limit - header - fragmentFields
	if room <= 0 {
		return errDatagramTooLarge
	}
	count := (len(payload) + room - 1) / room
	if count > maxFragments {
		return errDatagramTooLarge
	}
	seq := d.seq.Add(1)
	for index := range count {
		start, end := fragmentSpan(len(payload), count, index)
		if err := d.send(appendFragment((*buf)[:0], flow, seq, len(payload), index, count, payload[start:end])); err != nil {
			return err
		}
	}
	return nil
}

func appendWhole(b []byte, flow uint64, payload []byte) []byte {
	b = append(b, kindWhole)
	b = quicvarint.Append(b, flow)
	return append(b, payload...)
}

func appendFragment(b []byte, flow uint64, seq uint32, total, index, count int, chunk []byte) []byte {
	b = append(b, kindFragment)
	b = quicvarint.Append(b, flow)
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint16(b, uint16(total))
	b = append(b, byte(index), byte(count))
	return append(b, chunk...)
}

// fragmentSpan is where fragment index of count lies in a payload of total bytes. Sizes differ by
// at most one byte, the larger first, so no fragment is empty while count <= total.
func fragmentSpan(total, count, index int) (start, end int) {
	base, extra := total/count, total%count
	start = index*base + min(index, extra)
	end = start + base
	if index < extra {
		end++
	}
	return start, end
}

type partialKey struct {
	flow uint64
	seq  uint32
}

type partial struct {
	created time.Time
	buf     []byte
	count   int
	have    uint64 // bit i set once fragment i arrived
}

// reassembler turns the peer's DATAGRAM frames back into UDP payloads. Everything it reads is
// untrusted: each field is validated before anything is allocated, and the partials it keeps are
// capped in number, bytes, and age. Not safe for concurrent use: a session's one datagram reader
// owns it.
type reassembler struct {
	partials map[partialKey]*partial
	reserved int
}

func newReassembler() *reassembler {
	return &reassembler{partials: make(map[partialKey]*partial)}
}

// accept returns the payload datagram completes and the flow it belongs to. Malformed input,
// duplicates, and fragments that leave a payload incomplete return ok == false. The payload may
// alias datagram.
func (r *reassembler) accept(datagram []byte, now time.Time) (flow uint64, payload []byte, ok bool) {
	if len(datagram) == 0 {
		return 0, nil, false
	}
	flow, n, err := quicvarint.Parse(datagram[1:])
	if err != nil || n != quicvarint.Len(flow) {
		return 0, nil, false
	}
	rest := datagram[1+n:]
	switch datagram[0] {
	case kindWhole:
		return flow, rest, true
	case kindFragment:
		payload, ok = r.acceptFragment(flow, rest, now)
		return flow, payload, ok
	default:
		return 0, nil, false
	}
}

func (r *reassembler) acceptFragment(flow uint64, b []byte, now time.Time) ([]byte, bool) {
	if len(b) < fragmentFields {
		return nil, false
	}
	seq := binary.BigEndian.Uint32(b[0:4])
	total := int(binary.BigEndian.Uint16(b[4:6]))
	index, count := int(b[6]), int(b[7])
	chunk := b[fragmentFields:]
	if total > maxUDPPayload || count < 2 || count > maxFragments || count > total || index >= count {
		return nil, false
	}
	start, end := fragmentSpan(total, count, index)
	if len(chunk) != end-start {
		return nil, false
	}

	r.expire(now)
	key := partialKey{flow: flow, seq: seq}
	p := r.partials[key]
	if p == nil {
		r.makeRoom(total)
		p = &partial{created: now, buf: make([]byte, total), count: count}
		r.partials[key] = p
		r.reserved += total
	} else if len(p.buf) != total || p.count != count {
		return nil, false
	}
	bit := uint64(1) << index
	if p.have&bit != 0 {
		return nil, false
	}
	p.have |= bit
	copy(p.buf[start:end], chunk)
	if p.have != ^uint64(0)>>(64-count) {
		return nil, false
	}
	r.remove(key, p)
	return p.buf, true
}

func (r *reassembler) expire(now time.Time) {
	for key, p := range r.partials {
		if now.Sub(p.created) >= reassemblyTTL {
			r.remove(key, p)
		}
	}
}

// makeRoom evicts the oldest partials until one more of total bytes fits both caps. It always
// terminates: total is at most maxUDPPayload, which an empty reassembler has room for.
func (r *reassembler) makeRoom(total int) {
	for len(r.partials) >= maxPartials || r.reserved+total > maxReservedBytes {
		var oldestKey partialKey
		var oldest *partial
		for key, p := range r.partials {
			if oldest == nil || p.created.Before(oldest.created) {
				oldestKey, oldest = key, p
			}
		}
		r.remove(oldestKey, oldest)
	}
}

func (r *reassembler) remove(key partialKey, p *partial) {
	delete(r.partials, key)
	r.reserved -= len(p.buf)
}
