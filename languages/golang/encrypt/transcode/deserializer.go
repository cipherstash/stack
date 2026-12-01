// Package transcode is a spike, not for merging. It reads the ciphertext
// tree the guest returns, from its transport bytes, and drives a visitor
// that a Go type supplies. The Go type builds itself from the tree, as a
// Rust type does through stack-encrypt's Reader and Visitor.
//
// The deserializer holds a cursor over the bytes. It builds no tree: each
// node is handed to the visitor as it is read.
package transcode

import (
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// The node kinds of the transport codec for a ciphertext tree.
const (
	nodeSingle      byte = 0x01
	nodeSeq         byte = 0x03
	nodeMap         byte = 0x04
	nodePassthrough byte = 0x05
	nodeEmptySeq    byte = 0x06
	nodeEmptyMap    byte = 0x07
)

// maxDepth is the codec's nesting limit.
const maxDepth = 128

// ErrMalformed is bytes that are not one ciphertext tree in the transport
// codec. It carries no detail: the bytes can come from an attacker.
var ErrMalformed = errors.New("transcode: malformed ciphertext tree")

// ErrUnsupportedShape is a node the target type does not store, such as a
// sequence handed to a type that stores one leaf.
var ErrUnsupportedShape = errors.New("transcode: the target does not store this shape")

// Visitor builds a T from one node of a ciphertext tree. The deserializer
// calls exactly one method, for the node's kind. No method authenticates
// what it is given: a sealed leaf is checked when it is opened, and a
// passthrough is never checked.
type Visitor[T any] interface {
	// Sealed is one sealed leaf, in the stored leaf encoding.
	Sealed(leaf []byte) (T, error)
	// Sequence is a sequence that has at least one element.
	Sequence(seq *SeqAccess) (T, error)
	// Map is a map that has at least one entry.
	Map(entries *MapAccess) (T, error)
	// EmptySequence is the sealed marker of an empty sequence.
	EmptySequence(marker []byte) (T, error)
	// EmptyMap is the sealed marker of an empty map.
	EmptyMap(marker []byte) (T, error)
	// Passthrough is a value stored in the clear, as its transport frame.
	// An index term crosses as a passthrough that holds the term's bytes.
	Passthrough(frame []byte) (T, error)
}

// Refuse refuses every shape. A visitor embeds it and writes only the
// methods for the shapes its type stores.
type Refuse[T any] struct{}

func (Refuse[T]) Sealed([]byte) (T, error)        { return refused[T]() }
func (Refuse[T]) Sequence(*SeqAccess) (T, error)  { return refused[T]() }
func (Refuse[T]) Map(*MapAccess) (T, error)       { return refused[T]() }
func (Refuse[T]) EmptySequence([]byte) (T, error) { return refused[T]() }
func (Refuse[T]) EmptyMap([]byte) (T, error)      { return refused[T]() }
func (Refuse[T]) Passthrough([]byte) (T, error)   { return refused[T]() }

func refused[T any]() (T, error) {
	var zero T
	return zero, ErrUnsupportedShape
}

// Deserializer reads ciphertext nodes from transport bytes.
type Deserializer struct {
	buf   []byte
	pos   int
	depth int
}

// New is a deserializer at the start of buf.
func New(buf []byte) *Deserializer { return &Deserializer{buf: buf} }

// Decode reads buf as one tree into the type v builds. Bytes left over
// after the tree are refused.
func Decode[T any](buf []byte, v Visitor[T]) (T, error) {
	d := New(buf)
	out, err := Read(d, v)
	if err == nil && d.pos != len(d.buf) {
		err = ErrMalformed
	}
	if err != nil {
		var zero T
		return zero, err
	}
	return out, nil
}

// Read reads the next node and hands it to v.
func Read[T any](d *Deserializer, v Visitor[T]) (T, error) {
	var zero T
	if d.depth > maxDepth {
		return zero, ErrMalformed
	}
	kind, err := d.byte()
	if err != nil {
		return zero, err
	}
	switch kind {
	case nodeSingle, nodeEmptySeq, nodeEmptyMap:
		leaf, err := d.chunk()
		if err != nil {
			return zero, err
		}
		// A copy: the transport buffer is wiped after the call.
		leaf = append([]byte(nil), leaf...)
		switch kind {
		case nodeEmptySeq:
			return v.EmptySequence(leaf)
		case nodeEmptyMap:
			return v.EmptyMap(leaf)
		default:
			return v.Sealed(leaf)
		}
	case nodeSeq:
		n, err := d.count()
		if err != nil {
			return zero, err
		}
		seq := &SeqAccess{d: d, remaining: n}
		out, err := v.Sequence(seq)
		if err != nil {
			return zero, err
		}
		// What the visitor did not read is skipped, so the next node of
		// the parent starts where this one ends.
		return out, seq.drain()
	case nodeMap:
		n, err := d.count()
		if err != nil {
			return zero, err
		}
		entries := &MapAccess{d: d, remaining: n, seen: map[string]struct{}{}}
		out, err := v.Map(entries)
		if err != nil {
			return zero, err
		}
		return out, entries.drain()
	case nodePassthrough:
		end, err := frameEnd(d.buf, d.pos, d.depth+1)
		if err != nil {
			return zero, err
		}
		frame := append([]byte(nil), d.buf[d.pos:end]...)
		d.pos = end
		return v.Passthrough(frame)
	default:
		return zero, ErrMalformed
	}
}

// SeqAccess reads the elements of one sequence, in order.
type SeqAccess struct {
	d         *Deserializer
	remaining int
}

// Remaining is how many elements are not yet read.
func (s *SeqAccess) Remaining() int { return s.remaining }

// NextElement reads the next element into the type v builds. It reports
// false when the sequence has no more elements.
func NextElement[T any](s *SeqAccess, v Visitor[T]) (T, bool, error) {
	var zero T
	if s.remaining == 0 {
		return zero, false, nil
	}
	s.remaining--
	s.d.depth++
	out, err := Read(s.d, v)
	s.d.depth--
	if err != nil {
		return zero, false, err
	}
	return out, true, nil
}

func (s *SeqAccess) drain() error {
	for s.remaining > 0 {
		s.remaining--
		if err := s.d.skip(s.d.depth + 1); err != nil {
			return err
		}
	}
	return nil
}

// MapAccess reads the entries of one map, in the order they were written.
// The caller reads a key, then reads or skips that key's value.
type MapAccess struct {
	d         *Deserializer
	remaining int
	pending   bool
	seen      map[string]struct{}
}

// Remaining is how many entries are not yet read.
func (m *MapAccess) Remaining() int { return m.remaining }

// NextKey reads the next entry's key. It reports false when the map has
// no more entries. A value not read since the last key is skipped.
func (m *MapAccess) NextKey() (string, bool, error) {
	if m.pending {
		if err := m.SkipValue(); err != nil {
			return "", false, err
		}
	}
	if m.remaining == 0 {
		return "", false, nil
	}
	raw, err := m.d.chunk()
	if err != nil {
		return "", false, err
	}
	if !utf8.Valid(raw) {
		return "", false, ErrMalformed
	}
	key := string(raw)
	if _, dup := m.seen[key]; dup {
		return "", false, ErrMalformed
	}
	m.seen[key] = struct{}{}
	m.remaining--
	m.pending = true
	return key, true, nil
}

// NextValue reads the value of the key NextKey last returned.
func NextValue[T any](m *MapAccess, v Visitor[T]) (T, error) {
	var zero T
	if !m.pending {
		return zero, ErrMalformed
	}
	m.pending = false
	m.d.depth++
	out, err := Read(m.d, v)
	m.d.depth--
	return out, err
}

// SkipValue passes over the value of the key NextKey last returned.
func (m *MapAccess) SkipValue() error {
	if !m.pending {
		return ErrMalformed
	}
	m.pending = false
	return m.d.skip(m.d.depth + 1)
}

func (m *MapAccess) drain() error {
	for {
		_, ok, err := m.NextKey()
		if err != nil || !ok {
			return err
		}
	}
}

func (d *Deserializer) byte() (byte, error) {
	if d.pos >= len(d.buf) {
		return 0, ErrMalformed
	}
	b := d.buf[d.pos]
	d.pos++
	return b, nil
}

// count reads a u32 count or length. It can never exceed the bytes left,
// because every item takes at least one byte.
func (d *Deserializer) count() (int, error) {
	if len(d.buf)-d.pos < 4 {
		return 0, ErrMalformed
	}
	n := int(binary.LittleEndian.Uint32(d.buf[d.pos:]))
	d.pos += 4
	if n > len(d.buf)-d.pos {
		return 0, ErrMalformed
	}
	return n, nil
}

// chunk reads a length and that many bytes.
func (d *Deserializer) chunk() ([]byte, error) {
	n, err := d.count()
	if err != nil {
		return nil, err
	}
	out := d.buf[d.pos : d.pos+n]
	d.pos += n
	return out, nil
}

// skip passes over one node at the given depth.
func (d *Deserializer) skip(depth int) error {
	if depth > maxDepth {
		return ErrMalformed
	}
	kind, err := d.byte()
	if err != nil {
		return err
	}
	switch kind {
	case nodeSingle, nodeEmptySeq, nodeEmptyMap:
		_, err := d.chunk()
		return err
	case nodeSeq:
		n, err := d.count()
		if err != nil {
			return err
		}
		for range n {
			if err := d.skip(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case nodeMap:
		n, err := d.count()
		if err != nil {
			return err
		}
		for range n {
			if _, err := d.chunk(); err != nil {
				return err
			}
			if err := d.skip(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case nodePassthrough:
		end, err := frameEnd(d.buf, d.pos, depth+1)
		if err != nil {
			return err
		}
		d.pos = end
		return nil
	default:
		return ErrMalformed
	}
}
