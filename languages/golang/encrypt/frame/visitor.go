package frame

import (
	"errors"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// ErrUnsupportedShape is the error a [Visitor] returns for a node that its
// type does not store. An example is a sequence where the type stores one
// sealed leaf. Every method of [DefaultVisitor] returns it.
//
// The error names no value and no kind of value. Wrap it to say where in
// the tree the node was.
var ErrUnsupportedShape = errors.New("frame: the type does not store this shape of ciphertext node")

// errReaderDone is the error of a [SequenceReader] or a [MapReader] that is
// used outside the visitor method it was given to. That is after the
// method has returned, or while a child of the container is being read.
// The call is a mistake in the caller's code.
var errReaderDone = errors.New("frame: a SequenceReader or MapReader was used outside its visitor method")

// errNoPendingValue is the error of [NextValue] or [MapReader.SkipValue]
// called with no key before it: the call is a mistake in the caller's code.
var errNoPendingValue = errors.New("frame: NextValue or SkipValue called before NextKey returned a key")

// errNoChildVisitor is a nil Visitor given to [NextElement] or [NextValue].
// The child is skipped, so the parent can go on reading.
var errNoChildVisitor = errors.New("frame: NextElement and NextValue need a Visitor")

// Visitor builds a T from one node of a ciphertext tree. [DecodeCipherText]
// reads the transport bytes of a tree and calls exactly one method of the
// visitor: the method for the kind of the root node. A visitor reads the
// children of a sequence or a map through the reader it is given, with
// another visitor for each child.
//
// The eight methods are for the eight kinds of node:
//
//   - Sealed is one sealed leaf: one encrypted value, or a sealed null. The
//     bytes are the leaf as it is encrypted.
//   - Sequence is a sequence of nodes.
//   - Map is a map of named nodes.
//   - EmptySequence is the sealed marker of an empty sequence.
//   - EmptyMap is the sealed marker of an empty map.
//   - Passthrough is a value that is neither encrypted nor authenticated.
//   - Term is a search term: bytes that an index derived from a value. The
//     map key above the term says which index.
//   - Label is a part of a context that is safe to show. The map key above
//     the label says which label.
//
// No method authenticates what it is given. A sealed leaf or marker is
// checked when it is decrypted. A passthrough or a term is never checked. A
// label is not checked either. A value whose label was changed does not
// decrypt.
//
// Every visitor embeds [DefaultVisitor]. That default refuses every kind of
// node with [ErrUnsupportedShape]. A visitor then writes only the methods
// for the shapes its type stores.
//
// The interface has one unexported method. Only DefaultVisitor has it, so a
// type that does not embed DefaultVisitor is not a Visitor. A kind of node
// added to the codec later adds a method to this interface. DefaultVisitor
// refuses that kind, so no visitor breaks.
//
// The byte slices a method is given are copies. The visitor may keep them.
// A reader works only inside the method it was given to, and not while one
// of its children is being read.
type Visitor[T any] interface {
	Sealed(leaf []byte) (T, error)
	Sequence(elements *SequenceReader) (T, error)
	Map(entries *MapReader) (T, error)
	EmptySequence(marker []byte) (T, error)
	EmptyMap(marker []byte) (T, error)
	Passthrough(plain value.Plain) (T, error)
	Term(term Term) (T, error)
	Label(label Label) (T, error)
	defaultVisitor()
}

// DefaultVisitor refuses every kind of node with [ErrUnsupportedShape].
// Every [Visitor] embeds it:
//
//	type leafOnly struct{ frame.DefaultVisitor[[]byte] }
//
//	func (leafOnly) Sealed(leaf []byte) ([]byte, error) { return leaf, nil }
type DefaultVisitor[T any] struct{}

// Sealed refuses a sealed leaf.
func (DefaultVisitor[T]) Sealed([]byte) (T, error) { return refuseShape[T]() }

// Sequence refuses a sequence.
func (DefaultVisitor[T]) Sequence(*SequenceReader) (T, error) { return refuseShape[T]() }

// Map refuses a map.
func (DefaultVisitor[T]) Map(*MapReader) (T, error) { return refuseShape[T]() }

// EmptySequence refuses the marker of an empty sequence.
func (DefaultVisitor[T]) EmptySequence([]byte) (T, error) { return refuseShape[T]() }

// EmptyMap refuses the marker of an empty map.
func (DefaultVisitor[T]) EmptyMap([]byte) (T, error) { return refuseShape[T]() }

// Passthrough refuses a passthrough value.
func (DefaultVisitor[T]) Passthrough(value.Plain) (T, error) { return refuseShape[T]() }

// Term refuses a search term.
func (DefaultVisitor[T]) Term(Term) (T, error) { return refuseShape[T]() }

// Label refuses a label.
func (DefaultVisitor[T]) Label(Label) (T, error) { return refuseShape[T]() }

func (DefaultVisitor[T]) defaultVisitor() {}

func refuseShape[T any]() (T, error) {
	var zero T
	return zero, ErrUnsupportedShape
}

// DecodeCipherText reads buf as the transport bytes of one ciphertext tree,
// and calls v for the root node. It returns what v returns.
//
// The bytes can come from an attacker. DecodeCipherText checks the whole
// tree before it calls v. It returns [ErrMalformed] for each of these:
//
//   - a truncated tree;
//   - a repeated map key, or a map key that is not UTF-8;
//   - a tree nested deeper than the limit of 128 levels;
//   - an unknown kind of node;
//   - a passthrough whose length does not hold exactly one value;
//   - bytes left after the tree.
//
// So v never sees a part of a tree that is malformed. An error that is not
// ErrMalformed came from a visitor.
//
// The reader builds no tree. It passes each node to a visitor as it reads
// it. A child that a visitor does not read is skipped.
func DecodeCipherText[T any](buf []byte, v Visitor[T]) (T, error) {
	var zero T
	if v == nil {
		return zero, errors.New("frame: DecodeCipherText needs a Visitor")
	}
	check := &reader{buf: buf}
	if err := skipNode(check, 0); err != nil {
		return zero, err
	}
	if !check.finished() {
		return zero, ErrMalformed
	}
	return visitNode(&cursor{reader: reader{buf: buf}}, 0, v)
}

// cursor is the position of one DecodeCipherText call in its bytes, and
// the reader whose visitor method is running. Only that reader may move
// the position. A reader of an outer container that a visitor kept cannot
// move it while a child is being read, or after its method has returned.
type cursor struct {
	reader
	active any
}

// visitNode reads one node at depth and calls v for it. DecodeCipherText
// has checked the bytes, so the reader's own checks here never fail on
// input that came through it.
func visitNode[T any](c *cursor, depth int, v Visitor[T]) (T, error) {
	r := &c.reader
	var zero T
	if depth > maxDepth {
		return zero, ErrMalformed
	}
	tag, err := r.byteTag()
	if err != nil {
		return zero, err
	}
	if kind, ok := leafKind(tag); ok {
		leaf, err := chunkCopy(r)
		if err != nil {
			return zero, err
		}
		switch kind {
		case LeafEmptySeq:
			return v.EmptySequence(leaf)
		case LeafEmptyMap:
			return v.EmptyMap(leaf)
		default:
			return v.Sealed(leaf)
		}
	}
	switch tag {
	case ctSeq:
		n, err := r.count()
		if err != nil {
			return zero, err
		}
		s := &SequenceReader{c: c, depth: depth, remaining: n}
		outer := c.active
		c.active = s
		out, err := v.Sequence(s)
		c.active = outer
		if err != nil {
			return zero, err
		}
		// Skip the elements that the visitor did not read, so the next
		// node starts where this one ends.
		for ; s.remaining > 0; s.remaining-- {
			if err := skipNode(r, depth+1); err != nil {
				return zero, err
			}
		}
		return out, nil
	case ctMap:
		n, err := r.count()
		if err != nil {
			return zero, err
		}
		m := &MapReader{c: c, depth: depth, remaining: n}
		outer := c.active
		c.active = m
		out, err := v.Map(m)
		if err == nil {
			err = m.skipRest()
		}
		c.active = outer
		if err != nil {
			return zero, err
		}
		return out, nil
	case ctPassthrough:
		plain, err := passthroughValue(r, depth)
		if err != nil {
			return zero, err
		}
		return v.Passthrough(plain)
	case ctTerm:
		term, err := chunkCopy(r)
		if err != nil {
			return zero, err
		}
		return v.Term(Term(term))
	case ctLabel:
		// A label's value is read as a passthrough's value is.
		plain, err := passthroughValue(r, depth)
		if err != nil {
			return zero, err
		}
		return v.Label(Label{V: plain.V})
	default:
		return zero, ErrMalformed
	}
}

// skipNode reads one node at depth, checks it as the decoders check every
// node, and keeps nothing.
func skipNode(r *reader, depth int) error {
	if depth > maxDepth {
		return ErrMalformed
	}
	tag, err := r.byteTag()
	if err != nil {
		return err
	}
	if _, ok := leafKind(tag); ok || tag == ctTerm {
		n, err := r.count()
		if err != nil {
			return err
		}
		_, err = r.take(n)
		return err
	}
	switch tag {
	case ctSeq:
		n, err := r.count()
		if err != nil {
			return err
		}
		for range n {
			if err := skipNode(r, depth+1); err != nil {
				return err
			}
		}
		return nil
	case ctMap:
		n, err := r.count()
		if err != nil {
			return err
		}
		seen := make(map[string]struct{}, eagerCap(n))
		for range n {
			key, err := r.str()
			if err != nil {
				return err
			}
			if _, dup := seen[key]; dup {
				return ErrMalformed
			}
			seen[key] = struct{}{}
			if err := skipNode(r, depth+1); err != nil {
				return err
			}
		}
		return nil
	case ctPassthrough, ctLabel:
		// A label's value is checked as a passthrough's value is.
		return checkPassthrough(r, depth)
	default:
		// An unknown kind. 0x02 is not a kind either.
		return ErrMalformed
	}
}

// passthroughValue reads the length and the value of a passthrough node at
// depth. The value is one level deeper than the node. The value must fill
// the length exactly.
func passthroughValue(r *reader, depth int) (value.Plain, error) {
	n, err := r.count()
	if err != nil {
		return value.Plain{}, err
	}
	s, err := r.take(n)
	if err != nil {
		return value.Plain{}, err
	}
	inner := &reader{buf: s}
	v, err := decodeValue(inner, depth+1)
	if err != nil {
		return value.Plain{}, err
	}
	if !inner.finished() {
		return value.Plain{}, ErrMalformed
	}
	return value.Plain{V: v}, nil
}

// checkPassthrough reads a passthrough node at depth and refuses what
// passthroughValue refuses. It builds no value, so a passthrough that no
// visitor reads is not copied.
func checkPassthrough(r *reader, depth int) error {
	n, err := r.count()
	if err != nil {
		return err
	}
	s, err := r.take(n)
	if err != nil {
		return err
	}
	inner := &reader{buf: s}
	if err := checkValue(inner, depth+1); err != nil {
		return err
	}
	if !inner.finished() {
		return ErrMalformed
	}
	return nil
}

// chunkCopy reads a length and that many bytes, and returns a copy. The
// caller of DecodeCipherText may wipe its buffer when the call returns, so
// a visitor is never given a slice of it.
func chunkCopy(r *reader) ([]byte, error) {
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	s, err := r.take(n)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

// SequenceReader reads the elements of one sequence, in order. A
// [Visitor]'s Sequence method is given one. Read each element with
// [NextElement]. The elements that the visitor does not read are skipped
// when the method returns.
type SequenceReader struct {
	c         *cursor
	depth     int
	remaining int
}

// Remaining returns how many elements have not been read.
func (s *SequenceReader) Remaining() int { return s.remaining }

// NextElement reads the next element of s with v. It returns false, and no
// error, when s has no more elements.
func NextElement[T any](s *SequenceReader, v Visitor[T]) (T, bool, error) {
	var zero T
	if s.c.active != s {
		return zero, false, errReaderDone
	}
	if s.remaining == 0 {
		return zero, false, nil
	}
	s.remaining--
	out, err := visitChild(s.c, s.depth+1, v)
	if err != nil {
		return zero, false, err
	}
	return out, true, nil
}

// MapReader reads the entries of one map, in the order they were written.
// A [Visitor]'s Map method is given one. Read a key with
// [MapReader.NextKey], then read its value with [NextValue] or pass over
// it with [MapReader.SkipValue]. A value that is not read before the next
// key is skipped, as are the entries left when the method returns.
//
// The keys of one map are all different: [DecodeCipherText] refuses a
// repeated key before any visitor runs.
type MapReader struct {
	c         *cursor
	depth     int
	remaining int
	pending   bool
}

// Remaining returns how many entries have not been read. An entry whose
// key has been read counts as read.
func (m *MapReader) Remaining() int { return m.remaining }

// NextKey reads the key of the next entry. It returns false, and no error,
// when m has no more entries.
func (m *MapReader) NextKey() (string, bool, error) {
	if m.c.active != m {
		return "", false, errReaderDone
	}
	if m.pending {
		if err := m.SkipValue(); err != nil {
			return "", false, err
		}
	}
	if m.remaining == 0 {
		return "", false, nil
	}
	key, err := m.c.str()
	if err != nil {
		return "", false, err
	}
	m.remaining--
	m.pending = true
	return key, true, nil
}

// NextValue reads, with v, the value of the key that [MapReader.NextKey]
// returned last.
func NextValue[T any](m *MapReader, v Visitor[T]) (T, error) {
	var zero T
	if m.c.active != m {
		return zero, errReaderDone
	}
	if !m.pending {
		return zero, errNoPendingValue
	}
	m.pending = false
	return visitChild(m.c, m.depth+1, v)
}

// visitChild reads one child of the container whose reader is active.
// No reader is active while the child is read, so a visitor of the child
// cannot move its parent's reader. When the child's visitor fails, the
// reader moves to the end of the child. A parent visitor that goes on
// reading then reads its next child from where that child starts.
func visitChild[T any](c *cursor, depth int, v Visitor[T]) (T, error) {
	if v == nil {
		var zero T
		if err := skipNode(&c.reader, depth); err != nil {
			return zero, err
		}
		return zero, errNoChildVisitor
	}
	outer := c.active
	c.active = nil
	start := c.pos
	out, err := visitNode(c, depth, v)
	c.active = outer
	if err != nil {
		// The tree was checked before any visitor ran, so the child can be
		// skipped from its start.
		c.pos = start
		if skipErr := skipNode(&c.reader, depth); skipErr != nil {
			return out, skipErr
		}
	}
	return out, err
}

// SkipValue passes over the value of the key that [MapReader.NextKey]
// returned last.
func (m *MapReader) SkipValue() error {
	if m.c.active != m {
		return errReaderDone
	}
	if !m.pending {
		return errNoPendingValue
	}
	m.pending = false
	return skipNode(&m.c.reader, m.depth+1)
}

// skipRest passes over the entries that the visitor did not read.
func (m *MapReader) skipRest() error {
	for {
		_, ok, err := m.NextKey()
		if err != nil || !ok {
			return err
		}
	}
}
