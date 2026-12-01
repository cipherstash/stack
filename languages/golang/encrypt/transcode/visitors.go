package transcode

// The output keys stack-encrypt stores a field's outputs under.
const (
	outputCiphertext = "c"
	outputEquality   = "eq"
)

// Leaf reads one sealed leaf as its stored bytes.
func Leaf() Visitor[[]byte] { return leafVisitor{} }

type leafVisitor struct{ Refuse[[]byte] }

func (leafVisitor) Sealed(leaf []byte) ([]byte, error) { return leaf, nil }

// Term reads one index term as its bytes. A term crosses as a passthrough
// that holds a byte string, and the tree does not say which kind of term
// it is: the output key it is stored under does.
func Term() Visitor[[]byte] { return termVisitor{} }

type termVisitor struct{ Refuse[[]byte] }

func (termVisitor) Passthrough(frame []byte) ([]byte, error) {
	term, err := BytesOf(frame)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), term...), nil
}

// SealedField reads a field that stores a ciphertext and no index term:
// a map with the one key "c".
func SealedField() Visitor[[]byte] { return sealedFieldVisitor{} }

type sealedFieldVisitor struct{ Refuse[[]byte] }

func (sealedFieldVisitor) Map(entries *MapAccess) ([]byte, error) {
	var leaf []byte
	for {
		key, ok, err := entries.NextKey()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if key != outputCiphertext || leaf != nil {
			return nil, ErrUnsupportedShape
		}
		if leaf, err = NextValue(entries, Leaf()); err != nil {
			return nil, err
		}
	}
	if leaf == nil {
		return nil, ErrUnsupportedShape
	}
	return leaf, nil
}

// Seq reads a sequence into a slice, each element through elem.
func Seq[T any](elem Visitor[T]) Visitor[[]T] { return seqVisitor[T]{elem: elem} }

type seqVisitor[T any] struct {
	Refuse[[]T]
	elem Visitor[T]
}

func (v seqVisitor[T]) Sequence(seq *SeqAccess) ([]T, error) {
	out := make([]T, 0, min(seq.Remaining(), 1024))
	for {
		item, ok, err := NextElement(seq, v.elem)
		if err != nil {
			return nil, err
		}
		if !ok {
			return out, nil
		}
		out = append(out, item)
	}
}
