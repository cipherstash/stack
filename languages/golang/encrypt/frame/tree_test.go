package frame

import "github.com/cipherstash/stack/languages/golang/encrypt/value"

// treeVisitor reads a whole ciphertext tree into Go values: the test leaf
// types, []any, map[string]any, value.Plain and Term. These are the values
// EncodeCipherText takes with testLeaves, so a test can compare a tree that
// was read back with the one that was written.
type treeVisitor struct{ DefaultVisitor[any] }

// unmarshalTree reads buf into the Go values of treeVisitor.
func unmarshalTree(buf []byte) (any, error) {
	return DecodeCipherText[any](buf, treeVisitor{})
}

func (treeVisitor) Sealed(leaf []byte) (any, error) { return sealed(leaf), nil }

func (treeVisitor) EmptySequence(marker []byte) (any, error) { return sealedEmptySeq(marker), nil }

func (treeVisitor) EmptyMap(marker []byte) (any, error) { return sealedEmptyMap(marker), nil }

func (treeVisitor) Passthrough(plain value.Plain) (any, error) { return plain, nil }

func (treeVisitor) Term(term Term) (any, error) { return term, nil }

func (treeVisitor) Label(label Label) (any, error) { return label, nil }

func (t treeVisitor) Sequence(elements *SequenceReader) (any, error) {
	items := make([]any, 0, eagerCap(elements.Remaining()))
	for {
		item, ok, err := NextElement[any](elements, t)
		if err != nil {
			return nil, err
		}
		if !ok {
			return items, nil
		}
		items = append(items, item)
	}
}

func (t treeVisitor) Map(entries *MapReader) (any, error) {
	fields := make(map[string]any, eagerCap(entries.Remaining()))
	for {
		key, ok, err := entries.NextKey()
		if err != nil {
			return nil, err
		}
		if !ok {
			return fields, nil
		}
		if fields[key], err = NextValue[any](entries, t); err != nil {
			return nil, err
		}
	}
}
