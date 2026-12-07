package frame

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// skimVisitor takes every kind of node and reads nothing below it, so the
// reader skips every child. A tree that it takes is one the reader checked
// without a visitor reading any of it.
type skimVisitor struct{ DefaultVisitor[struct{}] }

func (skimVisitor) Sealed([]byte) (struct{}, error)            { return struct{}{}, nil }
func (skimVisitor) Sequence(*SequenceReader) (struct{}, error) { return struct{}{}, nil }
func (skimVisitor) Map(*MapReader) (struct{}, error)           { return struct{}{}, nil }
func (skimVisitor) EmptySequence([]byte) (struct{}, error)     { return struct{}{}, nil }
func (skimVisitor) EmptyMap([]byte) (struct{}, error)          { return struct{}{}, nil }
func (skimVisitor) Passthrough(value.Plain) (struct{}, error)  { return struct{}{}, nil }
func (skimVisitor) Term(Term) (struct{}, error)                { return struct{}{}, nil }
func (skimVisitor) Label(Label) (struct{}, error)              { return struct{}{}, nil }

// The tree reader reads the shared corpus with two visitors. One reads
// every node and one reads none. Both take each vector, refuse each
// malformed row, and refuse each vector cut short at any byte.
func TestDecodeCipherTextConformance(t *testing.T) {
	data, ok := readCorpus(t, valueCorpus)
	if !ok {
		t.Skip("no value corpus")
	}
	var corpus struct {
		CiphertextMalformed []struct{ Name, Transport string } `json:"ciphertext_malformed"`
		CiphertextVectors   []struct{ Name, Transport string } `json:"ciphertext_vectors"`
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.CiphertextVectors) == 0 || len(corpus.CiphertextMalformed) == 0 {
		t.Fatal("the corpus has no ciphertext rows")
	}
	tree := treeVisitor{}
	for _, row := range corpus.CiphertextVectors {
		t.Run(row.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(row.Transport)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeCipherText[any](raw, tree); err != nil {
				t.Fatalf("read every node: %v", err)
			}
			if _, err := DecodeCipherText(raw, skimVisitor{}); err != nil {
				t.Fatalf("read no node: %v", err)
			}
			for n := range len(raw) {
				if _, err := DecodeCipherText[any](raw[:n], tree); err != ErrMalformed {
					t.Fatalf("cut to %d bytes, read every node: got %v, want ErrMalformed", n, err)
				}
				if _, err := DecodeCipherText(raw[:n], skimVisitor{}); err != ErrMalformed {
					t.Fatalf("cut to %d bytes, read no node: got %v, want ErrMalformed", n, err)
				}
			}
		})
	}
	for _, row := range corpus.CiphertextMalformed {
		t.Run(row.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(row.Transport)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeCipherText[any](raw, tree); err != ErrMalformed {
				t.Fatalf("read every node: got %v, want ErrMalformed", err)
			}
			if _, err := DecodeCipherText(raw, skimVisitor{}); err != ErrMalformed {
				t.Fatalf("read no node: got %v, want ErrMalformed", err)
			}
		})
	}
}

// fieldVisitor reads one record field: a map with a sealed leaf under "c"
// and a term under "eq". It reads those two entries and leaves the rest.
type fieldVisitor struct{ DefaultVisitor[field] }

type field struct {
	leaf []byte
	eq   Term
}

type leafVisitor struct{ DefaultVisitor[[]byte] }

func (leafVisitor) Sealed(leaf []byte) ([]byte, error) { return leaf, nil }

type termVisitor struct{ DefaultVisitor[Term] }

func (termVisitor) Term(term Term) (Term, error) { return term, nil }

func (fieldVisitor) Map(entries *MapReader) (field, error) {
	var f field
	for {
		key, ok, err := entries.NextKey()
		if err != nil || !ok {
			return f, err
		}
		switch key {
		case "c":
			f.leaf, err = NextValue(entries, leafVisitor{})
		case "eq":
			f.eq, err = NextValue(entries, termVisitor{})
		}
		if err != nil {
			return field{}, err
		}
	}
}

func TestAVisitorReadsTheEntriesItKnowsAndTheReaderSkipsTheRest(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{
		"a":  []any{sealed{1}, map[string]any{"x": Term{2}}},
		"c":  sealed{3, 4},
		"eq": Term{5},
		"z":  value.Plain{V: "clear"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, fieldVisitor{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.leaf, []byte{3, 4}) || !bytes.Equal(got.eq, []byte{5}) {
		t.Fatalf("got %#v", got)
	}
}

// The visitor is called only for a tree that is whole: a fault in an entry
// the visitor would skip is found first.
func TestAFaultInASkippedEntryIsFoundBeforeAnyVisitorRuns(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{"c": sealed{1}, "z": Term{2}})
	if err != nil {
		t.Fatal(err)
	}
	// The term under "z" is last. Cut its last byte.
	cut := append([]byte(nil), buf[:len(buf)-1]...)
	var calls int
	counting := countingVisitor{calls: &calls}
	if _, err := DecodeCipherText(cut, counting); err != ErrMalformed {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
	if calls != 0 {
		t.Fatalf("the visitor ran %d times on a malformed tree", calls)
	}
}

type countingVisitor struct {
	DefaultVisitor[struct{}]
	calls *int
}

func (v countingVisitor) Map(*MapReader) (struct{}, error) {
	*v.calls++
	return struct{}{}, nil
}

func TestDefaultVisitorRefusesEveryKind(t *testing.T) {
	trees := map[string]any{
		"sealed":         sealed{1},
		"sequence":       []any{sealed{1}},
		"map":            map[string]any{"c": sealed{1}},
		"empty sequence": sealedEmptySeq{1},
		"empty map":      sealedEmptyMap{1},
		"passthrough":    value.Plain{V: "clear"},
		"term":           Term{1},
	}
	for name, tree := range trees {
		t.Run(name, func(t *testing.T) {
			buf, err := EncodeCipherText(testLeaves(), tree)
			if err != nil {
				t.Fatal(err)
			}
			_, err = DecodeCipherText(buf, DefaultVisitor[int]{})
			if !errors.Is(err, ErrUnsupportedShape) {
				t.Fatalf("got %v, want ErrUnsupportedShape", err)
			}
			if errors.Is(err, ErrMalformed) {
				t.Fatal("a refused shape is not malformed bytes")
			}
		})
	}
}

// Neither error names a value, a term, or the bytes it read.
func TestReaderErrorsCarryNoBytes(t *testing.T) {
	secret := "a value that is not to be shown"
	buf, err := EncodeCipherText(testLeaves(), map[string]any{
		"p": value.Plain{V: secret},
		"t": Term(secret),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, refused := DecodeCipherText(buf, DefaultVisitor[int]{})
	_, malformed := DecodeCipherText(buf[:len(buf)-1], DefaultVisitor[int]{})
	for _, err := range []error{refused, malformed} {
		if err == nil || strings.Contains(err.Error(), "shown") || strings.Contains(err.Error(), hex.EncodeToString([]byte(secret))) {
			t.Fatalf("error %v", err)
		}
	}
}

// The slices a visitor is given are its own: wiping the buffer after the
// call changes nothing the visitor kept.
func TestAVisitorKeepsCopiesOfTheBytes(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{"c": sealed{7, 7}, "eq": Term{8}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, fieldVisitor{})
	if err != nil {
		t.Fatal(err)
	}
	clear(buf)
	if !bytes.Equal(got.leaf, []byte{7, 7}) || !bytes.Equal(got.eq, []byte{8}) {
		t.Fatalf("got %#v after the buffer was wiped", got)
	}
}

func TestSequenceElementsAreReadInOrderAndTheRestSkipped(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), []any{
		[]any{sealed{1}, sealed{2}, sealed{3}},
		sealed{4},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, firstTwo{})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]byte{{1}, {2}, {4}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// firstTwo reads an outer sequence. It reads two elements of the first
// element, a sequence, and leaves the third. It then reads the outer
// sequence's last element.
type firstTwo struct{ DefaultVisitor[[][]byte] }

type twoLeaves struct{ DefaultVisitor[[][]byte] }

func (twoLeaves) Sequence(s *SequenceReader) ([][]byte, error) {
	var out [][]byte
	for range 2 {
		leaf, _, err := NextElement(s, leafVisitor{})
		if err != nil {
			return nil, err
		}
		out = append(out, leaf)
	}
	if s.Remaining() != 1 {
		return nil, errors.New("one element is left")
	}
	return out, nil
}

func (firstTwo) Sequence(s *SequenceReader) ([][]byte, error) {
	out, _, err := NextElement(s, twoLeaves{})
	if err != nil {
		return nil, err
	}
	last, ok, err := NextElement(s, leafVisitor{})
	if err != nil || !ok {
		return nil, errors.New("no last element")
	}
	if _, more, err := NextElement(s, leafVisitor{}); more || err != nil {
		return nil, errors.New("an element past the end")
	}
	return append(out, last), nil
}

// A reader moves the position only while its own visitor method runs.
func TestAReaderIsRefusedOutsideItsMethod(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), []any{[]any{sealed{1}}, sealed{2}})
	if err != nil {
		t.Fatal(err)
	}
	kept := &keeper{}
	if _, err := DecodeCipherText(buf, kept); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(kept.inner, errReaderDone) {
		t.Fatalf("the outer reader during a child's method: got %v", kept.inner)
	}
	if _, _, err := NextElement(kept.outer, leafVisitor{}); !errors.Is(err, errReaderDone) {
		t.Fatalf("a reader after its method returned: got %v", err)
	}
}

// keeper keeps the outer sequence's reader, and tries to read it from the
// method of the first element.
type keeper struct {
	DefaultVisitor[struct{}]
	outer *SequenceReader
	inner error
}

type intruder struct {
	DefaultVisitor[struct{}]
	k *keeper
}

func (i intruder) Sequence(*SequenceReader) (struct{}, error) {
	_, _, i.k.inner = NextElement(i.k.outer, leafVisitor{})
	return struct{}{}, nil
}

func (k *keeper) Sequence(s *SequenceReader) (struct{}, error) {
	k.outer = s
	_, _, err := NextElement(s, intruder{k: k})
	return struct{}{}, err
}

// A leaf's visitor with a copy of its parent's reader cannot move it.
func TestAReaderIsRefusedWhileALeafChildIsRead(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{"a": sealed{1}, "b": sealed{2}})
	if err != nil {
		t.Fatal(err)
	}
	var v leafIntruder
	if _, err := DecodeCipherText(buf, &v); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(v.inner, errReaderDone) {
		t.Fatalf("the parent's reader inside a leaf: got %v, want errReaderDone", v.inner)
	}
}

type leafIntruder struct {
	DefaultVisitor[struct{}]
	outer *MapReader
	inner error
}

func (l *leafIntruder) Map(m *MapReader) (struct{}, error) {
	l.outer = m
	if _, _, err := m.NextKey(); err != nil {
		return struct{}{}, err
	}
	return NextValue(m, leafSnooper{l: l})
}

type leafSnooper struct {
	DefaultVisitor[struct{}]
	l *leafIntruder
}

func (s leafSnooper) Sealed([]byte) (struct{}, error) {
	_, _, s.l.inner = s.l.outer.NextKey()
	return struct{}{}, nil
}

// A visitor may carry on after a child's visitor fails. The reader then
// reads the next child from where it starts, not from where the failed
// visitor stopped.
func TestAParentReadsTheNextChildAfterAChildFails(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{
		"a": []any{sealed{1}, sealed{2}, sealed{3}},
		"b": Term{9},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, carryOn{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string([]byte{9}) {
		t.Fatalf("the term after the failed child: got %v", got)
	}
}

type carryOn struct{ DefaultVisitor[Term] }

func (carryOn) Map(m *MapReader) (Term, error) {
	if _, _, err := m.NextKey(); err != nil {
		return nil, err
	}
	// The child's visitor reads one element, then fails.
	if _, err := NextValue(m, failAfterOne{}); err == nil {
		return nil, errors.New("the child's visitor did not fail")
	}
	key, ok, err := m.NextKey()
	if err != nil || !ok || key != "b" {
		return nil, fmt.Errorf("the next key: %q, %v, %v", key, ok, err)
	}
	return NextValue(m, termVisitor{})
}

type failAfterOne struct{ DefaultVisitor[struct{}] }

func (failAfterOne) Sequence(s *SequenceReader) (struct{}, error) {
	if _, _, err := NextElement(s, leafVisitor{}); err != nil {
		return struct{}{}, err
	}
	return struct{}{}, errors.New("the visitor stopped")
}

func TestNextValueNeedsAKey(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), map[string]any{"c": sealed{1}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeCipherText(buf, valueFirst{})
	if !errors.Is(err, errNoPendingValue) {
		t.Fatalf("got %v", err)
	}
}

// A nil Visitor for a child is the caller's mistake. The reader returns an
// error, skips the child, and the parent goes on reading.
func TestANilChildVisitorIsAnErrorAndTheChildIsSkipped(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), []any{sealed{1}, sealed{2}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, nilThenLeaf{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{2}) {
		t.Fatalf("the parent read %v after the skipped child, want [2]", got)
	}

	buf, err = EncodeCipherText(testLeaves(), map[string]any{"a": sealed{1}, "b": sealed{2}})
	if err != nil {
		t.Fatal(err)
	}
	got, err = DecodeCipherText(buf, nilValueThenLeaf{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{2}) {
		t.Fatalf("the parent read %v after the skipped value, want [2]", got)
	}
}

type nilThenLeaf struct{ DefaultVisitor[[]byte] }

func (nilThenLeaf) Sequence(s *SequenceReader) ([]byte, error) {
	if _, _, err := NextElement[[]byte](s, nil); !errors.Is(err, errNoChildVisitor) {
		return nil, fmt.Errorf("NextElement with no visitor: %v", err)
	}
	leaf, _, err := NextElement(s, leafVisitor{})
	return leaf, err
}

type nilValueThenLeaf struct{ DefaultVisitor[[]byte] }

func (nilValueThenLeaf) Map(m *MapReader) ([]byte, error) {
	if _, _, err := m.NextKey(); err != nil {
		return nil, err
	}
	if _, err := NextValue[[]byte](m, nil); !errors.Is(err, errNoChildVisitor) {
		return nil, fmt.Errorf("NextValue with no visitor: %v", err)
	}
	if _, _, err := m.NextKey(); err != nil {
		return nil, err
	}
	return NextValue(m, leafVisitor{})
}

type valueFirst struct{ DefaultVisitor[[]byte] }

func (valueFirst) Map(m *MapReader) ([]byte, error) {
	if err := m.SkipValue(); !errors.Is(err, errNoPendingValue) {
		return nil, errors.New("SkipValue with no key")
	}
	return NextValue(m, leafVisitor{})
}

// A term deeper than the limit is refused like any node: the limit is the
// same for every kind.
func TestTheDepthLimitIsTheSameForEveryVisitor(t *testing.T) {
	nested := func(n int) []byte {
		var b []byte
		for range n {
			b = append(b, ctSeq)
			b = binary.LittleEndian.AppendUint32(b, 1)
		}
		return append(b, ctTerm, 1, 0, 0, 0, 0xAB)
	}
	tree := treeVisitor{}
	if _, err := DecodeCipherText[any](nested(maxDepth), tree); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := DecodeCipherText[any](nested(maxDepth+1), tree); err != ErrMalformed {
		t.Fatalf("past the limit: got %v", err)
	}
	if _, err := DecodeCipherText(nested(maxDepth+1), skimVisitor{}); err != ErrMalformed {
		t.Fatalf("past the limit, read no node: got %v", err)
	}
}

func TestDecodeCipherTextNeedsAVisitor(t *testing.T) {
	if _, err := DecodeCipherText[int]([]byte{ctTerm, 0, 0, 0, 0}, nil); err == nil || errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}

type labelVisitor struct{ DefaultVisitor[any] }

func (labelVisitor) Label(label Label) (any, error) { return label.V, nil }

func TestAVisitorReadsALabelAndTheDefaultRefusesOne(t *testing.T) {
	buf, err := EncodeCipherText(testLeaves(), Label{V: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCipherText(buf, labelVisitor{})
	if err != nil {
		t.Fatalf("a visitor with a Label method reads a label: %v", err)
	}
	if got != "acme" {
		t.Fatalf("the label's value: got %#v, want %q", got, "acme")
	}
	if _, err := DecodeCipherText(buf, leafVisitor{}); !errors.Is(err, ErrUnsupportedShape) {
		t.Fatalf("the default refuses a label with ErrUnsupportedShape, got %v", err)
	}
}
