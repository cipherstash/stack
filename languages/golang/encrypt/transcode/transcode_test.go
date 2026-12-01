package transcode

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// contact is one Contact row as a binding stores it.
type contact struct {
	Email TextEq
	Notes []byte
}

type contactVisitor struct{ Refuse[contact] }

func (contactVisitor) Map(fields *MapAccess) (contact, error) {
	var out contact
	for {
		name, ok, err := fields.NextKey()
		if err != nil {
			return contact{}, err
		}
		if !ok {
			return out, nil
		}
		switch name {
		case "email":
			out.Email, err = NextValue(fields, TextEqOf("users", "email"))
		case "notes":
			out.Notes, err = NextValue(fields, SealedField())
		default:
			err = ErrUnsupportedShape
		}
		if err != nil {
			return contact{}, err
		}
	}
}

type vector struct {
	Tree string `json:"tree_hex"`
	Rows []struct {
		Email string `json:"email_json"`
		Notes string `json:"notes_leaf_hex"`
	} `json:"rows"`
}

func loadVector(t *testing.T) (vector, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/contact_tree.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	tree, err := hex.DecodeString(v.Tree)
	if err != nil {
		t.Fatal(err)
	}
	return v, tree
}

func TestTheRecordedTreeDecodesToTheRecordedValues(t *testing.T) {
	v, tree := loadVector(t)
	rows, err := Decode(tree, Seq[contact](contactVisitor{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(v.Rows) {
		t.Fatalf("%d rows, want %d", len(rows), len(v.Rows))
	}
	for i, row := range rows {
		email, err := json.Marshal(row.Email)
		if err != nil {
			t.Fatal(err)
		}
		if string(email) != v.Rows[i].Email {
			t.Errorf("row %d email:\n got  %s\n want %s", i, email, v.Rows[i].Email)
		}
		if hex.EncodeToString(row.Notes) != v.Rows[i].Notes {
			t.Errorf("row %d notes differ", i)
		}
		leaf, err := row.Email.Leaf()
		if err != nil || len(leaf) == 0 {
			t.Errorf("row %d: the leaf inside c: %v", i, err)
		}
	}
}

func TestEveryTruncationOfTheTreeIsRefusedAndNonePanics(t *testing.T) {
	_, tree := loadVector(t)
	for n := range len(tree) {
		if _, err := Decode(tree[:n], Seq[contact](contactVisitor{})); err == nil {
			t.Fatalf("the first %d of %d bytes decoded", n, len(tree))
		}
	}
	if _, err := Decode(append(bytes.Clone(tree), 0), Seq[contact](contactVisitor{})); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a byte after the tree: %v", err)
	}
}

// The helpers below write the transport codec by hand.

func chunk(b []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func leafNode(b []byte) []byte { return append([]byte{nodeSingle}, chunk(b)...) }

func termNode(b []byte) []byte {
	return append([]byte{nodePassthrough, tagBytes}, chunk(b)...)
}

func mapNode(entries ...[]byte) []byte {
	out := binary.LittleEndian.AppendUint32([]byte{nodeMap}, uint32(len(entries)/2))
	for i := 0; i < len(entries); i += 2 {
		out = append(append(out, chunk(entries[i])...), entries[i+1]...)
	}
	return out
}

func TestATypeRefusesAShapeItDoesNotStore(t *testing.T) {
	for name, tree := range map[string][]byte{
		"a leaf where a field's map belongs": leafNode([]byte("leaf")),
		"a field with no equality term":      mapNode([]byte("c"), leafNode([]byte("leaf"))),
		"a field with an output it has no use for": mapNode(
			[]byte("c"), leafNode([]byte("leaf")),
			[]byte("eq"), termNode([]byte("term")),
			[]byte("ore"), termNode([]byte("term")),
		),
		"a term where the ciphertext belongs": mapNode(
			[]byte("c"), termNode([]byte("term")),
			[]byte("eq"), termNode([]byte("term")),
		),
	} {
		if _, err := Decode(tree, TextEqOf("users", "email")); !errors.Is(err, ErrUnsupportedShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestARepeatedKeyIsRefused(t *testing.T) {
	tree := mapNode(
		[]byte("c"), leafNode([]byte("one")),
		[]byte("c"), leafNode([]byte("two")),
	)
	if _, err := Decode(tree, skipAll{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a repeated key: %v", err)
	}
}

// skipAll reads no entry of a map: the deserializer passes over them.
type skipAll struct{ Refuse[int] }

func (skipAll) Map(entries *MapAccess) (int, error) { return entries.Remaining(), nil }

func TestEntriesAVisitorDoesNotReadAreSkipped(t *testing.T) {
	inner := mapNode(
		[]byte("c"), leafNode([]byte("leaf")),
		[]byte("meta"), append([]byte{nodePassthrough, tagObject}, append(
			binary.LittleEndian.AppendUint32(nil, 1),
			append(chunk([]byte("k")), tagString, 1, 0, 0, 0, 'v')...)...),
	)
	// Two maps in a sequence: the second is read only if the first was
	// passed over to its exact end.
	tree := append(binary.LittleEndian.AppendUint32([]byte{nodeSeq}, 2), append(bytes.Clone(inner), inner...)...)
	counts, err := Decode(tree, Seq[int](skipAll{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 2 || counts[0] != 2 || counts[1] != 2 {
		t.Fatalf("counts %v", counts)
	}
}
