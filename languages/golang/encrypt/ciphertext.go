package encrypt

import (
	"database/sql/driver"
	"fmt"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
)

// Ciphertext is one sealed field as a database column holds it: the frozen
// stack-encrypt leaf encoding (version, keyset id, IV, ZeroKMS tag,
// ciphertext). A generated type holds one for each field sealed in separate
// columns, beside that field's terms. It is a distinct type from vitaminc's
// own leaf on purpose: a stack-encrypt leaf is not decryptable by
// vitaminc-encrypt and must never scan or marshal where one belongs.
//
// A sealed field is one scalar: a string, number, bool, or []byte, a type
// defined over one, or a pointer to either. The field seals as vitaminc's
// tagged leaf. A nil pointer is sealed as a null the same length as a sealed
// value, or stored as SQL NULL.
//
// A Rust field of the same kind opens the leaf, whether it is a bare type
// such as u32 or String, or an OwnedFrame. To open a sealed null, the Rust
// field must be an Option.
//
// A struct, slice, or map is not a Ciphertext field. Such a value seals in
// one of two ways. As part of an opaque struct, it crosses as one storage
// blob and is one leaf. In a field that names an EQL type for JSON
// (encrypt_into=Json or encrypt_into=JsonSearch), it seals as a JSON
// document. Anywhere else, stashgen refuses it: stack-encrypt would seal it
// as a tree of leaves, and a column stores one leaf.
type Ciphertext []byte

// Value implements driver.Valuer, binding the leaf as a byte column.
func (c Ciphertext) Value() (driver.Value, error) { return []byte(c), nil }

// Scan implements sql.Scanner, loading a leaf from a byte column.
func (c *Ciphertext) Scan(src any) error {
	b, err := scanBytes("Ciphertext", src)
	*c = b
	return err
}

// scanBytes copies a driver byte value: drivers may reuse the source slice
// after Scan returns.
func scanBytes(kind string, src any) ([]byte, error) {
	switch v := src.(type) {
	case []byte:
		out := make([]byte, len(v))
		copy(out, v)
		return out, nil
	case string:
		return []byte(v), nil
	case nil:
		return nil, fmt.Errorf("encrypt: cannot scan NULL into %s", kind)
	default:
		return nil, fmt.Errorf("encrypt: cannot scan %T into %s", src, kind)
	}
}

// otherLeaf is a leaf of a kind the SDK does not store: the authenticated
// markers for an empty sequence and an empty map, which a record field never
// produces. Decoding one is an error at the use site. An absent value is a
// sealed null, a Ciphertext like any other value.
type otherLeaf struct {
	kind  frame.LeafKind
	bytes []byte
}

// leaves is the frame.LeafSet for the leaf types of this package.
var leaves = frame.LeafSet{
	Classify: func(v any) (frame.LeafKind, []byte, bool) {
		switch n := v.(type) {
		case Ciphertext:
			return frame.LeafSingle, n, true
		case otherLeaf:
			return n.kind, n.bytes, true
		default:
			return 0, nil, false
		}
	},
	Make: func(kind frame.LeafKind, bytes []byte) any {
		if kind == frame.LeafSingle {
			return Ciphertext(bytes)
		}
		return otherLeaf{kind: kind, bytes: bytes}
	},
}

func marshalCipherText(v any) ([]byte, error) {
	return frame.MarshalCipherText(leaves, v)
}

func unmarshalCipherText(buf []byte) (any, error) {
	return frame.UnmarshalCipherText(leaves, buf)
}
