package encrypt

import (
	"database/sql/driver"
	"fmt"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
)

// For contributors: a Ciphertext is the frozen stack-encrypt leaf encoding
// (version, keyset id, IV, ZeroKMS tag, ciphertext). It is a distinct type
// from vitaminc's own leaf on purpose: a stack-encrypt leaf is not
// decryptable by vitaminc-encrypt and must never scan or marshal where one
// belongs. A sealed field seals as vitaminc's tagged leaf. A Rust field of
// the same kind opens the leaf, whether it is a bare type such as u32 or
// String, or an OwnedFrame. To open a sealed null, the Rust field must be
// an Option. An opaque struct crosses to the engine as one storage blob and
// is one leaf. stack-encrypt would seal any other struct, slice, or map as a
// tree of leaves.

// Ciphertext is one sealed field as a database column holds it. The bytes
// are a fixed encoding that later releases still read; treat them as
// opaque. A generated type holds one for each field sealed in separate
// columns, beside that field's terms.
//
// A sealed field is one scalar: a string, number, bool, or []byte, a type
// defined over one, or a pointer to either. A nil pointer is sealed as a
// null the same length as a value. With the `null=sql` tag it is stored as
// SQL NULL instead, and stashgen requires that tag for a type of variable
// width or a field with an index other than equality.
//
// A struct, slice, or map is not a Ciphertext field. Such a value seals in
// one of two ways. As part of an opaque struct, it is stored as one value
// in one column. In a field that names an EQL type for JSON
// (encrypt_into=Json or encrypt_into=JsonSearch), it seals as a JSON
// document. Anywhere else, stashgen refuses it: the engine would seal it as
// many values, and a column stores one.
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

// leaves is the frame.LeafSet for the leaf types of this package.
var leaves = frame.LeafSet{
	Classify: func(v any) (frame.LeafKind, []byte, bool) {
		switch n := v.(type) {
		case Ciphertext:
			return frame.LeafSingle, n, true
		default:
			return 0, nil, false
		}
	},
}

func marshalCipherText(v any) ([]byte, error) {
	return frame.EncodeCipherText(leaves, v)
}
