package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// A ciphertext is a tree of ordinary Go values, with the same structure as a
// decoded plaintext. Marker types show which parts are sealed and which are
// passthrough. A node is one of these:
//
//   - A sealed leaf, of one of the caller's [LeafSet] types. A sealed leaf
//     is one encrypted value, an authenticated marker for an absent value,
//     or an authenticated marker for an empty sequence or map.
//   - Plain{V: ...}, a passthrough value. Anyone can read it without the
//     key.
//   - [Term], a search term: bytes that an index derived from a value. A
//     term is not encrypted and not authenticated. A term is an entry of a
//     map.
//   - [Label], a part of a context that is safe to show, kept beside what
//     it is bound to. A label is not encrypted. A label is an entry of a
//     map.
//   - []any, a sequence of ciphertext nodes.
//   - map[string]any, a record of named nodes.
//
// The keys of a map are not encrypted. Each key is cryptographically bound
// to its sealed value, so decryption fails if a key is renamed or two keys
// are swapped. The order of the entries is not authenticated. The encoder
// writes the keys in sorted order, so equal maps have equal bytes. The map
// as a whole is not sealed: any subset of its entries decrypts without the
// rest.
//
// The package deliberately has no type for the tree. Only the bytes of a
// sealed leaf are a format that never changes. The transport bytes that
// cross into and out of the guest are an implementation detail.
//
// The codec does not decide which Go types are leaves. The caller supplies a
// [LeafSet], so that a leaf has a distinct Go type. A value that is not a
// leaf therefore cannot be scanned or marshaled in the place of a leaf.

// The tags of the nodes in the ciphertext encoding. The Rust codec uses the
// same values. The value 0x02 is not a tag, because an absent value is a
// sealed null leaf. The encoder never writes 0x02. The decoder refuses it,
// as it refuses any unknown tag.
const (
	ctSingle      byte = 0x01
	ctSeq         byte = 0x03
	ctMap         byte = 0x04
	ctPassthrough byte = 0x05
	ctEmptySeq    byte = 0x06
	ctEmptyMap    byte = 0x07
	ctTerm        byte = 0x08
	ctLabel       byte = 0x09
)

// Term is a search term in a ciphertext tree: the bytes that an index, such
// as an equality index, derived from a value. The map key above the term,
// such as "eq", says which index. A term is not encrypted and not
// authenticated. It is never plaintext.
//
// In the transport bytes a term is the tag 0x08, a 32-bit length, and the
// bytes. The codec reads and writes a term anywhere in a tree. Opening a
// tree refuses a term at the root or as an element of a sequence.
type Term []byte

// Label is a label in a ciphertext tree: a part of a context that is safe
// to show, such as a field path or a row ID. It is kept beside the value
// that it is bound to. The map key above the label says which label it is.
// V is the label's value. A label is not encrypted. A value whose label
// was changed does not decrypt.
//
// In the transport bytes a label is the tag 0x09, a 32-bit length, and the
// label's value as one value node. The codec reads and writes a label
// anywhere in a tree. Opening a tree refuses a label at the root or as an
// element of a sequence.
type Label struct {
	V any
}

// LeafKind is one of the three kinds of sealed leaf in the ciphertext
// encoding. The stored bytes of a leaf do not record its kind. The kind is
// authenticated through the additional authenticated data (AAD) of the leaf.
// Each kind has a different AAD. The ciphertext encoding therefore records
// the kind in the tag.
type LeafKind byte

const (
	// LeafSingle is one encrypted value.
	LeafSingle LeafKind = iota
	// LeafEmptySeq is the authenticated marker for an empty sequence.
	LeafEmptySeq
	// LeafEmptyMap is the authenticated marker for an empty map.
	LeafEmptyMap
)

// LeafSet names the caller's sealed-leaf types to [EncodeCipherText]. The
// caller defines its own leaf types, so a leaf that one cipher sealed is
// never used as the leaf of another.
//
// Classify reports whether v is one of the caller's leaf values. If v is
// one, Classify returns its kind and its bytes. The codec never passes one
// of its own node types to Classify: []any, map[string]any, Plain, Term, or
// Label. A LeafSet therefore cannot treat a subtree as one leaf. The encoder
// refuses a value that Classify does not accept, as plaintext that is not
// marked.
//
// To read a tree back, give [DecodeCipherText] a [Visitor]. Its Sealed,
// EmptySequence and EmptyMap methods build the caller's leaf values.
type LeafSet struct {
	Classify func(v any) (LeafKind, []byte, bool)
}

// check refuses a LeafSet with no Classify function. The check runs before
// the encoder writes anything. The error then names the mistake. Without
// check, the mistake would be a nil-function panic part of the way through
// a tree.
func (l LeafSet) check() error {
	if l.Classify == nil {
		return errors.New("frame: LeafSet must define Classify")
	}
	return nil
}

// leafTags is the only table that pairs a LeafKind with its tag. The
// functions leafTag and leafKind read it, one in each direction. A new kind
// of leaf therefore cannot be added to one direction and left out of the
// other.
//
// No ciphertext tag is 0x00, so a zero entry means that the kind has no tag.
// A zero entry appears when the LeafKind constants skip a value. An index
// past the end of the table has no tag either. Both leafTag and leafKind
// refuse such a kind. Go therefore never encodes and decodes a kind with a
// tag that the Rust codec does not know.
var leafTags = [...]byte{
	LeafSingle:   ctSingle,
	LeafEmptySeq: ctEmptySeq,
	LeafEmptyMap: ctEmptyMap,
}

// leafTag returns the tag for a kind that Classify returned.
func leafTag(kind LeafKind) (byte, error) {
	if int(kind) >= len(leafTags) || leafTags[kind] == 0 {
		return 0, fmt.Errorf("frame: LeafSet.Classify returned an unknown LeafKind %d", kind)
	}
	return leafTags[kind], nil
}

// leafKind returns the kind of leaf for a tag. The decoder uses it.
func leafKind(tag byte) (LeafKind, bool) {
	if tag == 0 {
		return 0, false
	}
	for kind, t := range leafTags {
		if t == tag {
			return LeafKind(kind), true
		}
	}
	return 0, false
}

// EncodeCipherText encodes a ciphertext tree as transport bytes. The leaves
// argument identifies the caller's sealed-leaf types. EncodeCipherText
// refuses a plaintext value that is not marked. A passthrough value must be
// wrapped in Plain, so no value is left unencrypted by accident.
//
// [DecodeCipherText] reads the bytes back with a [Visitor].
func EncodeCipherText(leaves LeafSet, v any) ([]byte, error) {
	if err := leaves.check(); err != nil {
		return nil, err
	}
	return encodeNode(leaves, nil, v, 0)
}

func encodeNode(leaves LeafSet, out []byte, v any, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	// The cases for the codec's own node types come first, so Classify never
	// receives one of them. A LeafSet therefore cannot treat a whole subtree
	// as one leaf. Only the default case calls Classify.
	switch n := v.(type) {
	case []any:
		out = append(out, ctSeq)
		out, err := appendLen(out, len(n))
		if err != nil {
			return nil, err
		}
		for _, item := range n {
			if out, err = encodeNode(leaves, out, item, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[string]any:
		out = append(out, ctMap)
		out, err := appendLen(out, len(n))
		if err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if out, err = appendChunk(out, []byte(k)); err != nil {
				return nil, err
			}
			if out, err = encodeNode(leaves, out, n[k], depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case value.Plain:
		return appendValueNode(out, ctPassthrough, n.V, depth)
	case Label:
		// A label's value is written as a passthrough's value is.
		return appendValueNode(out, ctLabel, n.V, depth)
	case Term:
		out = append(out, ctTerm)
		return appendChunk(out, n)
	default:
		if kind, bytes, ok := leaves.Classify(v); ok {
			tag, err := leafTag(kind)
			if err != nil {
				return nil, err
			}
			out = append(out, tag)
			return appendChunk(out, bytes)
		}
		return nil, fmt.Errorf("frame: %T is not a ciphertext node; wrap a passthrough value in Plain", v)
	}
}

// appendValueNode writes a node that contains one plaintext value: a
// passthrough or a label. It writes the tag, the length of the value, and
// the value as one value node.
func appendValueNode(out []byte, tag byte, v any, depth int) ([]byte, error) {
	// The value is one level deeper than its node. Refuse it here if that
	// level is too deep, because the scalar methods of the value encoder do
	// not check the depth. The decoder applies the same limit in
	// decodeValue. Without this check, the encoder would write bytes that
	// the decoder always refuses.
	if depth+1 > maxDepth {
		return nil, ErrTooDeep
	}
	out = append(out, tag)
	// The length of the value comes first, so a reader can skip the node.
	// Reserve it, encode the value, then write the length.
	at := len(out)
	out = append(out, 0, 0, 0, 0)
	// Encode the plaintext value as one value node. The node counts against
	// the same depth limit as the ciphertext around it, at depth+1. The Rust
	// codec encodes CT_PASSTHROUGH and CT_LABEL the same way.
	st := &encState{buf: out}
	var done int
	encodeAny(Encoder{st: st, depth: depth + 1, done: &done}, v)
	if st.err != nil {
		return nil, st.err
	}
	if done != 1 {
		kind := "passthrough"
		if tag == ctLabel {
			kind = "label"
		}
		return nil, fmt.Errorf("frame: EncryptValue must write exactly one complete %s value, and wrote %d", kind, done)
	}
	size := len(st.buf) - at - 4
	if uint64(size) > maxUint32 {
		return nil, fmt.Errorf("frame: length %d out of range", size)
	}
	binary.LittleEndian.PutUint32(st.buf[at:], uint32(size))
	return st.buf, nil
}
