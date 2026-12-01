package transcode

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// TextMatch is the EQL v4 text_match value, defined in Go: a ciphertext and
// a match filter. Its JSON is the value PostgreSQL stores in a
// public.eql_v4_text_match column.
//
// Unlike TextEq's equality term, the match term is decoded, not only
// written in another encoding: EQL stores the filter as a list of numbers.
type TextMatch struct {
	V  int        `json:"v"`
	I  Identifier `json:"i"`
	C  string     `json:"c"`
	BF []int16    `json:"bf"`
}

// outputMatch is the key stack-encrypt stores a field's match term under.
const outputMatch = "match"

// ErrNoTokens is text that cuts no match token, such as empty text. EQL
// has no filter for it, and Rust's TextMatch refuses it too.
var ErrNoTokens = errors.New("transcode: the text has no match token, so it has no filter")

// TextMatchOf builds a TextMatch for a column from one field of a
// ciphertext tree. The field's plan asks for a ciphertext and a match
// term, so the field is a map with the keys "c" and "match".
//
// The plan must ask for the match term under EQL's own options. They are
// not in the tree, and a filter built under other options is a valid list
// of numbers that matches nothing.
func TextMatchOf(table, column string) Visitor[TextMatch] {
	return textMatchVisitor{column: Identifier{T: table, C: column}}
}

type textMatchVisitor struct {
	Refuse[TextMatch]
	column Identifier
}

func (v textMatchVisitor) Map(entries *MapAccess) (TextMatch, error) {
	out := TextMatch{V: eqlVersion, I: v.column}
	for {
		key, ok, err := entries.NextKey()
		if err != nil {
			return TextMatch{}, err
		}
		if !ok {
			break
		}
		switch {
		case key == outputCiphertext && out.C == "":
			leaf, err := NextValue(entries, Leaf())
			if err != nil {
				return TextMatch{}, err
			}
			out.C = ciphertextPrefix + base64.StdEncoding.EncodeToString(leaf)
		case key == outputMatch && out.BF == nil:
			term, err := NextValue(entries, Term())
			if err != nil {
				return TextMatch{}, err
			}
			if out.BF, err = filterOf(term); err != nil {
				return TextMatch{}, err
			}
		default:
			return TextMatch{}, ErrUnsupportedShape
		}
	}
	if out.C == "" || out.BF == nil {
		return TextMatch{}, ErrUnsupportedShape
	}
	return out, nil
}

// filterOf reads a match term as EQL's filter. The term is the filter's
// set positions, each a little-endian u16, in ascending order. EQL stores
// each as a smallint, so a position above 32767 is refused.
func filterOf(term []byte) ([]int16, error) {
	if len(term) == 0 {
		return nil, ErrNoTokens
	}
	if len(term)%2 != 0 {
		return nil, ErrMalformed
	}
	out := make([]int16, 0, len(term)/2)
	for i := 0; i < len(term); i += 2 {
		position := binary.LittleEndian.Uint16(term[i:])
		if position > 32767 || (i > 0 && int16(position) <= out[len(out)-1]) {
			return nil, ErrMalformed
		}
		out = append(out, int16(position))
	}
	return out, nil
}

// Leaf is the sealed leaf inside the value's "c".
func (t TextMatch) Leaf() ([]byte, error) { return leafOfC(t.C) }
