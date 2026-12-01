package transcode

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// TextEq is the EQL v4 text_eq value, defined in Go. It stands for a type
// that eql-codegen would write from the EQL catalog. Its JSON is the value
// PostgreSQL stores in a public.eql_v4_text_eq column.
//
// Rust's TextEq builds itself from a ciphertext and an equality term.
// This type does the same from the ciphertext tree, so stack-encrypt needs
// no knowledge of EQL to produce it.
type TextEq struct {
	V  int        `json:"v"`
	I  Identifier `json:"i"`
	C  string     `json:"c"`
	HM string     `json:"hm"`
}

// Identifier is the table and column an EQL value is stored in.
type Identifier struct {
	T string `json:"t"`
	C string `json:"c"`
}

// eqlVersion is the EQL payload version this type writes.
const eqlVersion = 4

// ciphertextPrefix marks an EQL "c" as a stack-encrypt sealed leaf.
const ciphertextPrefix = "stack-encrypt:1:"

// TextEqOf builds a TextEq for a column from one field of a ciphertext
// tree. The field's plan asks for a ciphertext and an equality term, so
// the field is a map with the keys "c" and "eq". The column is not in the
// tree: the caller knows it from the plan.
func TextEqOf(table, column string) Visitor[TextEq] {
	return textEqVisitor{column: Identifier{T: table, C: column}}
}

type textEqVisitor struct {
	Refuse[TextEq]
	column Identifier
}

func (v textEqVisitor) Map(entries *MapAccess) (TextEq, error) {
	out := TextEq{V: eqlVersion, I: v.column}
	for {
		key, ok, err := entries.NextKey()
		if err != nil {
			return TextEq{}, err
		}
		if !ok {
			break
		}
		switch {
		case key == outputCiphertext && out.C == "":
			leaf, err := NextValue(entries, Leaf())
			if err != nil {
				return TextEq{}, err
			}
			out.C = ciphertextPrefix + base64.StdEncoding.EncodeToString(leaf)
		case key == outputEquality && out.HM == "":
			term, err := NextValue(entries, Term())
			if err != nil {
				return TextEq{}, err
			}
			out.HM = hex.EncodeToString(term)
		default:
			// An output the type does not store.
			return TextEq{}, ErrUnsupportedShape
		}
	}
	if out.C == "" || out.HM == "" {
		return TextEq{}, ErrUnsupportedShape
	}
	return out, nil
}

// Leaf is the sealed leaf inside the value's "c": what the type hands
// back to stack-encrypt to decrypt.
func (t TextEq) Leaf() ([]byte, error) { return leafOfC(t.C) }

// leafOfC reads an EQL "c" as the sealed leaf it encodes.
func leafOfC(c string) ([]byte, error) {
	body, ok := strings.CutPrefix(c, ciphertextPrefix)
	if !ok {
		return nil, errors.New("transcode: the EQL ciphertext is from another producer or version")
	}
	return base64.StdEncoding.DecodeString(body)
}
