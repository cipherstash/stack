package transcode

import "encoding/hex"

// A query value is not built from a ciphertext tree. stack-encrypt answers
// a query with one term's bytes, so these are plain functions, with no
// visitor.

// TextEqQuery is the EQL v4 value that finds a TextEq by equality.
type TextEqQuery struct {
	V  int        `json:"v"`
	I  Identifier `json:"i"`
	HM string     `json:"hm"`
}

// TextEqQueryOf builds the query value for a column from an equality term.
func TextEqQueryOf(table, column string, term []byte) TextEqQuery {
	return TextEqQuery{V: eqlVersion, I: Identifier{T: table, C: column}, HM: hex.EncodeToString(term)}
}

// TextMatchQuery is the EQL v4 value that finds a TextMatch by its text.
type TextMatchQuery struct {
	V  int        `json:"v"`
	I  Identifier `json:"i"`
	BF []int16    `json:"bf"`
}

// TextMatchQueryOf builds the query value for a column from a match term.
// The term must be derived under EQL's match options, as the stored
// filter was.
func TextMatchQueryOf(table, column string, term []byte) (TextMatchQuery, error) {
	filter, err := filterOf(term)
	if err != nil {
		return TextMatchQuery{}, err
	}
	return TextMatchQuery{V: eqlVersion, I: Identifier{T: table, C: column}, BF: filter}, nil
}
