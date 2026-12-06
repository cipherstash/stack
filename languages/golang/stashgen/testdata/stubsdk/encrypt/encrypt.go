// Package encrypt is a TEST STUB of the Stack Encrypt Go SDK, signatures
// only. The generator's tests compile generated code against it, so a change
// that emits uncompilable Go fails here. Every symbol it declares is one the
// generated code names; the SDK must declare each with these shapes.
//
// It is not the SDK, and nothing outside stashgen's tests imports it.
package encrypt

import (
	"context"
	"encoding/json"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// Cipher is a keyset with any extension of the context.
type Cipher struct{ _ struct{} }

// Client decrypts under the keyset that sealed each value.
type Client struct{ _ struct{} }

// Decrypter is what Decrypt takes: a *Client or a *Cipher. The real
// interface's method takes the module's internal record types; the stub's
// is a placeholder, and the agreement test compares interfaces by presence.
type Decrypter interface{ decrypter() }

func (*Cipher) decrypter() {}
func (*Client) decrypter() {}

// Ciphertext is a sealed value in separate columns.
type Ciphertext []byte

// The term types, one for each index.
type (
	EqualityTerm []byte
	MatchTerm    []byte
	OreTerm      []byte
	OpeTerm      []byte
	JSONTerm     []byte
)

// Range is a between query on an order index: two terms.
type Range[T OreTerm | OpeTerm] struct {
	Low  T
	High T
}

// MatchQuery is a matches query on a match index.
type MatchQuery[T ~string] struct{ _ T }

// EQLMatchQuery is a matches query on an EQL type with a match index.
type EQLMatchQuery[Q ~[]byte, T ~string] struct {
	_ Q
	_ T
}

// Index is one index on a field, as generated code names it in a declaration.
// The SDK's Index also has a MatchOptions method. Generated code does not
// call it, so the stub leaves it out.
type Index interface {
	Output() string
	String() string
}

type namedIndex string

func (n namedIndex) Output() string { return string(n) }
func (n namedIndex) String() string { return string(n) }

// The indexes. Equality, Ore and Ope take no options; Match and JSON do.
var (
	Equality Index = namedIndex("equality")
	Ore      Index = namedIndex("ore")
	Ope      Index = namedIndex("ope")
)

// MatchOption is an option of the match index. The SDK defines the options
// (MatchNgram, MatchK and the rest). stashgen writes no index options, so
// generated code names none of them. The stub declares only the type.
type MatchOption interface{ matchOption() }

// Match is the match index with its options.
func Match(...MatchOption) Index { return namedIndex("match") }

// JSONOption is an option of the json index.
type JSONOption interface{ jsonOption() }

// JSON is the json index with its options.
func JSON(...JSONOption) Index { return namedIndex("json") }

// KeysetName names a keyset.
type KeysetName string

// Keyset returns the cipher for a keyset.
func (*Client) Keyset(KeysetName) *Cipher { return nil }

// Extend returns a cipher that appends to every field's context.
func (c *Cipher) Extend(string) *Cipher { return c }

// NewClient opens a client.
func NewClient(context.Context, ...ClientOption) (*Client, error) { return nil, nil }

// ClientOption configures a client.
type ClientOption func(*clientOptions)

type clientOptions struct{}

// Close closes the client.
func (*Client) Close() error { return nil }

// The value types that a field can have, in addition to Go's own types. As
// in the SDK, each is declared in package value, and named here by an alias.
// The generator recognises them by their names in either package.
type (
	Date    = value.Date
	Int128  = value.Int128
	Uint128 = value.Uint128
	Decimal = value.Decimal
)

// JSONSelector is the selector `col -> $1::text` binds.
type JSONSelector string

// JSONToken is one node's token.
type JSONToken string

// JSONTokens are a subtree read's tokens.
type JSONTokens []string

// JSONValue is one value a read reached, or none.
type JSONValue struct {
	Found bool
	JSON  []byte
}

// DecodeJSON reads JSON text a read opened into a value of type T.
func DecodeJSON[T any](json.RawMessage) (T, error) { var z T; return z, nil }

// JSONReadOptions are a subtree read's options.
type JSONReadOptions struct{ WildcardBound uint32 }

// JSONRange is both bounds of a between at a path.
type JSONRange[Q ~[]byte] struct{ Low, High Q }

// Path is one ordered member of an array's elements: E is the array, T
// the member's Go type.
type Path[E, T any] struct{ _ *E }

// NewPath is the Path of member below array.
func NewPath[E, T any](array, member string) Path[E, T] { return Path[E, T]{} }

// AtPath is the comparisons of the member at p.
func AtPath[E, T any](p Path[E, T]) MemberTest[E, T] { return MemberTest[E, T]{} }

// MemberTest makes the predicates on one member of an array's elements.
type MemberTest[E, T any] struct{ _ *T }

func (m MemberTest[E, T]) Eq(v T) ElementPredicate[E]           { return ElementPredicate[E]{} }
func (m MemberTest[E, T]) Lt(v T) ElementPredicate[E]           { return ElementPredicate[E]{} }
func (m MemberTest[E, T]) Lte(v T) ElementPredicate[E]          { return ElementPredicate[E]{} }
func (m MemberTest[E, T]) Gt(v T) ElementPredicate[E]           { return ElementPredicate[E]{} }
func (m MemberTest[E, T]) Gte(v T) ElementPredicate[E]          { return ElementPredicate[E]{} }
func (m MemberTest[E, T]) Between(lo, hi T) ElementPredicate[E] { return ElementPredicate[E]{} }

// ElementPredicate is one test on a member of the elements of the array E.
type ElementPredicate[E any] struct{ _ *E }

// JSONSelection is a prepared `->` on a JSONSearch field.
type JSONSelection[E ~[]byte] struct{ _ E }

func (JSONSelection[E]) Selector() JSONSelector                          { return "" }
func (JSONSelection[E]) Open(context.Context, []*E) ([]JSONValue, error) { return nil, nil }

// JSONChildren is a prepared json_tree_children on a JSONSearch field.
type JSONChildren[E ~[]byte] struct{ _ E }

func (JSONChildren[E]) Token() JSONToken                                    { return "" }
func (JSONChildren[E]) Open(context.Context, []E) ([]JSONChildValue, error) { return nil, nil }

// JSONChildValue is one child a JSONChildren read opened.
type JSONChildValue struct{ JSON json.RawMessage }

// JSONRead is a prepared subtree read on a JSONSearch field.
type JSONRead[E ~[]byte] struct{ _ E }

func (JSONRead[E]) Tokens() JSONTokens                              { return nil }
func (JSONRead[E]) OpenOne(context.Context, []E) (JSONValue, error) { return JSONValue{}, nil }
