// Package record is the data form of a declaration as the engine reads it:
// the plan object the guest's se_encrypt_record, se_decrypt_record and
// se_plan_check parse, and the per-field outputs they return. It is shared by
// the encrypt package, which runs plans, by encrypt/gensupport, which lowers
// a generated declaration into one, and by stashgen, which asks the engine
// to check one.
//
// The spellings here are wire format, fixed by stack-encrypt's
// dynamic::record: the output keys "c", "eq", "match", "ore", "ope",
// "ore_block" and "passthrough", and the type names "bool", "int8", "int16", "int32",
// "int64", "int128", "uint8", "uint16", "uint32", "uint64", "uint128",
// "float32", "float64", "decimal", "date", "timestamp", "string",
// "bytes", "uuid" and "json". A field's context is
// its label — the plan's context segments and the field's identity — nested
// to the left under each scope the caller adds. The caller's bindings come
// after the scopes, in the stored context only.
//
// Passthrough fields do not appear in a Plan. The Go SDK keeps them on the
// host: the FFI codec cannot carry every Go type a program stores beside a
// ciphertext (a time.Time, a driver.Valuer), and nothing the engine does to
// a passthrough value could be observed. The one exception is a context
// field: a string field whose value is the context every other field is
// sealed under (the engine's context_field). It crosses the binding as a
// passthrough of type string, because the engine reads it to seal and to
// open, and the stored record carries it in the clear.
package record

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// Kind is a plan field's declared type: the data form of the Rust chain's
// `::<F>`. A kind decides which terms the field derives, not how the field
// seals. A field of every kind but JSON seals in vitaminc's self-describing
// tagged leaf encoding. A JSON field is a document, stored through the
// target that the field names.
//
// A Rust record derives the same terms. A Rust field of the same kind opens
// the leaf, whether it is a bare type such as u32 or String, or an
// OwnedFrame. To open a sealed null, the Rust field must be an Option.
type Kind string

// The kinds. The names are vitaminc's ValueKind names, frozen.
const (
	Untyped   Kind = ""
	Bool      Kind = "bool"
	Int8      Kind = "int8"
	Int16     Kind = "int16"
	Int32     Kind = "int32"
	Int64     Kind = "int64"
	Int128    Kind = "int128"
	Uint8     Kind = "uint8"
	Uint16    Kind = "uint16"
	Uint32    Kind = "uint32"
	Uint64    Kind = "uint64"
	Uint128   Kind = "uint128"
	Float32   Kind = "float32"
	Float64   Kind = "float64"
	Decimal   Kind = "decimal"
	Date      Kind = "date"
	Timestamp Kind = "timestamp"
	String    Kind = "string"
	Bytes     Kind = "bytes"
	// UUID is a UUID: sixteen bytes under vitaminc's uuid logical type. It
	// takes an equality index, and no order or match index.
	UUID Kind = "uuid"
	// JSON is a JSON document, which crosses the binding as its UTF-8 JSON
	// text in a bytes value and opens back to its text. The engine parses
	// the text by one set of rules (numbers, repeated members, Unicode);
	// a field of this kind names a target that stores a document.
	JSON Kind = "json"
)

// Output is one output of a sealed field, by its wire key.
type Output string

// The outputs. Passthrough is not one a Plan's Fields ask for (see the
// package doc); it is the context field's, which Wire writes itself.
const (
	Ciphertext Output = "c"
	Equality   Output = "eq"
	Match      Output = "match"
	Ore        Output = "ore"
	Ope        Output = "ope"
	OreBlock   Output = "ore_block"
	// JSONIndex is the JSON index, which a target that stores a JSON
	// document carries and answers a document's operators through. No
	// field asks for it as an output.
	JSONIndex   Output = "json"
	Passthrough Output = "passthrough"
)

// EQLKey is the stored key a target field's EQL value rides under: not an
// output a plan asks for (the field names a Target instead), but the key of
// its one node in a sealed record, fixed by stack-encrypt's
// dynamic::record::EQL_KEY.
const EQLKey = "eql"

// IsTerm reports whether the output is an index term.
func (o Output) IsTerm() bool { return o != Ciphertext && o != "" }

// Field is one sealed field of a plan.
type Field struct {
	// Name is the field's name in the declaration: the key of its value in a
	// source and of its outputs in a result.
	Name string
	// Identity is the last segment of the field's label, under the plan's
	// context. It is the name unless a policy pinned another.
	Identity string
	// Kind is the declared type, or Untyped.
	Kind Kind
	// Outputs are the field's outputs: Ciphertext and/or terms, at least one
	// — unless the field names a Target, which has none of its own.
	Outputs []Output
	// Target is the EQL type the field seals into (encrypt_into), such as
	// TextEq, or "". A field has outputs or a target, never both: the EQL
	// type's own plan decides what is sealed and which terms sit beside it,
	// and the engine returns the finished value under EQLKey.
	Target string
	// Null is how the field stores a value that is not there: NotNull for a
	// field every row has, SealedNull or SQLNull for one declared over a
	// pointer.
	Null Null
	// TargetOptions are the options the field gives its Target: those of
	// the index the target carries. A target that stores a JSON document
	// (JsonSearch) takes the JSON index's; nil runs a target under its
	// defaults, and no other target takes any.
	TargetOptions *TargetOptions
	// Match are the options of the field's match index, or nil for the
	// defaults. Only a field whose outputs include Match takes them.
	Match *MatchOptions
}

// MatchOptions are a match index's options, as a plan gives them:
// stack-encrypt's match options, by the same names. An option left nil
// takes stack-encrypt's default. A field with no MatchOptions writes the
// bare "match". A field with them writes the object {"match": {...}}, with
// only the options set.
//
// stack-encrypt checks each option's value when it reads the plan, and its
// refusal names the option: the reasons match_tokenizer, match_downcase,
// match_short_words, match_k and match_m. [MatchOptions.Check] checks only
// what the host alone knows.
type MatchOptions struct {
	// Tokenizer is how text is cut into tokens.
	Tokenizer *Tokenizer
	// Downcase says whether text is lower-cased first.
	Downcase *bool
	// ShortWords says whether each word shorter than one n-gram is also a
	// token.
	ShortWords *bool
	// K is the number of filter bits each token sets.
	K *int
	// M is the size of the filter in bits.
	M *int
}

// Tokenizer is a match index's tokenizer: the standard tokenizer or
// n-grams of a length. The standard tokenizer cuts whole words.
type Tokenizer struct {
	// Standard names the standard tokenizer. Ngram is then 0.
	Standard bool
	// Ngram is the length of each n-gram, when Standard is false.
	Ngram int
}

// Check refuses what only the host can see is wrong: a Tokenizer that
// names both the standard tokenizer and an n-gram length. The wire form
// has room for one. stack-encrypt checks every value.
func (o *MatchOptions) Check() error {
	if t := o.Tokenizer; t != nil && t.Standard && t.Ngram != 0 {
		return fmt.Errorf("match option tokenizer names the standard tokenizer and %d-grams; it takes one", t.Ngram)
	}
	return nil
}

// Clone is a copy of the options that shares no pointer with o, or nil
// for nil.
func (o *MatchOptions) Clone() *MatchOptions {
	if o == nil {
		return nil
	}
	c := &MatchOptions{
		Downcase:   clonePtr(o.Downcase),
		ShortWords: clonePtr(o.ShortWords),
		K:          clonePtr(o.K),
		M:          clonePtr(o.M),
	}
	if o.Tokenizer != nil {
		t := *o.Tokenizer
		c.Tokenizer = &t
	}
	return c
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// wire is the options object as the plan spells it: only the options set,
// in the order stack-encrypt's form lists them.
//
// The bytes can differ from the ones stack-encrypt's own serializer writes
// for the same options. That serializer writes the bare "match" for the
// default options, writes every option, and leaves out short_words when it
// is off. This writes the options given, even one equal to its default.
//
// The difference is safe: stack-encrypt reads both forms as the same
// options, and the terms derive from the options it reads. A plan is sent
// with each call and never stored. One test compares a Go plan with a plan
// Rust wrote (readQueryFixture in package encrypt), and that plan has a
// bare match index.
func (o *MatchOptions) wire() value.Object {
	out := value.Object{}
	if t := o.Tokenizer; t != nil {
		var tokenizer any = "standard"
		if !t.Standard {
			tokenizer = value.Object{{Key: "ngram", Value: int64(t.Ngram)}}
		}
		out = append(out, value.Field{Key: "tokenizer", Value: tokenizer})
	}
	if o.Downcase != nil {
		out = append(out, value.Field{Key: "downcase", Value: *o.Downcase})
	}
	if o.ShortWords != nil {
		out = append(out, value.Field{Key: "short_words", Value: *o.ShortWords})
	}
	if o.K != nil {
		out = append(out, value.Field{Key: "k", Value: int64(*o.K)})
	}
	if o.M != nil {
		out = append(out, value.Field{Key: "m", Value: int64(*o.M)})
	}
	return out
}

// TargetOptions are a target's options, as a plan gives them: the JSON
// index's, the only index that takes any. A field left nil takes the
// index's default. The engine checks them when the plan is built.
type TargetOptions struct {
	// SealedRoot says whether the document's root is sealed: its entry
	// holds the whole document, and no token enumerates its top-level
	// members. nil is the default, sealed.
	SealedRoot *bool
	// Ordered are the JSONPath paths ($.age, $.visits[*].at) whose number
	// and string leaves carry an ordering term, so they answer the
	// orderings. None by default.
	Ordered []string
}

// ElementArray is an array of a document whose elements have ordered
// members: the path through the array's elements ($.contacts[*]), and each
// ordered path beneath it as a member of one element (relationship,
// address.city). The element predicate (element_match) tests these members
// of one element together.
type ElementArray struct {
	Path    string
	Members []string
}

// ElementArrays groups the ordered paths by the array each one's last
// wildcard names: $.contacts[*].relationship and
// $.contacts[*].address.city give the array $.contacts[*] with the members
// relationship and address.city. A path with no wildcard, one that ends
// at its wildcard, or one whose member crosses another array has no
// element member. Only paths a stash tag spells are read ($, then .key,
// [n] and [*] steps): a path with a quoted key has none. Arrays and
// members are in the order the paths are given.
func (o *TargetOptions) ElementArrays() []ElementArray {
	if o == nil {
		return nil
	}
	var arrays []ElementArray
	index := map[string]int{}
	for _, path := range o.Ordered {
		if strings.ContainsAny(path, `"'`) {
			continue
		}
		at := strings.LastIndex(path, "[*]")
		if at < 0 {
			continue
		}
		base, rest := path[:at+len("[*]")], path[at+len("[*]"):]
		member, ok := strings.CutPrefix(rest, ".")
		if !ok || member == "" || strings.Contains(member, "[") {
			continue
		}
		i, seen := index[base]
		if !seen {
			i = len(arrays)
			index[base] = i
			arrays = append(arrays, ElementArray{Path: base})
		}
		arrays[i].Members = append(arrays[i].Members, member)
	}
	return arrays
}

// wire is the options object as the plan spells it: only the options set.
func (o *TargetOptions) wire() value.Object {
	out := value.Object{}
	if o.SealedRoot != nil {
		out = append(out, value.Field{Key: "sealed_root", Value: *o.SealedRoot})
	}
	if o.Ordered != nil {
		paths := make([]any, len(o.Ordered))
		for i, p := range o.Ordered {
			paths[i] = p
		}
		out = append(out, value.Field{Key: "ordered", Value: paths})
	}
	return out
}

// Null is how a field stores a value that is not there: the plan's "null".
// The spellings are wire format, stack-encrypt's dynamic::NullMode.
type Null string

const (
	// NotNull is a field every row has. A typed field refuses a nil.
	NotNull Null = ""
	// SealedNull seals a nil like a value, as a typed null as long as one of
	// the field's kind, so the stored record does not show which rows are
	// absent; it opens as nil. Beside an equality index it stores the term
	// every nil shares. The engine takes it on a field whose only index is
	// equality, of a kind of fixed width.
	SealedNull Null = "sealed"
	// SQLNull stores nothing for a nil: the field is left out of the record,
	// a source may leave it out, and a stored record without it opens it as
	// nil. Its columns hold SQL NULL, which shows that the value is absent.
	SQLNull Null = "sql"
)

// IsTarget reports whether the field names an EQL type.
func (f Field) IsTarget() bool { return f.Target != "" }

// HasCiphertext reports whether the field's stored node is opened on
// decrypt: a ciphertext output, or an EQL value.
func (f Field) HasCiphertext() bool {
	if f.IsTarget() {
		return true
	}
	for _, o := range f.Outputs {
		if o == Ciphertext {
			return true
		}
	}
	return false
}

// Plan is a declaration as the engine reads it: one context, any scopes and
// bindings, and the sealed fields.
type Plan struct {
	// Context is the label every field's label extends: at least one plain
	// segment. The guest requires a field's label to have two or more
	// segments, which the identity supplies. Empty when ContextField is set.
	Context []string
	// ContextField is the name of the record's field whose value is the
	// context, when the declaration takes its context from a field rather
	// than from Context: the engine's context_field. The field is a string,
	// crosses the binding as a passthrough, and is not in Fields. Each
	// field's label is then its identity alone, under that value.
	ContextField string
	// Extension is the caller's scopes, nested to the left of every field's
	// label, in order: a tenant, a region. In the query context and the
	// stored context.
	Extension []any
	// Bind is the caller's bindings, in order, after the scopes: a row ID.
	// In the stored context of every field, and in no query context, so a
	// query takes none.
	Bind []any
	// Fields are the sealed fields, in declared order.
	Fields []Field
}

// ParseContext splits a `context=` value on '/' and checks each segment is
// plain: what a label is, so the ZeroKMS descriptor renders it verbatim.
func ParseContext(s string) ([]string, error) {
	if s == "" {
		return nil, errors.New("the context is empty")
	}
	segments := strings.Split(s, "/")
	for i, seg := range segments {
		if err := CheckSegment(seg); err != nil {
			return nil, fmt.Errorf("context %q: segment %d %v", s, i, err)
		}
	}
	return segments, nil
}

// CheckSegment is the one rule for a plain label segment, the same as
// stack-encrypt's Label::check_segment: non-empty, no control or invisible
// format character, none of '/', '(' and ')', and not beginning like another
// descriptor form ("b64:", a digit or '-'). The shared fixture
// packages/stack-encrypt/tests/fixtures/label_segments.json holds the two
// implementations together.
func CheckSegment(s string) error {
	if s == "" {
		return errors.New("is empty")
	}
	if strings.HasPrefix(s, "b64:") || s[0] == '-' || (s[0] >= '0' && s[0] <= '9') {
		return errors.New("begins like another descriptor form (b64:, a digit or -)")
	}
	for _, r := range s {
		if r == '/' {
			return errors.New("contains '/', the separator")
		}
		if unicode.IsControl(r) || r == '(' || r == ')' {
			return fmt.Errorf("contains %q, which the descriptor reserves", r)
		}
		if strings.ContainsRune(invisible, r) {
			return fmt.Errorf("contains %q, an invisible format character", r)
		}
	}
	return nil
}

// invisible is the format characters with no glyph of their own: the soft
// hyphen, the Arabic letter mark, the Mongolian vowel separator, the
// zero-width characters, the bidirectional embeddings, overrides and
// isolates, and the byte-order mark. unicode.IsControl covers only Cc;
// these are Cf. A name containing one prints like another name in the
// ZeroKMS log, so they are refused beside the control characters. The same
// list as Rust's Label::INVISIBLE.
const invisible = "\u00ad\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff"

// CheckPart refuses a scope part that is not a string, a byte
// slice or an integer the codec carries.
func CheckPart(part any) error {
	switch part.(type) {
	case string, []byte, int32, int64, uint32, uint64, int:
		return nil
	default:
		return fmt.Errorf("%T is not a context part (string, []byte or integer)", part)
	}
}

// CheckBinding refuses a binding part [CheckPart] refuses, and an empty
// one: an empty string or byte slice. A binding ties a row to a context of
// its own, and a row ID that has not been assigned yet would bind every
// such row to one context, with no error to say so. The engine refuses it
// as well (empty_binding); saying it here names the call.
func CheckBinding(part any) error {
	if err := CheckPart(part); err != nil {
		return err
	}
	switch v := part.(type) {
	case string:
		if v == "" {
			return errors.New("a binding is empty")
		}
	case []byte:
		if len(v) == 0 {
			return errors.New("a binding is empty")
		}
	}
	return nil
}

// Reserved are the plan-level keys of the wire form, which no field may be
// named: "context_field" names the field the plan takes its context from,
// and "bind" lists the caller's bindings.
var Reserved = []string{"context_field", "bind"}

// Validate checks what the host can check before the engine sees the plan:
// a context, plain segments, at least one field, names and identities once,
// outputs once and at least one, known kinds, a kind on every indexed field,
// and scope and binding parts the codec carries. The engine's own rules — which index a kind admits, what the
// builder refuses — are the engine's, asked through se_plan_check.
func (p *Plan) Validate() error {
	switch {
	case p.ContextField != "" && len(p.Context) > 0:
		return errors.New("record: the plan has a context and a context field; it takes one")
	case p.ContextField != "":
		// The field's name is its label segment on the wire, so it has to
		// be a plain one.
		if err := CheckSegment(p.ContextField); err != nil {
			return fmt.Errorf("record: context field %q %v", p.ContextField, err)
		}
	case len(p.Context) == 0:
		return errors.New("record: the plan has no context")
	}
	for i, seg := range p.Context {
		if err := CheckSegment(seg); err != nil {
			return fmt.Errorf("record: context segment %d %v", i, err)
		}
	}
	for _, part := range p.Extension {
		if err := CheckPart(part); err != nil {
			return fmt.Errorf("record: context extension: %v", err)
		}
	}
	for _, part := range p.Bind {
		if err := CheckBinding(part); err != nil {
			return fmt.Errorf("record: context binding: %v", err)
		}
	}
	if len(p.Fields) == 0 {
		return errors.New("record: the plan has no sealed field")
	}
	names, identities := map[string]bool{}, map[string]bool{}
	if p.ContextField != "" {
		names[p.ContextField], identities[p.ContextField] = true, true
	}
	for _, f := range p.Fields {
		if f.Name == "" {
			return errors.New("record: a field has no name")
		}
		if names[f.Name] {
			return fmt.Errorf("record: field %q is declared twice", f.Name)
		}
		for _, reserved := range Reserved {
			if f.Name == reserved {
				return fmt.Errorf("record: field %q: the name is reserved for the plan's %q key", f.Name, reserved)
			}
		}
		names[f.Name] = true
		identity := f.identity()
		if err := CheckSegment(identity); err != nil {
			return fmt.Errorf("record: field %q: identity %q %v", f.Name, identity, err)
		}
		if identities[identity] {
			return fmt.Errorf("record: field %q: identity %q is used twice", f.Name, identity)
		}
		identities[identity] = true
		if !f.Kind.Known() {
			return fmt.Errorf("record: field %q: unknown kind %q", f.Name, f.Kind)
		}
		switch f.Null {
		case NotNull, SealedNull, SQLNull:
		default:
			return fmt.Errorf("record: field %q: unknown null %q", f.Name, f.Null)
		}
		if f.TargetOptions != nil && !f.IsTarget() {
			return fmt.Errorf("record: field %q has target options and no target", f.Name)
		}
		if f.Match != nil {
			if !slices.Contains(f.Outputs, Match) {
				return fmt.Errorf("record: field %q has match options and no match index", f.Name)
			}
			if err := f.Match.Check(); err != nil {
				return fmt.Errorf("record: field %q: %v", f.Name, err)
			}
		}
		// A JSON document is stored only through a target that stores one
		// (JsonSearch); the engine refuses a json field with no target
		// (json_needs_target), and saying it here names the field first.
		if f.Kind == JSON && !f.IsTarget() {
			return fmt.Errorf("record: field %q is a JSON document and names no target; a document is stored through an EQL type that stores one, such as JsonSearch", f.Name)
		}
		if f.IsTarget() {
			if len(f.Outputs) != 0 {
				return fmt.Errorf("record: field %q names the EQL type %s and outputs; a field has one or the other", f.Name, f.Target)
			}
			// An EQL value stores a table and a column: the context is the
			// table, the identity the column. The engine refuses any other
			// context when the plan is built; saying it here names the
			// field before the guest is asked.
			//
			// The plan's scopes (Extension) and bindings (Bind) come after
			// the column, as they do for a field with outputs. The EQL
			// value does not store them, so whoever reads it supplies them
			// again.
			if len(p.Context) != 1 {
				return fmt.Errorf("record: field %q names the EQL type %s, and an EQL column is a table and a column: the context %q has %d segments, not one", f.Name, f.Target, strings.Join(p.Context, "/"), len(p.Context))
			}
			continue
		}
		if len(f.Outputs) == 0 {
			return fmt.Errorf("record: field %q has no output", f.Name)
		}
		seen := map[Output]bool{}
		for _, o := range f.Outputs {
			switch o {
			case Ciphertext, Equality, Match, Ore, Ope, OreBlock:
			default:
				return fmt.Errorf("record: field %q: unknown output %q", f.Name, o)
			}
			if seen[o] {
				return fmt.Errorf("record: field %q: output %q is asked for twice", f.Name, o)
			}
			seen[o] = true
			// The engine refuses this too; it is named here, with the field,
			// so a declaration is corrected where it was written.
			if o.IsTerm() && f.Kind == Untyped {
				return fmt.Errorf("record: field %q: an indexed field declares its type, so every value's %s term derives from one kind; declare the field's kind", f.Name, o)
			}
		}
	}
	return nil
}

// Known reports whether k is a kind that the engine names; Untyped is one.
func (k Kind) Known() bool {
	switch k {
	case Untyped, Bool, Int8, Int16, Int32, Int64, Int128, Uint8, Uint16, Uint32, Uint64, Uint128,
		Float32, Float64, Decimal, Date, Timestamp, String, Bytes, UUID, JSON:
		return true
	}
	return false
}

func (f Field) identity() string {
	if f.Identity != "" {
		return f.Identity
	}
	return f.Name
}

// Field returns the field named, or nil.
func (p *Plan) Field(name string) *Field {
	for i := range p.Fields {
		if p.Fields[i].Name == name {
			return &p.Fields[i]
		}
	}
	return nil
}

// Wire renders the plan as the guest parses it: per field, its context
// (the label, extended), its outputs or its target, and its type; with a
// context field, the plan-level "context_field" key and that field's own
// entry, a passthrough of type string. Validate first.
func (p *Plan) Wire() value.Object {
	out := make(value.Object, 0, len(p.Fields)+3)
	if len(p.Bind) != 0 {
		parts := make([]any, len(p.Bind))
		for i, part := range p.Bind {
			parts[i] = ownPart(part)
		}
		out = append(out, value.Field{Key: "bind", Value: parts})
	}
	if p.ContextField != "" {
		out = append(out,
			value.Field{Key: "context_field", Value: p.ContextField},
			value.Field{Key: p.ContextField, Value: value.Object{
				{Key: "context", Value: p.FieldContext(Field{Name: p.ContextField})},
				{Key: "outputs", Value: []any{string(Passthrough)}},
				{Key: "type", Value: string(String)},
			}},
		)
	}
	for _, f := range p.Fields {
		spec := value.Object{{Key: "context", Value: p.FieldContext(f)}}
		switch {
		case f.IsTarget() && f.TargetOptions != nil:
			spec = append(spec, value.Field{Key: "target", Value: value.Object{
				{Key: "name", Value: f.Target},
				{Key: "options", Value: f.TargetOptions.wire()},
			}})
		case f.IsTarget():
			spec = append(spec, value.Field{Key: "target", Value: f.Target})
		default:
			outputs := make([]any, len(f.Outputs))
			for i, o := range f.Outputs {
				if o == Match && f.Match != nil {
					outputs[i] = value.Object{{Key: string(Match), Value: f.Match.wire()}}
					continue
				}
				outputs[i] = string(o)
			}
			spec = append(spec, value.Field{Key: "outputs", Value: outputs})
		}
		if f.Kind != Untyped {
			spec = append(spec, value.Field{Key: "type", Value: string(f.Kind)})
		}
		if f.Null != NotNull {
			spec = append(spec, value.Field{Key: "null", Value: string(f.Null)})
		}
		out = append(out, value.Field{Key: f.Name, Value: spec})
	}
	return out
}

// FieldContext is one field's context as the guest reads it: the label as a
// flat list of its segments, then each scope nested to the left —
// [[["users", "age"], 7], "eu"] — exactly the shape se_term takes for a
// probe of that field. Under a context field the label is the identity
// alone: [["age"], 7].
func (p *Plan) FieldContext(f Field) any {
	label := make([]any, 0, len(p.Context)+1)
	for _, s := range p.Context {
		label = append(label, s)
	}
	label = append(label, f.identity())
	var node any = label
	for _, part := range p.Extension {
		node = []any{node, ownPart(part)}
	}
	return node
}

// ownPart copies a byte-slice part so a caller's buffer reused later does
// not change a context already built.
func ownPart(part any) any {
	if b, ok := part.([]byte); ok {
		out := make([]byte, len(b))
		copy(out, b)
		return out
	}
	return part
}

// Descriptor renders a field's label as ZeroKMS logs it, for messages.
// Under a context field the context is the record's, so the descriptor
// names the field in its place: "<tenant>/age".
func (p *Plan) Descriptor(f Field) string {
	if p.ContextField != "" {
		return "<" + p.ContextField + ">/" + f.identity()
	}
	return strings.Join(append(append([]string{}, p.Context...), f.identity()), "/")
}

// Source is one record's plaintext for the engine: each sealed field's value
// by name, and the context field's string when the plan has one.
// Passthrough and omitted fields are not in it, nor need a SQLNull field
// that is nil be.
type Source = map[string]any

// Outputs is what the engine produced for one sealed field, or what it
// stored for the context field.
type Outputs struct {
	// Ciphertext is the frozen leaf bytes, or nil for an index-only field
	// or a target field.
	Ciphertext []byte
	// Terms are the index terms by output, each its frozen bytes.
	Terms map[Output][]byte
	// EQL is the EQL value's JSON bytes for a field that names a Target.
	EQL []byte
	// Context is the context field's value as the record stores it, in the
	// clear, and nothing for any other field.
	Context string
}

// Sealed is one record as stored: each sealed field's outputs by name, and
// the context field's under its name when the plan has one. A SQLNull field
// that was nil has no entry.
type Sealed = map[string]Outputs

// Target is one EQL type as se_targets lists it. The entry's keys are wire
// format, written by eql-bindings' serialiser and read by [ParseTargets]:
// name, family, suffix, plaintext (a ValueKind name, or null), sql_domain,
// indexes (eq | match | ore | ope | ore_block | json), query (or null), query_sql_domain
// (or null), producible, reason (or null), and operators, which the engine
// adds: the operators it answers for the type, each an object of operator,
// fidelity (exact | probabilistic), arity (one | pair) and index.
type Target struct {
	// Name is the Go type name, and the value of encrypt_into: TextEq.
	Name string
	// Family and Suffix are the two halves of the name: Text, Eq.
	Family string
	Suffix string
	// Plaintext is the kind the type seals, or Untyped when the entry says
	// null.
	Plaintext Kind
	// SQLDomain is the Postgres domain of the stored value.
	SQLDomain string
	// Indexes are the terms the type carries.
	Indexes []Output
	// Query is the Go type name of the query value, or "" for none.
	Query string
	// QuerySQLDomain is the Postgres domain of the query value, or "".
	QuerySQLDomain string
	// Producible says whether this build of the engine produces the type;
	// Reason says why not when it does not.
	Producible bool
	Reason     string
	// Operators are the operators the engine answers for a field that names
	// the type, in the engine's order; none for a type it does not produce.
	Operators []Operator
}

// Fidelity says how far the server's answer to an operator can be trusted:
// [Exact], or [Probabilistic], whose rows a caller verifies after decrypt.
type Fidelity string

// The fidelities an operator has.
const (
	// Exact is an answer the server gives whole: nothing to verify.
	Exact Fidelity = "exact"
	// Probabilistic is an answer that can hold false positives and no false
	// negatives: each decrypted row is verified, and the fetch is sized for
	// the false positives.
	Probabilistic Fidelity = "probabilistic"
)

// The operators of a JSON document field that derive a node's selector or
// token. The spellings are wire format: stack-encrypt's dynamic::Op.
//
// The first three prepare a read. A read's operand derives under a cipher's
// scopes alone. se_json_open takes the operator's name as the "operation"
// of the read it opens. JSONChildCount derives the same token as
// JSONChildren, but for a query. A query opens nothing.
const (
	JSONSelector   = "selector"
	JSONSubtree    = "subtree"
	JSONChildren   = "children"
	JSONChildCount = "child_count"
)

// IsJSONRead reports whether operator prepares a read of a JSON document:
// [JSONSelector], [JSONSubtree] or [JSONChildren].
func IsJSONRead(operator string) bool {
	switch operator {
	case JSONSelector, JSONSubtree, JSONChildren:
		return true
	}
	return false
}

// Operator is one operator the engine answers for a field: for an EQL type,
// as se_targets lists it, and for any field of a plan, as se_operators
// lists it.
type Operator struct {
	// Name is the operator's name, as a query names it: eq, lt, lte, gt,
	// gte, between or matches; for a field that stores a JSON document,
	// contains, contained_by, eq_at, lt_at, lte_at, gt_at, gte_at,
	// between_at, selector, subtree, children, child_count, element_match
	// or match.
	Name string
	// Fidelity is how far the server's answer can be trusted.
	Fidelity Fidelity
	// Pair says the operator takes two values, low then high, as between
	// does, where every other takes one.
	Pair bool
	// Index is the index that answers it: the field's, or its EQL type's.
	Index Output
	// Input is the shape of the operator's input, as the engine names it:
	// value (one value of the field's kind), pair (two, low then high),
	// json, path_json, path_pair, path, path_bound, path_predicates or
	// predicate (objects of named inputs, for a document's operators).
	Input string
}
