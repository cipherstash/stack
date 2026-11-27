package gensupport

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// For contributors: Kind is the data form of the Rust chain's `::<F>`. A
// field of every kind but JSON seals as vitaminc's tagged leaf. A Rust
// field of the same kind opens that leaf, whether it is a bare type such as
// u32 or String, or an OwnedFrame. To open a sealed null, the Rust field
// must be an Option.

// Kind is a field's wire type, chosen by stashgen from the field's Go type.
// A kind decides the terms a field derives.
//
// A field of the JSON kind is a JSON document. Such a field names an EQL
// type that stores one (encrypt_into=Json or encrypt_into=JsonSearch). Every
// other sealed field has a scalar kind, because stashgen refuses a struct,
// slice, or map outside an opaque struct or a JSON field. An opaque struct
// seals as Bytes. Untyped names a field with no declared type; generated
// code never writes it, and the engine refuses a plan whose indexed field
// has no type.
type Kind string

// The kinds. Each Go integer type has the kind of its own width: int8 is
// Int8, int16 Int16, int32 Int32, int and int64 Int64, uint8 Uint8, uint16
// Uint16, uint32 Uint32, uint and uint64 Uint64, and encrypt.Int128 and
// encrypt.Uint128 the 128-bit kinds. time.Time is Timestamp, encrypt.Date
// Date and encrypt.Decimal Decimal. []byte is Bytes. A type defined over a
// basic type has its underlying kind. A field stored as an EQL type takes
// the type's kind instead, when every value of its Go type fits it (an int16
// into Integer's int32), and its value is converted to that kind before it
// crosses.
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
	// UUID is the kind of a UUID field: sixteen bytes. The value of the
	// field is an encrypt.UUID. The field also accepts a value of any type
	// whose underlying type is [16]byte, such as github.com/google/uuid.UUID.
	// Such a value is converted to an encrypt.UUID.
	UUID Kind = "uuid"
	// JSON is a field stored as a JSON document (the EQL types JSONSearch
	// and JSON): it crosses as its JSON text, which the engine parses. A json.RawMessage is that
	// text; a field of another Go type is marshalled with encoding/json
	// ([Field.Encrypt]) and opened with [GetDocument].
	JSON Kind = "json"
)

// For contributors: an opaque struct crosses to the engine as one storage
// blob, in version 1 of the storage profile, because the engine seals a
// composite value as a tree of leaves and an opaque struct must be one
// column.

// OpaqueField is the name of the one field of an opaque declaration. That
// field is the whole struct, sealed as one value under <context>/value and
// stored in one column. A struct, map, or slice can be stored as one column
// in one other way. That way is a field that names an EQL type for a JSON
// document.
//
// A value that an earlier release sealed is a JSON document. [Opaque] still
// reads such a value.
const OpaqueField = "value"

type verb uint8

const (
	verbPassthrough verb = iota + 1
	verbOmit
	verbEncrypt
	verbEncryptIndex
	verbIndex
	verbEncryptInto
	verbContextField
)

type field struct {
	name     string
	identity string
	kind     Kind
	verb     verb
	indexes  []encrypt.Index
	eqlType  string
	null     NullMode
	options  *TargetOptions
}

// TargetOptions are the options an EncryptInto field gives its EQL type:
// for JsonSearch, the JSON index's. The engine checks them when the
// declaration is first used (stashgen asked it when the file was written).
type TargetOptions struct {
	// SealedRoot says whether the document's root is sealed; nil is the
	// default, sealed.
	SealedRoot *bool
	// Ordered are the JSONPath paths whose number and string leaves carry
	// an ordering term.
	Ordered []string
}

// NullMode is how a sealed field declared over a pointer (*T) stores nil:
// stashgen's `null=` tag. A field with none is never nil.
type NullMode string

const (
	// NullSealed seals nil like a value, as a null as long as a value of
	// the field's kind, so the stored record does not show which rows are
	// absent. Decrypt gives nil. An equality index stores the term every nil
	// shares, which [Field.NullTerm] queries; the field has no other index,
	// and its kind has a fixed width.
	NullSealed NullMode = "sealed"
	// NullSQL stores nothing for nil: the field's columns hold SQL NULL,
	// which shows that the value is absent. Decrypt gives nil.
	NullSQL NullMode = "sql"
)

// Declaration is a generated struct's declaration as data: its context and,
// for each field, what happens to it. Only generated code builds one, from
// the struct's stash tags, and only generated code reads it. A mistake in a
// declaration is found by stashgen; this type still refuses one, since no
// function in this package panics, and the error comes back from the first
// call through the codec.
type Declaration struct {
	context      []string
	contextField string
	opaque       bool
	fields       []field
	err          error
}

// Declare starts a declaration with the struct's context: the `context=`
// tag, segments separated by '/'.
func Declare(context string) Declaration {
	segments, err := record.ParseContext(context)
	if err != nil {
		return Declaration{err: fmt.Errorf("gensupport: %v", err)}
	}
	return Declaration{context: segments}
}

// DeclareOpaque declares a struct sealed as one value: one field,
// [OpaqueField], encrypted as bytes.
func DeclareOpaque(context string) Declaration {
	d := Declare(context)
	d.opaque = true
	return d.add(field{name: OpaqueField, kind: Bytes, verb: verbEncrypt})
}

// DeclareContextField starts a declaration whose context is the named
// field of each value, a string such as "tenants/acme": the `context_field`
// tag, the engine's context_field. Every other field is sealed under that
// value, and the field is stored as it is, in the clear and unauthenticated
// like a passthrough, so a row names its own context. The field's name is
// a label segment on the wire, so it must be a plain one.
func DeclareContextField(name string) Declaration {
	if err := record.CheckSegment(name); err != nil {
		return Declaration{err: fmt.Errorf("gensupport: context field %q %v", name, err)}
	}
	d := Declaration{contextField: name}
	return d.add(field{name: name, kind: String, verb: verbContextField})
}

// Passthrough stores the field as it is. It stays on the host: see the
// record package.
func (d Declaration) Passthrough(name string) Declaration {
	return d.add(field{name: name, verb: verbPassthrough})
}

// Encrypt seals the field with no index.
func (d Declaration) Encrypt(name string, kind Kind) Declaration {
	return d.add(field{name: name, kind: kind, verb: verbEncrypt})
}

// EncryptIndex seals the field and derives each index beside it.
func (d Declaration) EncryptIndex(name string, kind Kind, indexes ...encrypt.Index) Declaration {
	return d.add(field{name: name, kind: kind, verb: verbEncryptIndex, indexes: indexes})
}

// Index derives the indexes alone, with no ciphertext.
func (d Declaration) Index(name string, kind Kind, indexes ...encrypt.Index) Declaration {
	return d.add(field{name: name, kind: kind, verb: verbIndex, indexes: indexes})
}

// EncryptInto seals the field into one EQL value of the named type, such as
// TextEq: the type's own plan decides what is sealed and which terms sit
// beside it, and the stored field holds the value as it is.
func (d Declaration) EncryptInto(name string, kind Kind, eqlType string) Declaration {
	return d.add(field{name: name, kind: kind, verb: verbEncryptInto, eqlType: eqlType})
}

// Options gives the named EncryptInto field's EQL type its options: the
// `encrypt_into=JsonSearch(ordered=...)` tag.
func (d Declaration) Options(name string, options TargetOptions) Declaration {
	if d.err != nil {
		return d
	}
	for i := range d.fields {
		if d.fields[i].name != name {
			continue
		}
		if d.fields[i].verb != verbEncryptInto {
			d.err = fmt.Errorf("gensupport: Options(%q): only an EncryptInto field's EQL type takes options", name)
			return d
		}
		d.fields = slices.Clone(d.fields)
		d.fields[i].options = &options
		return d
	}
	d.err = fmt.Errorf("gensupport: Options(%q): no such field", name)
	return d
}

// Null says how the named field, declared over a pointer, stores nil. The
// engine decides whether the field can, when the declaration is first used:
// a sealed null needs a field whose only index is equality, of a kind of
// fixed width.
func (d Declaration) Null(name string, mode NullMode) Declaration {
	if d.err != nil {
		return d
	}
	if mode != NullSealed && mode != NullSQL {
		d.err = fmt.Errorf("gensupport: Null(%q): unknown mode %q", name, mode)
		return d
	}
	for i := range d.fields {
		if d.fields[i].name != name {
			continue
		}
		if !d.fields[i].sealed() {
			d.err = fmt.Errorf("gensupport: Null(%q): only a sealed field stores nil", name)
			return d
		}
		// A copy, so the receiver's fields are not changed under it.
		d.fields = slices.Clone(d.fields)
		d.fields[i].null = mode
		return d
	}
	d.err = fmt.Errorf("gensupport: Null(%q): no such field", name)
	return d
}

// Omit leaves the field out: it does not cross the binding and is not
// stored. The declaration lists it so a reader sees the choice.
func (d Declaration) Omit(name string) Declaration {
	return d.add(field{name: name, verb: verbOmit})
}

// Identity gives the named field a context part other than its name: a
// column that was renamed keeps the identity it was first written under,
// so data written before the change still decrypts.
func (d Declaration) Identity(name, identity string) Declaration {
	if d.err != nil {
		return d
	}
	for i := range d.fields {
		if d.fields[i].name == name {
			// A copy, so the receiver's fields are not changed under it.
			d.fields = slices.Clone(d.fields)
			d.fields[i].identity = identity
			return d
		}
	}
	d.err = fmt.Errorf("gensupport: Identity(%q): no such field", name)
	return d
}

func (d Declaration) add(f field) Declaration {
	if d.err != nil {
		return d
	}
	if d.opaque && f.name != OpaqueField {
		d.err = fmt.Errorf("gensupport: an opaque declaration has one field, not %q", f.name)
		return d
	}
	if f.name == "" {
		d.err = errors.New("gensupport: a field has no name")
		return d
	}
	for _, prior := range d.fields {
		if prior.name == f.name {
			d.err = fmt.Errorf("gensupport: field %q is declared twice", f.name)
			return d
		}
	}
	if (f.verb == verbEncryptIndex || f.verb == verbIndex) && len(f.indexes) == 0 {
		d.err = fmt.Errorf("gensupport: field %q: an indexed field names at least one index", f.name)
		return d
	}
	for _, idx := range f.indexes {
		if idx == nil {
			d.err = fmt.Errorf("gensupport: field %q: an index is nil", f.name)
			return d
		}
		// A match index's option given twice, or a nil option. Each
		// option's value is Stack Encrypt's to check, when it reads the
		// plan.
		if _, err := idx.MatchOptions(); err != nil {
			d.err = fmt.Errorf("gensupport: field %q: %w", f.name, err)
			return d
		}
	}
	if f.verb == verbEncryptInto && f.eqlType == "" {
		d.err = fmt.Errorf("gensupport: field %q: EncryptInto names an EQL type", f.name)
		return d
	}
	// Clip, so the append copies and never writes into an array that an
	// earlier Declaration shares.
	d.fields = append(slices.Clip(d.fields), f)
	return d
}

// Err is the declaration's mistake, if any.
func (d Declaration) Err() error { return d.err }

// Contexts asks the engine which contexts this declaration's fields are
// sealed and indexed under, before any key is requested: one line per field,
// then one indented line with its context, such as "email\n  context: users /
// email\n". The text is [encrypt.Checker.Contexts]'s. A test pins it with
// encrypttest.AssertContexts.
func (d Declaration) Contexts(ctx context.Context, checker *encrypt.Checker) (string, error) {
	// The text is the same as a Rust record's contexts() for the same
	// declaration.
	plan, err := d.plan()
	if err != nil {
		return "", err
	}
	return checker.Contexts(ctx, plan)
}

// sealed reports whether a field has a ciphertext or a term.
func (f field) sealed() bool {
	switch f.verb {
	case verbEncrypt, verbEncryptIndex, verbIndex, verbEncryptInto:
		return true
	}
	return false
}

// crosses reports whether a field crosses the binding: a sealed field, and
// the context field, which the engine reads.
func (f field) crosses() bool {
	return f.sealed() || f.verb == verbContextField
}

// plan lowers the declaration to what the engine reads: the sealed fields,
// each with its label, outputs and type.
func (d Declaration) plan() (*record.Plan, error) {
	if d.err != nil {
		return nil, d.err
	}
	p := &record.Plan{Context: d.context, ContextField: d.contextField}
	for _, f := range d.fields {
		if !f.sealed() {
			continue
		}
		rf := record.Field{Name: f.name, Identity: f.identity, Kind: record.Kind(f.kind), Null: record.Null(f.null)}
		switch f.verb {
		case verbEncryptInto:
			// The EQL type's own plan decides the outputs; the engine
			// returns the finished value. Whether the engine holds the type
			// is the engine's to say, at the first call (stashgen asked it
			// when the file was written).
			rf.Target = f.eqlType
			if f.options != nil {
				rf.TargetOptions = &record.TargetOptions{SealedRoot: f.options.SealedRoot, Ordered: slices.Clone(f.options.Ordered)}
			}
		case verbEncrypt:
			rf.Outputs = []record.Output{record.Ciphertext}
		case verbEncryptIndex:
			rf.Outputs = []record.Output{record.Ciphertext}
		}
		for _, idx := range f.indexes {
			out := idx.Output()
			if _, ok := termOutputs[out]; !ok {
				return nil, fmt.Errorf("gensupport: field %q: the engine does not derive the %s index yet", f.name, idx)
			}
			if out == record.Match {
				options, err := idx.MatchOptions()
				if err != nil {
					return nil, fmt.Errorf("gensupport: field %q: %w", f.name, err)
				}
				rf.Match = options
			}
			rf.Outputs = append(rf.Outputs, out)
		}
		p.Fields = append(p.Fields, rf)
	}
	if len(p.Fields) == 0 {
		return nil, errors.New("gensupport: the declaration seals no field")
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("gensupport: %v", err)
	}
	return p, nil
}

// termOutputs are the indexes the engine derives.
var termOutputs = map[record.Output]struct{}{
	record.Equality: {}, record.Match: {}, record.Ore: {}, record.Ope: {},
}

// Ptr is a pointer to v: what a generated TargetOptions literal spells an
// option set to false with.
func Ptr[T any](v T) *T { return &v }
