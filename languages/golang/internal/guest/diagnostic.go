package guest

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/tetratelabs/wazero/api"
)

// Diagnostic is the full error behind a guest's status: the error the Rust
// code raised, as the guest's se_last_error hands it over. Every failure a
// guest reports comes back as one, wrapping the sentinel its status maps
// to, so a caller checks the kind with errors.Is and reads the detail with
// errors.As:
//
//	if errors.Is(err, encrypt.ErrForeignKeyset) { ... }
//	var d *encrypt.Diagnostic
//	if errors.As(err, &d) { log.Print(d.Code, d.Help) }
//
// A Diagnostic contains only the details that the rule on stack-profile's
// ErrorPayload allows:
//
//   - keyset ids and names, field names, and counts
//   - the positions of rows and of elements, and the kinds of values
//   - index kinds, ZeroKMS request kinds, and HTTP statuses
//   - workspace ids, CRNs, and regions
//   - profile file paths
//   - for a refused predicate, the construct in the grammar's words and a
//     byte offset
//
// A Diagnostic never contains plaintext, key material, tokens, ciphertext
// bytes, term bytes, or the values of a context. For a stored context, a
// Diagnostic contains at most its length and its number of parts.
//
// A guest built before se_last_error, or one whose error does not decode,
// returns the bare sentinel instead: the detail is never allowed to hide
// the failure.
//
// Only a guest makes a Diagnostic that unwraps to a sentinel. A fake in a
// caller's test that needs both wraps the two together, and errors.Is and
// errors.As each find theirs:
//
//	d := &encrypt.Diagnostic{Code: "stack_encrypt::foreign_keyset", Message: "..."}
//	return fmt.Errorf("%w: %w", encrypt.ErrForeignKeyset, d)
type Diagnostic struct {
	// Code is the error's code, "crate::name": "stack_encrypt::foreign_keyset",
	// "stack_kms::keyset_not_found", "stack_profile::not_found". Stable, so
	// a caller may branch on it; the sentinel Unwrap returns is the coarser
	// kind.
	Code string
	// Message is the Rust error's one-line message. Error returns it after
	// the sentinel's text.
	Message string
	// Help says what to do about it, where the error knows.
	Help string
	// URL points at documentation for the error, where it has one.
	URL string
	// Severity is "error", "warning" or "advice".
	Severity string
	// Fields are the error's structured fields, by name: a foreign
	// keyset's "expected" and "found", a refused plan's "field" and
	// "reason", a ZeroKMS failure's "request_kind". Each value is a string,
	// bool, uint64, int64, float64, nil, []any or map[string]any.
	Fields map[string]any
	// Causes are the errors behind this one, outermost first.
	Causes []Cause

	kind error
}

// Cause is one error in a Diagnostic's cause chain. A cause from one of the
// stack crates has a Code; one from another library has none, and its
// Message is a description the guest vouches for, never that library's own
// text.
type Cause struct {
	Code    string
	Message string
}

// Error returns the sentinel's text, then the Rust error's message:
// "cipherstash: auth transport failed: Server error: 403", so a log line
// still says which package and which kind of failure it was.
func (d *Diagnostic) Error() string {
	if d.kind == nil {
		return d.Message
	}
	return d.kind.Error() + ": " + d.Message
}

// Unwrap returns the sentinel the guest's status maps to, so errors.Is
// matches the same kinds it matched before the detail existed.
func (d *Diagnostic) Unwrap() error { return d.kind }

// The code a foreign-keyset refusal carries, the one error whose keysets
// have accessors.
const codeForeignKeyset = "stack_encrypt::foreign_keyset"

// ExpectedKeyset is the keyset a foreign-keyset refusal expected: the one
// the cipher is bound to. ok is false for any other error. The id is an
// encrypt.KeysetID's bytes: it compares with one as is.
func (d *Diagnostic) ExpectedKeyset() (id [16]byte, ok bool) {
	return d.foreignKeyset("expected")
}

// FoundKeyset is the keyset a foreign-keyset refusal found: the one the
// ciphertext was sealed under. ok is false for any other error.
func (d *Diagnostic) FoundKeyset() (id [16]byte, ok bool) {
	return d.foreignKeyset("found")
}

func (d *Diagnostic) foreignKeyset(key string) ([16]byte, bool) {
	if d.Code != codeForeignKeyset {
		return [16]byte{}, false
	}
	text, _ := d.Fields[key].(string)
	return parseUUID(text)
}

// Field is the field of a plan, record or value the error is about, or ""
// when it names none.
func (d *Diagnostic) Field() string {
	field, _ := d.Fields["field"].(string)
	return field
}

// Step is one step of a [Diagnostic.Location]: a field, by its name, or an
// element, by its position counted from 0. Read it with [Step.Field] and
// [Step.Element]. For each step that Location returns, exactly one of them
// returns ok as true.
//
// The zero Step is neither a field nor an element, so it cannot be read as
// a field named "". Steps compare with ==, so a test can compare a location
// with one built from [FieldStep] and [ElementStep].
type Step struct {
	name     string
	position int
	kind     stepKind
}

// stepKind says what a [Step] is. Its zero value is no step at all.
type stepKind uint8

const (
	noStep stepKind = iota
	fieldStep
	elementStep
)

// FieldStep returns the step to the field called name.
func FieldStep(name string) Step {
	return Step{name: name, kind: fieldStep}
}

// ElementStep returns the step to the element at position, counted from 0.
func ElementStep(position int) Step {
	return Step{position: position, kind: elementStep}
}

// Field returns the name of the field. ok is false when the step is not a
// field.
func (s Step) Field() (name string, ok bool) {
	return s.name, s.kind == fieldStep
}

// Element returns the position of the element, counted from 0. ok is false
// when the step is not an element.
func (s Step) Element() (position int, ok bool) {
	return s.position, s.kind == elementStep
}

// String returns the name of a field in quotes, such as "tags", or the
// position of an element in brackets, such as [0]. It returns "" for the
// zero Step. So a location prints as ["tags" [0]].
func (s Step) String() string {
	switch s.kind {
	case fieldStep:
		return strconv.Quote(s.name)
	case elementStep:
		return "[" + strconv.Itoa(s.position) + "]"
	}
	return ""
}

// Location is the location of the refused value, as steps from the root:
// each field and each element on the way to it. In a batch,
// [Diagnostic.Row] names the row, and the location starts inside the row.
//
// An error from this SDK names no location inside a field, such as an
// element of a sequence. So its location has one step: the field that
// [Diagnostic.Field] names. Code that reads every step still works when an
// error names more.
//
// A step is the name of a field, or the position of an element. It has no
// part of the value, except the key of an entry that no field takes.
// The caller gave that key. The position of an element is in the error
// only: a sequence binds no position in what is sealed.
//
// Location is nil when the error names no location. It is nil too when a
// step is neither a field nor a position that fits an int.
func (d *Diagnostic) Location() []Step {
	raw, _ := d.Fields["location"].([]any)
	if len(raw) == 0 {
		return nil
	}
	steps := make([]Step, 0, len(raw))
	for _, v := range raw {
		if field, ok := v.(string); ok {
			steps = append(steps, FieldStep(field))
			continue
		}
		position, ok := nonNegativeInt(v)
		if !ok {
			return nil
		}
		steps = append(steps, ElementStep(position))
	}
	return steps
}

// Reason is what was wrong with a plan, context, value or stored record, as
// the snake_case name stack-encrypt's dynamic::Reason gives it
// ("field_missing", "unknown_key", "field_type", ...), or "" for an error
// that gives none. New reasons may appear: keep a fallback.
func (d *Diagnostic) Reason() string {
	reason, _ := d.Fields["reason"].(string)
	return reason
}

// Row is the position of the row in a batch that the error is about,
// counted from 0. An error names a row in any of these cases:
//
//   - A record to encrypt, or a stored record, is not an object of fields.
//   - A value in the row returned an error while the engine read it.
//   - The engine could not encode a value in the row.
//
// An error about one field of a record names the field and no row. Examples
// are a missing field, an unknown field, and a value of another type.
//
// Row returns ok as false when the error names no row, such as an error
// about a single record. Row also returns ok as false for a row that is
// negative, is not a whole number, or is too large for an int.
func (d *Diagnostic) Row() (row int, ok bool) {
	return nonNegativeInt(d.Fields["row"])
}

// Found is the kind of value that the engine got where it takes an object.
// Found names the kind and never contains the value. The kinds are:
//
//   - "null", "array", "string", or the schema name of another kind, such
//     as "uint32" or "object"
//   - "passthrough", for a value stored without encryption
//   - "term", for a search term: bytes that an index derived from a value
//   - "sealed", for an encrypted value in the place of a stored record or
//     of a row
//   - "undefined", for JavaScript's undefined
//   - "unknown", for a value of a type that this build does not define
//
// Found names a kind only for a value that the program sent, or for a node
// in the unencrypted structure of a stored row. Found never names the kind
// that a value decrypted to.
//
// Found is "" when the error names no kind. A later version can add a kind,
// so keep a fallback case.
func (d *Diagnostic) Found() string {
	found, _ := d.Fields["found"].(string)
	return found
}

// Construct is what a refused predicate (a JSONSearch field's Match) names
// as refused, in the grammar's own words ("`like_regex`", "a position
// (`[2]`)", "a variable"), or "" for an error that names none. It is a
// fixed string of the grammar, never text from the predicate.
func (d *Diagnostic) Construct() string {
	construct, _ := d.Fields["construct"].(string)
	return construct
}

// At is the byte offset into the caller's text where a refusal starts:
// for a refused Match predicate, where the refused construct begins in the
// predicate string. The offset is read whatever integer width the value
// transport carried it in, and from a float that holds a whole number. ok
// is false for an error that gives no offset, or one that is negative, not
// a whole number, or past int.
func (d *Diagnostic) At() (offset int, ok bool) {
	return nonNegativeInt(d.Fields["at"])
}

// nonNegativeInt reads a decoded field as a non-negative int: any Go
// integer type, or a float holding a whole number exactly (below 2^53).
func nonNegativeInt(v any) (int, bool) {
	var signed int64
	switch n := v.(type) {
	case int:
		signed = int64(n)
	case int8:
		signed = int64(n)
	case int16:
		signed = int64(n)
	case int32:
		signed = int64(n)
	case int64:
		signed = n
	case uint:
		return unsignedInt(uint64(n))
	case uint8:
		return unsignedInt(uint64(n))
	case uint16:
		return unsignedInt(uint64(n))
	case uint32:
		return unsignedInt(uint64(n))
	case uint64:
		return unsignedInt(n)
	case float32:
		return wholeFloat(float64(n))
	case float64:
		return wholeFloat(n)
	default:
		return 0, false
	}
	if signed < 0 || signed > math.MaxInt {
		return 0, false
	}
	return int(signed), true
}

func unsignedInt(n uint64) (int, bool) {
	if n > math.MaxInt {
		return 0, false
	}
	return int(n), true
}

// wholeFloat reads f as an int: a whole number from 0, below 2^53 (where
// a float64 stops holding every integer exactly) and at most math.MaxInt.
func wholeFloat(f float64) (int, bool) {
	n, ok := wholeFloatUpTo(f, math.MaxInt)
	return int(n), ok
}

// wholeFloatUpTo reads f as a whole number from 0, below 2^53 and at most
// limit, which is math.MaxInt for the int wholeFloat returns: a bound of
// 2^31-1 where int is 32 bits, so a larger float is refused rather than
// overflowing the conversion.
func wholeFloatUpTo(f float64, limit int64) (int64, bool) {
	if f < 0 || f >= 1<<53 || f > float64(limit) || f != math.Trunc(f) {
		return 0, false
	}
	return int64(f), true
}

// parseUUID parses a canonical hyphenated UUID.
func parseUUID(text string) ([16]byte, bool) {
	var id [16]byte
	if len(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-' {
		return id, false
	}
	hexed := text[:8] + text[9:13] + text[14:18] + text[19:23] + text[24:]
	if _, err := hex.Decode(id[:], []byte(hexed)); err != nil {
		return [16]byte{}, false
	}
	return id, true
}

// diagnose returns the full error behind kind, the sentinel a non-zero
// status decoded to: a *Diagnostic wrapping kind, fetched through the
// guest's se_last_error and wiped, host copy and guest buffer both, once
// decoded. It returns kind itself when there is no detail to give: the
// guest has no se_last_error (one built before it), recorded nothing, or
// handed over bytes that do not decode into an error with a message.
//
// A trap in se_last_error leaves the guest in an unknown state, so the
// error then also wraps ErrTrap, for the caller to close the instance as
// it would after any trap; it still matches kind.
func (e Exports) diagnose(ctx context.Context, m api.Module, kind error) error {
	if e.LastError == nil {
		return kind
	}
	// Under a context that cannot be cancelled, as the frees are: the
	// guest has returned, and a deadline that expires now must not cost
	// the caller the detail of a failure already in hand.
	res, err := e.LastError.Call(context.WithoutCancel(ctx))
	if err != nil {
		return fmt.Errorf("%w; %w: fetching the error's detail: %w", kind, ErrTrap, err)
	}
	if len(res) == 0 || res[0]>>32 == 0 {
		return kind
	}
	out := Buf{Ptr: uint32(res[0] >> 32), Len: uint32(res[0])} //nolint:gosec // splits the packed u64 into its two u32 halves
	defer e.Free(ctx, out)
	view, ok := m.Memory().Read(out.Ptr, out.Len)
	if !ok {
		return kind
	}
	raw := make([]byte, len(view))
	copy(raw, view)
	defer Wipe(raw)
	d, ok := decodeDiagnostic(raw)
	if !ok {
		return kind
	}
	d.kind = kind
	return d
}

// LastErrorExport is the module's se_last_error when it has the ABI's type,
// () -> i64, and nil otherwise, as for a guest built before it: the
// failure is then reported by its status alone.
func LastErrorExport(m api.Module) api.Function {
	fn := m.ExportedFunction("se_last_error")
	if fn == nil {
		return nil
	}
	def := fn.Definition()
	if len(def.ParamTypes()) != 0 || len(def.ResultTypes()) != 1 || def.ResultTypes()[0] != api.ValueTypeI64 {
		return nil
	}
	return fn
}

// decodeDiagnostic reads the object se_last_error encodes: code, message,
// help, url, severity, fields and causes. An error with no message is not
// one: ok is false, and the caller falls back to the sentinel.
func decodeDiagnostic(raw []byte) (*Diagnostic, bool) {
	decoded, err := frame.Unmarshal(raw)
	if err != nil {
		return nil, false
	}
	object, ok := decoded.(value.Object)
	if !ok {
		return nil, false
	}
	d := &Diagnostic{Severity: "error", Fields: map[string]any{}}
	text := map[string]*string{
		"code":     &d.Code,
		"message":  &d.Message,
		"help":     &d.Help,
		"url":      &d.URL,
		"severity": &d.Severity,
	}
	for _, entry := range object {
		if slot, isText := text[entry.Key]; isText {
			if s, isString := entry.Value.(string); isString {
				*slot = s
			}
			continue
		}
		switch entry.Key {
		case "fields":
			if fields, isObject := entry.Value.(value.Object); isObject {
				d.Fields = objectMap(fields)
			}
		case "causes":
			d.Causes = causes(entry.Value)
		}
	}
	if d.Message == "" {
		return nil, false
	}
	return d, true
}

// causes reads a list of {code?, message} objects, skipping anything else.
func causes(v any) []Cause {
	items, _ := v.([]any)
	var out []Cause
	for _, item := range items {
		entry, ok := item.(value.Object)
		if !ok {
			continue
		}
		fields := objectMap(entry)
		code, _ := fields["code"].(string)
		message, _ := fields["message"].(string)
		out = append(out, Cause{Code: code, Message: message})
	}
	return out
}

// objectMap turns a decoded object into a map, and every object or list
// inside it likewise, so Fields holds only plain Go values.
func objectMap(object value.Object) map[string]any {
	out := make(map[string]any, len(object))
	for _, entry := range object {
		out[entry.Key] = plain(entry.Value)
	}
	return out
}

func plain(x any) any {
	switch v := x.(type) {
	case value.Object:
		return objectMap(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = plain(item)
		}
		return out
	default:
		return v
	}
}
