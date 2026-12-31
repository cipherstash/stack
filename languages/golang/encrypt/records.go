package encrypt

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// The record path: what generated code calls through encrypt/gensupport.
// The three methods take and return the internal record types, so a program
// cannot call them with anything but what a generated declaration lowered
// to; the generated functions (users.Encrypt, users.Decrypt, users.Fields)
// are the API. Every call is one guest call. It sends one ZeroKMS request
// for each 500 sealed values, plus one the first time a keyset is used.

// Decrypter opens records: a *Cipher, which refuses a record sealed under
// another keyset before any key is retrieved, or a *Client, which opens each
// record under the keyset that sealed it. A *Client opens only records that
// a cipher with no extension sealed, and checks no stored context field
// against a label: that is [Cipher.Context]. Generated Decrypt functions
// take one. Its method is for generated code; a program does not call it.
type Decrypter interface {
	Open(ctx context.Context, plan *record.Plan, records []record.Sealed) ([]record.Source, error)
}

// Contexts shows the contexts this cipher seals and indexes the plan's
// fields under, with the cipher's extension applied, before any key is
// requested: what [Cipher.Seal] will use for every row. The text is
// [Checker.Contexts]'s, one line per field and one indented line with its
// context. A plan the engine refuses is [ErrEncoding].
func (cph *Cipher) Contexts(ctx context.Context, plan *record.Plan) (string, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return "", err
	}
	return contextsOf(ctx, cph.client, p)
}

// Seal encrypts rows under the plan, through this cipher's keyset and with
// its extension: the sealed fields of every row, in order, with one ZeroKMS
// request for each 500 sealed values. For generated code.
func (cph *Cipher) Seal(ctx context.Context, plan *record.Plan, rows []record.Source) ([]record.Sealed, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	source := make([]any, len(rows))
	for i, row := range rows {
		source[i], err = sourceRow(p, row)
		if err != nil {
			return nil, fmt.Errorf("%w: row %d: %w", ErrEncoding, i, err)
		}
		if cph.context != "" {
			// The cipher names the context every row is under: a value
			// whose context field says otherwise is refused here, before
			// anything is sent, as Open refuses a stored row.
			if label := row[p.ContextField]; label != cph.context {
				return nil, fmt.Errorf("%w: row %d: the context field %q holds %q, and the cipher names %q", ErrContextMismatch, i, p.ContextField, label, cph.context)
			}
		}
	}
	encodedSource, err := frame.Marshal(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	// The source is plaintext: its transport copy is wiped once it is in
	// the guest, and the guest wipes its own copy before it returns.
	defer wipe(encodedSource)
	encodedPlan, err := frame.Marshal(p.Wire())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.dataKeyCall().marshal()
	if err != nil {
		return nil, err
	}
	out, err := cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.encryptRecord, buf(encodedSource), buf(encodedPlan), buf(opts))
	})
	if errors.Is(err, ErrTerm) {
		// The plan as given: derive applies the extension itself.
		return nil, cph.locateTermFailure(ctx, plan, rows, err)
	}
	if err != nil {
		return nil, err
	}
	defer wipe(out)
	sealed, err := frame.DecodeCipherText(out, sealedRows{p: p, rows: len(rows)})
	if err != nil {
		return nil, guest.BadAnswer("se_encrypt_record", err)
	}
	return sealed, nil
}

// Open decrypts records sealed under the plan: every row, in order, with one
// ZeroKMS request for each 500 sealed values. A record from another keyset is
// [ErrForeignKeyset]; under [Cipher.Context], a record whose stored context
// field names another context is [ErrContextMismatch]. Both are refused
// before any key is retrieved. For generated code.
func (cph *Cipher) Open(ctx context.Context, plan *record.Plan, records []record.Sealed) ([]record.Source, error) {
	if cph == nil {
		// A Decrypter holding a nil *Cipher is not a nil interface, so the
		// generated Decrypt cannot see this; say so instead of panicking.
		return nil, fmt.Errorf("%w: Open on a nil *Cipher", ErrEncoding)
	}
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	opts := cph.dataKeyCall()
	opts.context = cph.context
	opened, err := cph.client.open(ctx, opts, p, records)
	if err != nil {
		return nil, cph.explainRefusal(err)
	}
	return opened, nil
}

// derive derives one index term for one value of a field, under the plan's
// context for that field and this cipher's extension: the term the record
// call stores for it. It asks se_term. se_term takes an index's kind and no
// options, so it derives a match term under the default options only. A
// match index with options of its own is refused as [ErrEncoding], since
// its stored term is another. It is how locateTermFailure names the field
// behind a record's term failure; a query asks [Cipher.QueryTerm], which
// names an operator. A plan that takes its context from a field has none of
// its own, so the term derives under the context named with
// [Cipher.Context], and a cipher that names none is refused as
// [ErrEncoding].
func (cph *Cipher) derive(ctx context.Context, plan *record.Plan, field string, output record.Output, value any) ([]byte, error) {
	p, err := cph.queryPlan(plan, field)
	if err != nil {
		return nil, err
	}
	f := p.Field(field)
	if f == nil {
		return nil, fmt.Errorf("%w: the plan has no field %q", ErrEncoding, field)
	}
	code, ok := termKindCode(output)
	if !ok {
		return nil, fmt.Errorf("%w: field %q: no term %q", ErrEncoding, field, output)
	}
	declared := false
	for _, o := range f.Outputs {
		declared = declared || o == output
	}
	if !declared {
		return nil, fmt.Errorf("%w: field %q declares no %q index", ErrEncoding, field, output)
	}
	if output == record.Match && f.Match != nil {
		return nil, fmt.Errorf("%w: field %q: the match index has options, and se_term derives a match term under the default options only", ErrEncoding, field)
	}
	encodedValue, err := frame.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	// The probe value is plaintext: its transport copy is wiped once it is
	// in the guest.
	defer wipe(encodedValue)
	encodedContext, err := frame.Marshal(p.FieldContext(*f))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.termCall().marshal()
	if err != nil {
		return nil, err
	}
	return cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.term, buf(encodedValue), buf(encodedContext), scalar(uint64(code)), buf(opts))
	})
}

// queryPlan is the plan a query on field derives under: the declaration's
// plan with this cipher's extension and, for a plan that takes its context
// from a field, the context named with [Cipher.Context] in that field's
// place. A cipher that names none is refused as [ErrEncoding]: a term
// derives under a context, and such a plan has none until a record names it.
func (cph *Cipher) queryPlan(plan *record.Plan, field string) (*record.Plan, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	if len(p.Bind) != 0 {
		return nil, fmt.Errorf("%w: field %q: a query takes no binding; a binding is in the stored context only, so a query by the scopes alone finds the row", ErrEncoding, field)
	}
	return cph.underNamedContext(p, field)
}

// operandPlan is the plan operator's operand on field derives under. The
// operand of a read (selector, subtree, or children) derives under this
// cipher's scopes alone, with its bindings left out. The read opens what
// the database returns through the same cipher, bindings included
// ([Cipher.JSONOpen]). So a cipher with a binding prepares a read, and its
// operand is the one a cipher with the same scopes and no binding derives.
//
// Every other operator is a query's operator. A query opens nothing, so
// [Cipher.queryPlan] refuses it through a cipher with a binding.
func (cph *Cipher) operandPlan(plan *record.Plan, field, operator string) (*record.Plan, error) {
	if record.IsJSONRead(operator) {
		// The copy keeps the cipher's error, so a binding part Bind refused
		// is reported here, before the read is prepared.
		scopes := cph.copy()
		scopes.bindings = nil
		return scopes.queryPlan(plan, field)
	}
	return cph.queryPlan(plan, field)
}

// readPlan is the plan a read of field's document opens under: as
// [Cipher.queryPlan], and with this cipher's bindings. The engine derives
// the read's selector or key under the scopes, as it derives a query's
// term. It opens each entry under the bindings too, because the document
// was sealed under them.
func (cph *Cipher) readPlan(plan *record.Plan, field string) (*record.Plan, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	return cph.underNamedContext(p, field)
}

// underNamedContext is p for a query or a read on field: p itself, or for
// a plan that takes its context from a field, p under the context named
// with [Cipher.Context].
func (cph *Cipher) underNamedContext(p *record.Plan, field string) (*record.Plan, error) {
	if p.ContextField == "" {
		return p, nil
	}
	if cph.context == "" {
		return nil, fmt.Errorf("%w: field %q: the type takes its context from its field %q, so a query names it with Cipher.Context", ErrEncoding, field, p.ContextField)
	}
	// The label a query compares against is <context>/<identity>, as the
	// record stored it: the plan under the named context, with no context
	// field of its own. Validate has checked the label.
	segments, err := record.ParseContext(cph.context)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	under := *p
	under.Context, under.ContextField = segments, ""
	return &under, nil
}

// Open decrypts records sealed under the plan by any keyset of this client:
// each record is opened under the keyset that sealed it, with one ZeroKMS
// request for each 500 sealed values from each keyset. For generated code.
func (c *Client) Open(ctx context.Context, plan *record.Plan, records []record.Sealed) ([]record.Source, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: Open on a nil *Client", ErrEncoding)
	}
	return c.openAny(ctx, nil, plan, records)
}

// openAny opens records under whichever keyset sealed each one, and sends
// audit with every data-key request: [Client.Open], and the Decrypter that
// [Client.Audit] returns.
func (c *Client) openAny(ctx context.Context, audit auditFacts, plan *record.Plan, records []record.Sealed) ([]record.Source, error) {
	if err := plan.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opened, err := c.open(ctx, callOptions{keyset: anyKeyset{}, audit: audit}, plan, records)
	if err != nil {
		return nil, explainClientRefusal(err)
	}
	return opened, nil
}

// plan is the declaration's plan with this cipher's extension, checked. A
// cipher that names a context serves a plan that takes its context from a
// field and no other: for one with a context of its own there is nothing
// the label could be, so it is refused as two sources, as the engine
// refuses it.
func (cph *Cipher) plan(plan *record.Plan) (*record.Plan, error) {
	if cph.err != nil {
		return nil, cph.err
	}
	if plan == nil {
		return nil, fmt.Errorf("%w: no plan", ErrEncoding)
	}
	if cph.context != "" && plan.ContextField == "" {
		return nil, fmt.Errorf("%w: the cipher names the context %q, and the type has its context in its tags; Context is for a type with a context_field", ErrEncoding, cph.context)
	}
	p := *plan
	p.Extension = append(append([]any(nil), plan.Extension...), cph.extension...)
	p.Bind = append(append([]any(nil), plan.Bind...), cph.bindings...)
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	return &p, nil
}

// sourceRow renders one row for the guest: the context field first, when
// the plan has one, then the plan's fields, in plan order, each with its
// value. Unknown fields and missing required values are refused before anything
// is sent; SQL-null fields may be omitted.
func sourceRow(p *record.Plan, row record.Source) (value.Object, error) {
	expected := len(p.Fields)
	if p.ContextField != "" {
		expected++
	}
	// Counts can match even when an unknown key replaces an omitted SQL-null field.
	for name := range row {
		if p.Field(name) == nil && name != p.ContextField {
			return nil, sourceDiagnostic("unknown_field", name, fmt.Sprintf("the plan has no field %q", name))
		}
	}
	out := make(value.Object, 0, expected)
	if p.ContextField != "" {
		v, ok := row[p.ContextField]
		if !ok {
			return nil, fmt.Errorf("no value for the context field %q", p.ContextField)
		}
		if _, isString := v.(string); !isString {
			return nil, fmt.Errorf("the context field %q holds a %T, not a string", p.ContextField, v)
		}
		out = append(out, value.Field{Key: p.ContextField, Value: v})
	}
	for _, f := range p.Fields {
		v, ok := row[f.Name]
		if f.Null == record.SQLNull && (!ok || v == nil) {
			// Nothing is stored for it: the engine leaves it out.
			continue
		}
		if !ok {
			return nil, sourceDiagnostic("field_missing", f.Name, fmt.Sprintf("no value for field %q", f.Name))
		}
		if f.Kind == record.Untyped && nilEncryptable(v) {
			// The codec writes a nil Encryptable as the null of one byte.
			// The field declares no type, so the engine has no width to pad
			// the null to. The length of the stored value would then show
			// that it is a null.
			return nil, sourceDiagnostic("field_type", f.Name, fmt.Sprintf("field %q has no declared type, so a nil %T would be stored shorter than a value; declare the field's type", f.Name, v))
		}
		out = append(out, value.Field{Key: f.Name, Value: v})
	}
	return out, nil
}

// encryptableType is Encryptable's reflect.Type.
var encryptableType = reflect.TypeFor[Encryptable]()

// nilEncryptable reports whether v is a nil pointer to a type that
// implements Encryptable, through any number of pointers. The codec writes
// such a pointer as the null of one byte, whatever the type writes for a
// value.
func nilEncryptable(v any) bool {
	rv := reflect.ValueOf(v)
	for depth := 0; rv.IsValid() && rv.Kind() == reflect.Pointer && depth < 128; depth++ {
		if !rv.IsNil() {
			rv = rv.Elem()
			continue
		}
		t := rv.Type()
		for range 128 {
			if t.Implements(encryptableType) {
				return true
			}
			if t.Kind() != reflect.Pointer {
				return false
			}
			t = t.Elem()
		}
		return false
	}
	return false
}

// The visitors below read the answer of se_encrypt_record: a list of rows,
// each a map of field to outputs, as frame.DecodeCipherText hands it over.
// They build the per-field outputs directly, with no tree in between. Each
// error says where in the answer the node was, and never what it held.

// sealedRows reads the list of rows. rows is how many rows were sent.
type sealedRows struct {
	frame.DefaultVisitor[[]record.Sealed]
	p    *record.Plan
	rows int
}

func (v sealedRows) Sequence(items *frame.SequenceReader) ([]record.Sealed, error) {
	if items.Remaining() != v.rows {
		return nil, countMismatch("rows", items.Remaining(), v.rows)
	}
	sealed := make([]record.Sealed, 0, v.rows)
	for i := 0; ; i++ {
		row, ok, err := frame.NextElement(items, sealedRow{p: v.p})
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i, err)
		}
		if !ok {
			return sealed, nil
		}
		sealed = append(sealed, row)
	}
}

// sealedRow reads one row: a map of each field to its outputs.
type sealedRow struct {
	frame.DefaultVisitor[record.Sealed]
	p *record.Plan
}

func (v sealedRow) Map(fields *frame.MapReader) (record.Sealed, error) {
	p := v.p
	sealed := make(record.Sealed, fields.Remaining())
	for {
		name, ok, err := fields.NextKey()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if p.Field(name) == nil && name != p.ContextField {
			return nil, fmt.Errorf("the engine returned a field %q the plan does not name", name)
		}
		var o record.Outputs
		if name == p.ContextField {
			o, err = frame.NextValue(fields, contextOutputs{name: name})
		} else {
			o, err = frame.NextValue(fields, fieldOutputs{name: name})
		}
		if err == frame.ErrUnsupportedShape {
			// The outputs are not a map. The visitors' own errors name
			// the field already; this one comes from the default.
			return nil, fmt.Errorf("field %q: the outputs are not a map: %w", name, err)
		}
		if err != nil {
			return nil, err
		}
		sealed[name] = o
	}
	for _, f := range p.Fields {
		// A SQLNull field that was nil has no entry: nothing was stored.
		if _, ok := sealed[f.Name]; !ok && f.Null != record.SQLNull {
			return nil, fmt.Errorf("the engine returned no outputs for field %q", f.Name)
		}
	}
	if p.ContextField != "" {
		if _, ok := sealed[p.ContextField]; !ok {
			return nil, fmt.Errorf("the engine returned no context field %q", p.ContextField)
		}
	}
	return sealed, nil
}

// contextOutputs reads the outputs of the context field. The field comes
// back as it went in: a passthrough that contains the label. The record
// stores the label in the clear.
type contextOutputs struct {
	frame.DefaultVisitor[record.Outputs]
	name string
}

func (v contextOutputs) Map(outputs *frame.MapReader) (record.Outputs, error) {
	if n := outputs.Remaining(); n != 1 {
		return record.Outputs{}, fmt.Errorf("the context field %q came back with %d outputs", v.name, n)
	}
	key, _, err := outputs.NextKey()
	if err != nil {
		return record.Outputs{}, err
	}
	if key != string(record.Passthrough) {
		return record.Outputs{}, fmt.Errorf("the context field %q did not come back as a passthrough", v.name)
	}
	label, err := frame.NextValue(outputs, passthroughString{})
	if err != nil {
		return record.Outputs{}, fmt.Errorf("the context field %q: %w", v.name, err)
	}
	return record.Outputs{Context: label}, nil
}

// fieldOutputs reads the outputs of one field: its ciphertext, its EQL
// value, and a term for each index.
type fieldOutputs struct {
	frame.DefaultVisitor[record.Outputs]
	name string
}

func (v fieldOutputs) Map(outputs *frame.MapReader) (record.Outputs, error) {
	var o record.Outputs
	for {
		key, ok, err := outputs.NextKey()
		if err != nil {
			return record.Outputs{}, err
		}
		if !ok {
			return o, nil
		}
		switch key {
		case string(record.Ciphertext):
			if o.Ciphertext, err = frame.NextValue(outputs, oneLeaf{}); err != nil {
				return record.Outputs{}, fmt.Errorf("field %q: the ciphertext is not one leaf: %w", v.name, err)
			}
		case record.EQLKey:
			// The EQL value's JSON, as a passthrough byte node; the
			// ciphertext is inside the JSON.
			if o.EQL, err = frame.NextValue(outputs, passthroughBytes{}); err != nil {
				return record.Outputs{}, fmt.Errorf("field %q: the EQL value: %w", v.name, err)
			}
		default:
			term, err := frame.NextValue(outputs, termNode{})
			if err != nil {
				return record.Outputs{}, fmt.Errorf("field %q output %q: %w", v.name, key, err)
			}
			if o.Terms == nil {
				o.Terms = map[record.Output][]byte{}
			}
			o.Terms[record.Output(key)] = term
		}
	}
}

// oneLeaf reads a sealed leaf as a Ciphertext.
type oneLeaf struct {
	frame.DefaultVisitor[Ciphertext]
}

func (oneLeaf) Sealed(leaf []byte) (Ciphertext, error) { return Ciphertext(leaf), nil }

// termNode reads a term node as its bytes.
type termNode struct{ frame.DefaultVisitor[[]byte] }

func (termNode) Term(term frame.Term) ([]byte, error) { return term, nil }

// passthroughBytes reads a passthrough node whose value is bytes.
type passthroughBytes struct{ frame.DefaultVisitor[[]byte] }

func (passthroughBytes) Passthrough(plain value.Plain) ([]byte, error) {
	b, ok := plain.V.([]byte)
	if !ok {
		return nil, errors.New("the passthrough value is not bytes")
	}
	return b, nil
}

// passthroughString reads a passthrough node whose value is a string.
type passthroughString struct{ frame.DefaultVisitor[string] }

func (passthroughString) Passthrough(plain value.Plain) (string, error) {
	label, ok := plain.V.(string)
	if !ok {
		return "", errors.New("the passthrough value is not a string")
	}
	return label, nil
}

// errNoCiphertext is a stored record missing a field the plan seals.
var errNoCiphertext = errors.New("encrypt: the record has no ciphertext for a sealed field")

// errNoContext is a stored record missing its context field.
var errNoContext = errors.New("encrypt: the record has no value for its context field")

// errNoEQL is a stored record missing the EQL value of a field that names
// an EQL type.
var errNoEQL = errors.New("encrypt: the record has no EQL value for a field that names an EQL type")

// open decrypts records under the keyset opts names. When opts names a
// context, open refuses a record whose stored context field names another,
// before any key is retrieved. The audit metadata in opts is sent with
// every data-key request.
func (c *Client) open(ctx context.Context, opts callOptions, p *record.Plan, records []record.Sealed) ([]record.Source, error) {
	trees := make([]any, len(records))
	for i, rec := range records {
		tree := make(map[string]any, len(p.Fields)+1)
		if p.ContextField != "" {
			// The stored context is what every field opens under: it
			// crosses as the passthrough it was stored as.
			outputs, ok := rec[p.ContextField]
			if !ok || outputs.Context == "" {
				return nil, fmt.Errorf("%w: row %d, field %q", errNoContext, i, p.ContextField)
			}
			tree[p.ContextField] = map[string]any{string(record.Passthrough): value.Plain{V: outputs.Context}}
		}
		for _, f := range p.Fields {
			if !f.HasCiphertext() {
				continue
			}
			outputs, ok := rec[f.Name]
			if !ok && f.Null == record.SQLNull {
				// It was nil, and nothing was stored: the engine opens it
				// as nil.
				continue
			}
			if f.IsTarget() {
				if !ok || outputs.EQL == nil {
					return nil, fmt.Errorf("%w: row %d, field %q", errNoEQL, i, f.Name)
				}
				// The EQL value rides as a passthrough byte node, the shape
				// the engine stored it in; opening it runs the EQL type's own
				// decryption on the ciphertext inside the JSON.
				tree[f.Name] = map[string]any{record.EQLKey: value.Plain{V: append([]byte(nil), outputs.EQL...)}}
				continue
			}
			if !ok || outputs.Ciphertext == nil {
				return nil, fmt.Errorf("%w: row %d, field %q", errNoCiphertext, i, f.Name)
			}
			tree[f.Name] = map[string]any{string(record.Ciphertext): Ciphertext(outputs.Ciphertext)}
		}
		trees[i] = tree
	}
	return c.openTree(ctx, opts, p, trees)
}

// openTree owns the shared transport, opening and typed-row validation path.
func (c *Client) openTree(ctx context.Context, opts callOptions, p *record.Plan, trees []any) ([]record.Source, error) {
	encodedTree, err := marshalCipherText(trees)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	return c.openEncoded(ctx, opts, p, encodedTree, len(trees))
}

// openEncoded opens a batch already in the transport codec: rows is how
// many records the batch holds, so the answer can be held to it. The tree
// encoder refuses a repeated key, so a test that needs one feeds this
// directly, and the guest's decoder is what refuses it.
func (c *Client) openEncoded(ctx context.Context, call callOptions, p *record.Plan, encodedTree []byte, rows int) ([]record.Source, error) {
	encodedPlan, err := frame.Marshal(p.Wire())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := call.marshal()
	if err != nil {
		return nil, err
	}
	out, err := c.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.decryptRecord, buf(encodedTree), buf(encodedPlan), buf(opts))
	})
	if err != nil {
		return nil, err
	}
	// The output is plaintext: decode, then wipe the transport copy.
	defer wipe(out)
	decoded, err := guest.DecodeAnswer("se_decrypt_record", out)
	if err != nil {
		return nil, err
	}
	// The answer is decrypted plaintext. So an error names the position of
	// a value in the answer, and never the kind of the value.
	items, ok := decoded.([]any)
	if !ok {
		return nil, guest.BadAnswer("se_decrypt_record", errors.New("it is not a list of records"))
	}
	if len(items) != rows {
		return nil, guest.BadAnswer("se_decrypt_record", countMismatch("records", len(items), rows))
	}
	order := make([]string, 0, len(p.Fields)+1)
	if p.ContextField != "" {
		order = append(order, p.ContextField)
	}
	for _, f := range p.Fields {
		if f.HasCiphertext() {
			order = append(order, f.Name)
		}
	}
	sources := make([]record.Source, len(items))
	for i, item := range items {
		obj, ok := item.(value.Object)
		if !ok {
			return nil, guest.BadAnswer("se_decrypt_record", fmt.Errorf("record %d is not a map of fields", i))
		}
		if len(obj) != len(order) {
			return nil, guest.BadAnswer("se_decrypt_record", fmt.Errorf("record %d has %d fields, expected %d", i, len(obj), len(order)))
		}
		for j, f := range obj {
			if f.Key != order[j] {
				return nil, guest.BadAnswer("se_decrypt_record", fmt.Errorf("record %d field %d is %q, expected %q", i, j, f.Key, order[j]))
			}
		}
		src := make(record.Source, len(obj))
		for _, f := range obj {
			src[f.Key] = f.Value
		}
		for _, f := range p.Fields {
			if _, ok := src[f.Name]; !ok && f.HasCiphertext() {
				// An index-only field has no ciphertext to open and comes
				// back as nothing; every sealed or target field must.
				return nil, guest.BadAnswer("se_decrypt_record", fmt.Errorf("record %d lacks field %q", i, f.Name))
			}
		}
		sources[i] = src
	}
	return sources, nil
}

// locateTermFailure names the row, field and index behind an ErrTerm from a
// record call. The guest's error says what was wrong with the term but not
// which value or field it came from, so the host asks the engine again, one
// term at a time, which costs no key request: a term derives locally. A
// stored value is never refused for its text (text with no token is stored
// as the empty filter), so a term failure on a record is the scheme refusing
// the value's kind under that index. derive asks the query path, which does
// refuse text with no token, so that one refusal is skipped here: it cannot
// be why the record failed. derive refuses a match index with options, so
// no failure there is located. The record call's error comes back as it
// is. p is the plan without this cipher's extension. derive adds the
// extension.
func (cph *Cipher) locateTermFailure(ctx context.Context, p *record.Plan, rows []record.Source, err error) error {
	for i, row := range rows {
		for _, f := range p.Fields {
			for _, o := range f.Outputs {
				if !o.IsTerm() {
					continue
				}
				if _, derr := cph.derive(ctx, p, f.Name, o, row[f.Name]); errors.Is(derr, ErrTerm) && !queryOnlyRefusal(o, derr) {
					return fmt.Errorf("%w: value %d, field %q: the engine derives no %s term for this value", err, i, f.Name, indexWord(o))
				}
			}
		}
	}
	return err
}

// queryOnlyRefusal reports whether derr is the one term refusal the query
// path makes and the record path does not: match text that cuts no token,
// which a record stores as the empty filter.
func queryOnlyRefusal(o record.Output, derr error) bool {
	var d *Diagnostic
	return o == record.Match && errors.As(derr, &d) && d.Code == emptyTermTextCode
}

// emptyTermTextCode is the stable code of the engine's refusal of match text
// that cuts no token.
const emptyTermTextCode = "stack_encrypt::empty_term_text"

func indexWord(o record.Output) string {
	switch o {
	case record.Equality:
		return "equality"
	case record.Match:
		return "match"
	case record.Ore:
		return "ore"
	case record.Ope:
		return "ope"
	}
	return string(o)
}

// The adapter reports the same source semantics as the engine, even when it
// can refuse the row before encoding it. Seal preserves this diagnostic chain.
// The location is the field alone, as the engine names it for a record.
func sourceDiagnostic(reason, field, message string) error {
	return &Diagnostic{Code: "stack_encrypt::dynamic_source", Message: message,
		Fields: map[string]any{"reason": reason, "field": field, "location": []any{field}}}
}

// countMismatch returns the problem with an answer that has the wrong
// number of items. The parameter what is the plural name of the items,
// such as "rows". The answer has got items, and the caller sent want
// items. The caller passes the problem to guest.BadAnswer.
func countMismatch(what string, got, want int) error {
	return fmt.Errorf("the number of %s is %d, not the %d that were sent", what, got, want)
}
