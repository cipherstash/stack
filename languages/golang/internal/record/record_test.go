package record

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

func users() *Plan {
	return &Plan{Context: []string{"users"}, Fields: []Field{
		{Name: "age", Kind: Uint32, Outputs: []Output{Ciphertext, Equality, Ore}},
		{Name: "email", Kind: String, Outputs: []Output{Ciphertext, Equality, Match}},
		{Name: "notes", Kind: String, Outputs: []Output{Ciphertext}},
	}}
}

func TestWireIsTheFixturesPlan(t *testing.T) {
	p := users()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	wire := p.Wire()
	want := value.Object{
		{Key: "age", Value: value.Object{
			{Key: "context", Value: []any{"users", "age"}},
			{Key: "outputs", Value: []any{"c", "eq", "ore"}},
			{Key: "type", Value: "uint32"},
		}},
		{Key: "email", Value: value.Object{
			{Key: "context", Value: []any{"users", "email"}},
			{Key: "outputs", Value: []any{"c", "eq", "match"}},
			{Key: "type", Value: "string"},
		}},
		{Key: "notes", Value: value.Object{
			{Key: "context", Value: []any{"users", "notes"}},
			{Key: "outputs", Value: []any{"c"}},
			{Key: "type", Value: "string"},
		}},
	}
	if !reflect.DeepEqual(wire, want) {
		t.Fatalf("Wire = %#v", wire)
	}
	if _, err := frame.Marshal(wire); err != nil {
		t.Fatal(err)
	}
}

func TestExtensionNestsToTheLeftAndIdentityReplacesTheName(t *testing.T) {
	p := &Plan{Context: []string{"documents", "v2"}, Extension: []any{uint64(7), "eu"}, Fields: []Field{{Name: "medicare_number", Identity: "medicare_no", Outputs: []Output{Ciphertext}}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	got := p.FieldContext(p.Fields[0])
	want := []any{[]any{[]any{"documents", "v2", "medicare_no"}, uint64(7)}, "eu"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FieldContext = %#v", got)
	}
	if p.Descriptor(p.Fields[0]) != "documents/v2/medicare_no" {
		t.Fatalf("Descriptor = %q", p.Descriptor(p.Fields[0]))
	}
	// An untyped field carries no "type" key.
	if spec := p.Wire()[0].Value.(value.Object); len(spec) != 2 {
		t.Fatalf("untyped field spec = %#v", spec)
	}
	// A byte part is copied.
	buf := []byte("eu")
	q := &Plan{Context: []string{"a"}, Extension: []any{buf}, Fields: []Field{{Name: "f", Outputs: []Output{Ciphertext}}}}
	ctx := q.FieldContext(q.Fields[0])
	buf[0] = 'X'
	if string(ctx.([]any)[1].([]byte)) != "eu" {
		t.Fatal("the extension aliases the caller's buffer")
	}
}

func TestTargetFieldWiresItsTypeInsteadOfOutputs(t *testing.T) {
	p := &Plan{Context: []string{"users"}, Fields: []Field{
		{Name: "email", Kind: String, Target: "TextEq"},
		{Name: "notes", Kind: String, Outputs: []Output{Ciphertext}},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if !p.Fields[0].IsTarget() || !p.Fields[0].HasCiphertext() || p.Fields[1].IsTarget() {
		t.Fatal("a target field is one, and is opened; a sealed field is not a target")
	}
	want := value.Object{
		{Key: "email", Value: value.Object{
			{Key: "context", Value: []any{"users", "email"}},
			{Key: "target", Value: "TextEq"},
			{Key: "type", Value: "string"},
		}},
		{Key: "notes", Value: value.Object{
			{Key: "context", Value: []any{"users", "notes"}},
			{Key: "outputs", Value: []any{"c"}},
			{Key: "type", Value: "string"},
		}},
	}
	if wire := p.Wire(); !reflect.DeepEqual(wire, want) {
		t.Fatalf("Wire = %#v", wire)
	}
	both := &Plan{Context: []string{"users"}, Fields: []Field{{Name: "email", Target: "TextEq", Outputs: []Output{Ciphertext}}}}
	if err := both.Validate(); err == nil {
		t.Fatal("a field with a target and outputs was accepted")
	}
	// An EQL column is a table and a column: a two-segment context leaves
	// the target field no column, and the refusal names the field — before
	// the guest is asked.
	// It gives the number of segments and leaves out the context's value.
	deep := &Plan{Context: []string{"app", "marker-users"}, Fields: []Field{{Name: "email", Kind: String, Target: "TextEq"}}}
	if err := deep.Validate(); err == nil || !strings.Contains(err.Error(), `field "email"`) || !strings.Contains(err.Error(), "has 2 segments") || strings.Contains(err.Error(), "marker-users") {
		t.Fatalf("a target under app/marker-users: %v", err)
	}
	// A scope and a binding come after the column, so a target field takes
	// both. The EQL value stores the column alone.
	scoped := &Plan{Context: []string{"users"}, Extension: []any{uint64(7)}, Bind: []any{uint64(9)}, Fields: []Field{{Name: "email", Kind: String, Target: "TextEq"}}}
	if err := scoped.Validate(); err != nil {
		t.Fatalf("a target under a scope and a binding: %v", err)
	}
	// The same context seals a plain field as before.
	plain := &Plan{Context: []string{"app", "users"}, Fields: []Field{{Name: "email", Kind: String, Outputs: []Output{Ciphertext}}}}
	if err := plain.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRefusals(t *testing.T) {
	one := func(f Field) *Plan { return &Plan{Context: []string{"users"}, Fields: []Field{f}} }
	cases := map[string]*Plan{
		"no context":                {Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"bad segment":               {Context: []string{"users/x"}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"no field":                  {Context: []string{"users"}},
		"no name":                   one(Field{Outputs: []Output{Ciphertext}}),
		"name twice":                {Context: []string{"users"}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}, {Name: "a", Outputs: []Output{Ciphertext}}}},
		"identity twice":            {Context: []string{"users"}, Fields: []Field{{Name: "a", Identity: "x", Outputs: []Output{Ciphertext}}, {Name: "b", Identity: "x", Outputs: []Output{Ciphertext}}}},
		"identity not plain":        one(Field{Name: "a", Identity: "1x", Outputs: []Output{Ciphertext}}),
		"unknown kind":              one(Field{Name: "a", Kind: "integer", Outputs: []Output{Ciphertext}}),
		"no output":                 one(Field{Name: "a"}),
		"unknown output":            one(Field{Name: "a", Outputs: []Output{"json"}}),
		"output twice":              one(Field{Name: "a", Kind: Uint32, Outputs: []Output{Equality, Equality}}),
		"bad extension part":        {Context: []string{"users"}, Extension: []any{1.5}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"bad binding part":          {Context: []string{"users"}, Bind: []any{1.5}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"empty text binding":        {Context: []string{"users"}, Bind: []any{""}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"empty bytes binding":       {Context: []string{"users"}, Bind: []any{[]byte{}}, Fields: []Field{{Name: "a", Outputs: []Output{Ciphertext}}}},
		"field named bind":          one(Field{Name: "bind", Outputs: []Output{Ciphertext}}),
		"field named context_field": one(Field{Name: "context_field", Outputs: []Output{Ciphertext}}),
		"name is not a label":       one(Field{Name: "b64:x", Outputs: []Output{Ciphertext}}),
		"indexed and untyped":       one(Field{Name: "a", Outputs: []Output{Ciphertext, Equality}}),
		"index alone untyped":       one(Field{Name: "a", Outputs: []Output{Ope}}),
	}
	for name, p := range cases {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A sealed-only field needs no kind; an indexed one is refused with the
	// field and the term named.
	if err := one(Field{Name: "notes", Outputs: []Output{Ciphertext}}).Validate(); err != nil {
		t.Errorf("a sealed-only untyped field: %v", err)
	}
	err := one(Field{Name: "age", Outputs: []Output{Ciphertext, Ore}}).Validate()
	if err == nil || !strings.Contains(err.Error(), `field "age"`) || !strings.Contains(err.Error(), "ore term") {
		t.Errorf("an indexed untyped field: err = %v, want the field and the term named", err)
	}
	// A repeated output is refused for the repetition: the field is typed,
	// so the untyped rule cannot be what refuses it.
	err = one(Field{Name: "a", Kind: Uint32, Outputs: []Output{Equality, Equality}}).Validate()
	if err == nil || !strings.Contains(err.Error(), "asked for twice") {
		t.Errorf("an output asked for twice: err = %v, want the repeated output named", err)
	}
}

func TestParseContext(t *testing.T) {
	got, err := ParseContext("documents/v2/body")
	if err != nil || !reflect.DeepEqual(got, []string{"documents", "v2", "body"}) {
		t.Fatalf("ParseContext = %v, %v", got, err)
	}
	for _, bad := range []string{"", "users/", "/users", "users//email", "b64:x", "1users", "-x", "a(b)", "a\u200bb"} {
		if _, err := ParseContext(bad); err == nil {
			t.Errorf("ParseContext(%q) accepted", bad)
		}
	}
	// The refusal names the segment by its index, and leaves out the
	// context's value.
	if _, err := ParseContext("tenants/marker-tenant("); err == nil || !strings.Contains(err.Error(), "segment 1") || strings.Contains(err.Error(), "marker-tenant") {
		t.Fatalf("ParseContext of a reserved character: %v", err)
	}
	if err := CheckSegment("x/y"); err == nil || !strings.Contains(err.Error(), "separator") {
		t.Fatalf("CheckSegment: %v", err)
	}
}

// A target with options is the object {"name", "options"}, with only the
// options set; a target with none is its name.
func TestWireGivesATargetItsOptions(t *testing.T) {
	sealed := false
	p := &Plan{Context: []string{"users"}, Fields: []Field{
		{Name: "profile", Kind: JSON, Target: "JsonSearch", Null: SQLNull, TargetOptions: &TargetOptions{SealedRoot: &sealed, Ordered: []string{"$.age"}}},
		{Name: "prefs", Kind: JSON, Target: "JsonSearch", Null: SQLNull, TargetOptions: &TargetOptions{}},
		{Name: "notes", Kind: JSON, Target: "JsonSearch"},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	wire := p.Wire()
	target := func(i int) any { return wire[i].Value.(value.Object)[1].Value }
	want := value.Object{{Key: "name", Value: "JsonSearch"}, {Key: "options", Value: value.Object{
		{Key: "sealed_root", Value: false}, {Key: "ordered", Value: []any{"$.age"}},
	}}}
	if !reflect.DeepEqual(target(0), want) {
		t.Fatalf("target = %#v", target(0))
	}
	if !reflect.DeepEqual(target(1), value.Object{{Key: "name", Value: "JsonSearch"}, {Key: "options", Value: value.Object{}}}) {
		t.Fatalf("empty options = %#v", target(1))
	}
	if target(2) != "JsonSearch" {
		t.Fatalf("no options = %#v", target(2))
	}
	if typ := wire[0].Value.(value.Object)[2]; typ.Key != "type" || typ.Value != "json" {
		t.Fatalf("type = %#v", typ)
	}
	bad := &Plan{Context: []string{"users"}, Fields: []Field{{Name: "a", Kind: String, Outputs: []Output{Ciphertext}, TargetOptions: &TargetOptions{}}}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "no target") {
		t.Fatalf("options with no target: %v", err)
	}
	noTarget := &Plan{Context: []string{"users"}, Fields: []Field{{Name: "profile", Kind: JSON, Outputs: []Output{Ciphertext}}}}
	if err := noTarget.Validate(); err == nil || !strings.Contains(err.Error(), `"profile" is a JSON document and names no target`) {
		t.Fatalf("a json field with no target: %v", err)
	}
	if !JSON.Known() {
		t.Fatal("json is a kind")
	}
	if !UUID.Known() || UUID != "uuid" {
		t.Fatal("uuid is a kind, named uuid")
	}
	if Kind("guid").Known() {
		t.Fatal("guid is not a kind")
	}
}

// Ordered paths group by the array their last wildcard names, each one a
// member of an element of it; a path with no member below a wildcard, or
// one that crosses another array, is none.
func TestElementArraysGroupOrderedPathsByTheirLastWildcard(t *testing.T) {
	o := &TargetOptions{Ordered: []string{
		"$.age",
		"$.extra.contacts[*].relationship",
		"$.tags[*]",
		"$.extra.contacts[*].calls",
		"$.orders[*].lines[*].sku",
		"$.orders[*].lines[*].qty.units",
		"$.visits[*].stops[2]",
		"$.m[*][*].x",
		`$["a b"][*].c`,
	}}
	want := []ElementArray{
		{Path: "$.extra.contacts[*]", Members: []string{"relationship", "calls"}},
		{Path: "$.orders[*].lines[*]", Members: []string{"sku", "qty.units"}},
		{Path: "$.m[*][*]", Members: []string{"x"}},
	}
	if got := o.ElementArrays(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ElementArrays = %+v, want %+v", got, want)
	}
	if got := (*TargetOptions)(nil).ElementArrays(); got != nil {
		t.Fatalf("nil options: %+v", got)
	}
}

// A match index with options is the one-entry object {"match": {...}} in
// the field's outputs. The object contains only the options given, in the
// order of stack-encrypt's form.
func TestWireWritesMatchOptionsAsAnObject(t *testing.T) {
	yes, no := true, false
	k, m := 6, 2048
	p := &Plan{Context: []string{"profiles"}, Fields: []Field{
		{Name: "name", Kind: String, Outputs: []Output{Ciphertext, Match}, Match: &MatchOptions{
			Tokenizer: &Tokenizer{Ngram: 3}, Downcase: &yes, ShortWords: &yes, K: &k, M: &m,
		}},
		{Name: "title", Kind: String, Outputs: []Output{Match}, Match: &MatchOptions{Tokenizer: &Tokenizer{Standard: true}, Downcase: &no}},
		{Name: "notes", Kind: String, Outputs: []Output{Ciphertext, Match}, Match: &MatchOptions{}},
	}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	wire := p.Wire()
	outputs := func(i int) any { return wire[i].Value.(value.Object)[1].Value }
	want := []any{"c", value.Object{{Key: "match", Value: value.Object{
		{Key: "tokenizer", Value: value.Object{{Key: "ngram", Value: int64(3)}}},
		{Key: "downcase", Value: true},
		{Key: "short_words", Value: true},
		{Key: "k", Value: int64(6)},
		{Key: "m", Value: int64(2048)},
	}}}}
	if !reflect.DeepEqual(outputs(0), want) {
		t.Fatalf("EQL's options: outputs = %#v", outputs(0))
	}
	want = []any{value.Object{{Key: "match", Value: value.Object{
		{Key: "tokenizer", Value: "standard"},
		{Key: "downcase", Value: false},
	}}}}
	if !reflect.DeepEqual(outputs(1), want) {
		t.Fatalf("the standard tokenizer: outputs = %#v", outputs(1))
	}
	if !reflect.DeepEqual(outputs(2), []any{"c", value.Object{{Key: "match", Value: value.Object{}}}}) {
		t.Fatalf("no option set: outputs = %#v", outputs(2))
	}
	if _, err := frame.Marshal(wire); err != nil {
		t.Fatal(err)
	}
}

// A plan with no match options writes the bytes it wrote before a plan
// could carry them.
func TestAPlanWithNoMatchOptionsWritesTheSameBytes(t *testing.T) {
	encoded, err := frame.Marshal(users().Wire())
	if err != nil {
		t.Fatal(err)
	}
	const want = "f10300000003000000616765f10300000007000000636f6e74657874f0020000000a0500000075736572730a03000000616765070000006f757470757473f0030000000a01000000630a0200000065710a030000006f726504000000747970650a0600000075696e74333205000000656d61696cf10300000007000000636f6e74657874f0020000000a0500000075736572730a05000000656d61696c070000006f757470757473f0030000000a01000000630a0200000065710a050000006d6174636804000000747970650a06000000737472696e67050000006e6f746573f10300000007000000636f6e74657874f0020000000a0500000075736572730a050000006e6f746573070000006f757470757473f0010000000a010000006304000000747970650a06000000737472696e67"
	if got := hex.EncodeToString(encoded); got != want {
		t.Fatalf("the plan's bytes changed:\n got  %s\n want %s", got, want)
	}
}

// Validate refuses what only the host can see: a tokenizer that names both
// forms, and match options on a field with no match index. It leaves each
// option's value to stack-encrypt. stack-encrypt names the option it
// refuses.
func TestValidateChecksWhatOnlyTheHostCanSee(t *testing.T) {
	both := &Plan{Context: []string{"profiles"}, Fields: []Field{{Name: "name", Kind: String, Outputs: []Output{Ciphertext, Match},
		Match: &MatchOptions{Tokenizer: &Tokenizer{Standard: true, Ngram: 3}}}}}
	if err := both.Validate(); err == nil || !strings.Contains(err.Error(), `field "name"`) || !strings.Contains(err.Error(), "match option tokenizer") {
		t.Errorf("both tokenizers: %v", err)
	}
	noMatch := &Plan{Context: []string{"profiles"}, Fields: []Field{{Name: "name", Kind: String, Outputs: []Output{Ciphertext, Equality}, Match: &MatchOptions{}}}}
	if err := noMatch.Validate(); err == nil || !strings.Contains(err.Error(), "no match index") {
		t.Errorf("match options and no match index: %v", err)
	}
	target := &Plan{Context: []string{"profiles"}, Fields: []Field{{Name: "name", Kind: String, Target: "TextMatch", Match: &MatchOptions{}}}}
	if err := target.Validate(); err == nil || !strings.Contains(err.Error(), "no match index") {
		t.Errorf("match options on a target field: %v", err)
	}
	k, m := 2, 100
	values := &Plan{Context: []string{"profiles"}, Fields: []Field{{Name: "name", Kind: String, Outputs: []Output{Ciphertext, Match},
		Match: &MatchOptions{Tokenizer: &Tokenizer{Ngram: 0}, K: &k, M: &m}}}}
	if err := values.Validate(); err != nil {
		t.Errorf("Validate refused a value stack-encrypt checks: %v", err)
	}
}

// Clone shares no pointer with the options it copies.
func TestMatchOptionsCloneSharesNothing(t *testing.T) {
	if (*MatchOptions)(nil).Clone() != nil {
		t.Fatal("the clone of nil is not nil")
	}
	yes, k, m := true, 6, 2048
	o := &MatchOptions{Tokenizer: &Tokenizer{Ngram: 3}, Downcase: &yes, ShortWords: &yes, K: &k, M: &m}
	c := o.Clone()
	if !reflect.DeepEqual(o, c) {
		t.Fatalf("Clone = %+v, want %+v", c, o)
	}
	c.Tokenizer.Ngram, *c.Downcase, *c.ShortWords, *c.K, *c.M = 4, false, false, 3, 256
	if o.Tokenizer.Ngram != 3 || !*o.Downcase || !*o.ShortWords || *o.K != 6 || *o.M != 2048 {
		t.Fatalf("a change to the clone reached the original: %+v", o)
	}
	if empty := (&MatchOptions{}).Clone(); !reflect.DeepEqual(empty, &MatchOptions{}) {
		t.Fatalf("Clone of no option set = %+v", empty)
	}
}
