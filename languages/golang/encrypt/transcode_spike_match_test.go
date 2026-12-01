package encrypt_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/cipherstash/vitaminc/bindings/go/vcvalue"

	"github.com/cipherstash/stack/languages/golang/encrypt/transcode"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// A spike, not for merging. TextEq's term is the same bytes in another
// encoding. A match term is the first one a Go type must decode: EQL
// stores the filter as a list of numbers.

// eqlMatchIndex is the match index under the options EQL's filter is built
// with. eql-bindings fixes them in Rust (EqlMatch). A plan's bare "match"
// means stack-encrypt's defaults, which are other values.
var eqlMatchIndex = vcvalue.Object{{Key: "match", Value: vcvalue.Object{
	{Key: "tokenizer", Value: vcvalue.Object{{Key: "ngram", Value: uint64(3)}}},
	{Key: "downcase", Value: true},
	{Key: "short_words", Value: true},
	{Key: "k", Value: uint64(6)},
	{Key: "m", Value: uint32(2048)},
}}}

// namePlan is a plan in its wire form: the field name, with a ciphertext
// and the match index given.
func namePlan(match any) vcvalue.Object {
	return vcvalue.Object{{Key: "name", Value: vcvalue.Object{
		{Key: "context", Value: []any{"profiles", "name"}},
		{Key: "outputs", Value: []any{"c", match}},
		{Key: "type", Value: "string"},
	}}}
}

func nameRows(names []string) []any {
	rows := make([]any, len(names))
	for i, name := range names {
		rows[i] = vcvalue.Object{{Key: "name", Value: name}}
	}
	return rows
}

// nameVisitor reads a record with the one field name.
type nameVisitor struct {
	transcode.Refuse[transcode.TextMatch]
}

func (nameVisitor) Map(fields *transcode.MapAccess) (transcode.TextMatch, error) {
	var out transcode.TextMatch
	for {
		name, ok, err := fields.NextKey()
		if err != nil || !ok {
			return out, err
		}
		if name != "name" {
			return out, transcode.ErrUnsupportedShape
		}
		if out, err = transcode.NextValue(fields, transcode.TextMatchOf("profiles", "name")); err != nil {
			return out, err
		}
	}
}

func TestAGoTypeBuildsTheEQLMatchValueRustBuilds(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()
	names := []string{"Ada Lovelace", "Grace Hopper", "Ada Lovelace", "Li"}

	// Rust builds the EQL value: the guest runs TextMatch's own plan.
	eqlPlan := &record.Plan{
		Context: []string{"profiles"},
		Fields:  []record.Field{{Name: "name", Kind: record.String, Target: "TextMatch"}},
	}
	sources := make([]record.Source, len(names))
	for i, name := range names {
		sources[i] = record.Source{"name": name}
	}
	fromRust, err := cipher.Seal(ctx, eqlPlan, sources)
	if err != nil {
		t.Fatal(err)
	}

	// Go builds it from the tree, under EQL's match options.
	tree, err := cipher.SealWire(ctx, namePlan(eqlMatchIndex), nameRows(names))
	if err != nil {
		t.Fatal(err)
	}
	fromGo, err := transcode.Decode(tree, transcode.Seq[transcode.TextMatch](nameVisitor{}))
	if err != nil {
		t.Fatal(err)
	}

	goJSON := make([][]byte, len(names))
	for i := range names {
		var rust transcode.TextMatch
		if err := json.Unmarshal(fromRust[i]["name"].EQL, &rust); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(fromGo[i].BF, rust.BF) {
			t.Errorf("row %d: the filters differ:\n go   %v\n rust %v", i, fromGo[i].BF, rust.BF)
		}
		// With Rust's "c" in place of Go's, the two are the same bytes.
		withRustC := fromGo[i]
		withRustC.C = rust.C
		same, err := json.Marshal(withRustC)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(same, fromRust[i]["name"].EQL) {
			t.Errorf("row %d: Go's value is not Rust's bytes:\n go   %s\n rust %s", i, same, fromRust[i]["name"].EQL)
		}
		if goJSON[i], err = json.Marshal(fromGo[i]); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%q has %d positions; %q has %d", names[0], len(fromGo[0].BF), names[3], len(fromGo[3].BF))

	// Rust opens the value Go built, with TextMatch's own decryption.
	asStored := make([]record.Sealed, len(names))
	for i := range names {
		asStored[i] = record.Sealed{"name": {EQL: goJSON[i]}}
	}
	opened, err := cipher.Open(ctx, eqlPlan, asStored)
	if err != nil {
		t.Fatalf("Rust's TextMatch does not open the value Go built: %v", err)
	}
	for i, name := range names {
		if opened[i]["name"] != name {
			t.Errorf("row %d: opened %v", i, opened[i])
		}
	}

	// A control. Under the plan's default match options the filter is
	// another filter, so the options are part of what the Go type needs.
	defaults, err := cipher.SealWire(ctx, namePlan("match"), nameRows(names[:1]))
	if err != nil {
		t.Fatal(err)
	}
	underDefaults, err := transcode.Decode(defaults, transcode.Seq[transcode.TextMatch](nameVisitor{}))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Equal(underDefaults[0].BF, fromGo[0].BF) {
		t.Fatal("the default match options gave EQL's filter")
	}
	t.Logf("under the default options %q has %d positions, not %d", names[0], len(underDefaults[0].BF), len(fromGo[0].BF))

	// Text that cuts no token. Rust's TextMatch refuses it.
	_, rustErr := cipher.Seal(ctx, eqlPlan, []record.Source{{"name": ""}})
	empty, sealErr := cipher.SealWire(ctx, namePlan(eqlMatchIndex), nameRows([]string{""}))
	var decodeErr error
	if sealErr == nil {
		_, decodeErr = transcode.Decode(empty, transcode.Seq[transcode.TextMatch](nameVisitor{}))
	}
	t.Logf("empty text: rust %v; plain plan %v; go type %v", rustErr, sealErr, decodeErr)
	if rustErr == nil {
		t.Error("Rust's TextMatch stored empty text")
	}
	if sealErr == nil && !errors.Is(decodeErr, transcode.ErrNoTokens) {
		t.Errorf("the Go type did not refuse empty text: %v", decodeErr)
	}

	if os.Getenv("SPIKE_UPDATE_VECTOR") == "1" {
		v := map[string]any{
			"comment":  "A spike's test vector. One batch of name rows as the guest returned it, and the TextMatch values a binding builds from it.",
			"names":    names,
			"tree_hex": hex.EncodeToString(tree),
		}
		rows := make([]string, len(goJSON))
		for i, row := range goJSON {
			rows[i] = string(row)
		}
		v["rows_json"] = rows
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("transcode/testdata/name_tree.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
