package encrypt_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/cipherstash/vitaminc/bindings/go/vcvalue"

	"github.com/cipherstash/stack/languages/golang/encrypt/transcode"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// A spike, not for merging. A query value has no ciphertext, so the value
// a Go type builds must equal Rust's in every byte.

// queryCase is one query, and the value Rust's EQL type built for it.
type queryCase struct {
	Type     string `json:"type"`
	Table    string `json:"table"`
	Column   string `json:"column"`
	Operator string `json:"operator"`
	Input    string `json:"input"`
	Rust     string `json:"rust_json"`
}

func TestGoTypesBuildTheEQLQueryValuesRustBuilds(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	emailEQL := &record.Plan{
		Context: []string{"users"},
		Fields:  []record.Field{{Name: "email", Kind: record.String, Target: "TextEq"}},
	}
	emailPlain := vcvalue.Object{{Key: "email", Value: vcvalue.Object{
		{Key: "context", Value: []any{"users", "email"}},
		{Key: "outputs", Value: []any{"c", "eq"}},
		{Key: "type", Value: "string"},
	}}}
	nameEQL := &record.Plan{
		Context: []string{"profiles"},
		Fields:  []record.Field{{Name: "name", Kind: record.String, Target: "TextMatch"}},
	}

	var cases []queryCase

	// Equality.
	for _, email := range []string{"bob@example.com", "alice@example.com"} {
		rust, err := cipher.QueryTerm(ctx, emailEQL, "email", "eq", email)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := cipher.QueryTermWire(ctx, emailPlain, "email", "eq", email)
		if err != nil {
			t.Fatal(err)
		}
		if plain.Encoding != "bytes" || len(plain.Terms) != 1 || rust.Encoding != "eql" || len(rust.Terms) != 1 {
			t.Fatalf("answers: plain %+v, rust %+v", plain, rust)
		}
		built, err := json.Marshal(transcode.TextEqQueryOf("users", "email", plain.Terms[0]))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(built, rust.Terms[0]) {
			t.Errorf("eq %q:\n go   %s\n rust %s", email, built, rust.Terms[0])
		}
		cases = append(cases, queryCase{"TextEqQuery", "users", "email", "eq", email, string(rust.Terms[0])})
	}

	// Match. The stored filter of this name is what each query must find.
	tree, err := cipher.SealWire(ctx, namePlan(eqlMatchIndex), nameRows([]string{"Ada Lovelace"}))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := transcode.Decode(tree, transcode.Seq[transcode.TextMatch](nameVisitor{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Ada", "lovelace", "Ada Lovelace", "Li"} {
		rust, err := cipher.QueryTerm(ctx, nameEQL, "name", "matches", text)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := cipher.QueryTermWire(ctx, namePlan(eqlMatchIndex), "name", "matches", text)
		if err != nil {
			t.Fatal(err)
		}
		query, err := transcode.TextMatchQueryOf("profiles", "name", plain.Terms[0])
		if err != nil {
			t.Fatal(err)
		}
		built, err := json.Marshal(query)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(built, rust.Terms[0]) {
			t.Errorf("matches %q:\n go   %s\n rust %s", text, built, rust.Terms[0])
		}
		contained := true
		for _, position := range query.BF {
			contained = contained && slices.Contains(stored[0].BF, position)
		}
		if want := text != "Li"; contained != want {
			t.Errorf("matches %q: found in the stored filter = %v, want %v", text, contained, want)
		}
		t.Logf("matches %q: %d positions in the query, %d in the stored filter of \"Ada Lovelace\"", text, len(query.BF), len(stored[0].BF))
		cases = append(cases, queryCase{"TextMatchQuery", "profiles", "name", "matches", text, string(rust.Terms[0])})
	}

	// A control: a query under the plan's default options is another filter.
	underDefaults, err := cipher.QueryTermWire(ctx, namePlan("match"), "name", "matches", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	underEQL, err := cipher.QueryTermWire(ctx, namePlan(eqlMatchIndex), "name", "matches", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(underDefaults.Terms[0], underEQL.Terms[0]) {
		t.Fatal("the default match options gave EQL's query filter")
	}

	// Text that cuts no token: both paths refuse it inside the guest.
	_, rustErr := cipher.QueryTerm(ctx, nameEQL, "name", "matches", "")
	_, plainErr := cipher.QueryTermWire(ctx, namePlan(eqlMatchIndex), "name", "matches", "")
	t.Logf("empty query text: rust %v; plain plan %v", rustErr, plainErr)
	if rustErr == nil || plainErr == nil {
		t.Error("a query with no token was answered")
	}

	if os.Getenv("SPIKE_UPDATE_VECTOR") == "1" {
		out, err := json.MarshalIndent(map[string]any{
			"comment": "A spike's test vector. Query values that Rust's EQL types built under the Go binding's test seed. A binding must build the same bytes.",
			"queries": cases,
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("transcode/testdata/queries.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
