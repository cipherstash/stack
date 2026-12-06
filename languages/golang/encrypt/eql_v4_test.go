package encrypt_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/encrypt/internal/testusers"
)

// The EQL v4 types the engine produces besides TextEq, sealed through
// generated code over the deterministic guest build with the EQL types:
// each Go field type reaches its v4 type's own plan, and the values open
// back to what went in. PostgreSQL sees these values through the Rust
// suite: TestV4RowsMatchTheCommittedFixture commits them to
// v4_rows.json, and packages/eql/tests/encryption inserts that file into
// eql_v4 columns and queries it.

var profiles = []testusers.Profile{
	{ID: 1, Visits: 3, Balance: 1234567890123, Active: true, Ratio: 0.5, Score: 2.25, Note: "a private note", Name: "alice", Age: 42, Rank: 7, Weight: 1.5, Price: 9.75, Email: "alice@example.com"},
	{ID: 2, Visits: 0, Balance: -1, Active: false, Ratio: -1.5, Score: 0, Note: "", Name: "bob smith", Age: 42, Rank: -7, Weight: -1.5, Price: 0, Email: "bob@example.com"},
}

func fixturePath(name string) string {
	return filepath.Join("..", "..", "..", "packages", "eql", "tests", "encryption", "fixtures", name)
}

// keysOf is the sorted top-level keys of an EQL value. It also checks the
// envelope: version 4, and the table and column the value was stored under.
func keysOf(t *testing.T, column string, value []byte) string {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(value, &raw); err != nil {
		t.Fatalf("the EQL value is not JSON: %v: %s", err, value)
	}
	if string(raw["v"]) != "4" {
		t.Errorf("v = %s, want 4: %s", raw["v"], value)
	}
	var i struct{ T, C string }
	if err := json.Unmarshal(raw["i"], &i); err != nil || i.T != "profiles" || i.C != column {
		t.Errorf("i = %s, want {\"t\":\"profiles\",\"c\":%q}", raw["i"], column)
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// stored is each sealed field of an encrypted profile by column.
func stored(e testusers.EncryptedProfile) map[string][]byte {
	return map[string][]byte{
		"visits":  e.Visits,
		"balance": e.Balance,
		"active":  e.Active,
		"ratio":   e.Ratio,
		"score":   e.Score,
		"note":    e.Note,
		"name":    e.Name,
		"age":     e.Age,
		"rank":    e.Rank,
		"weight":  e.Weight,
		"price":   e.Price,
		"email":   e.Email,
	}
}

func TestV4FieldsSealToTheirEQLTypesAndOpenBack(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	encrypted, err := testusers.EncryptProfile(ctx, cipher, profiles)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"visits":  "c,i,v",
		"balance": "c,i,v",
		"active":  "c,i,v",
		"ratio":   "c,i,v",
		"score":   "c,i,v",
		"note":    "c,i,v",
		"name":    "bf,c,i,v",
		"age":     "c,hm,i,v",
		"rank":    "c,hm,i,v",
		"weight":  "c,hm,i,v",
		"price":   "c,hm,i,v",
		"email":   "c,hm,i,v",
	}
	for i, e := range encrypted {
		for column, value := range stored(e) {
			if got := keysOf(t, column, value); got != want[column] {
				t.Errorf("row %d %s: keys %s, want %s", i, column, got, want[column])
			}
		}
	}

	decrypted, err := testusers.DecryptProfile(ctx, cipher, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	for i := range profiles {
		if decrypted[i] != profiles[i] {
			t.Errorf("row %d: %+v, want %+v", i, decrypted[i], profiles[i])
		}
	}
}

// A TextMatch field stores text that cuts no match token (one letter, an
// empty string, or separators alone) with the empty filter, as a
// TextSearch field does: a match filter is built the same way in every
// type. The value opens to the text that went in. A Matches query of such
// text is refused (TestV4QueriesMatchTheRustFixture).
func TestV4TextMatchStoresTextThatCutsNoToken(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	short := []testusers.Profile{
		{ID: 1, Name: "A", Email: "a@example.com"},
		{ID: 2, Name: "", Email: "b@example.com"},
		{ID: 3, Name: "  ", Email: "c@example.com"},
	}
	encrypted, err := testusers.EncryptProfile(ctx, cipher, short)
	if err != nil {
		t.Fatalf("storing text that cuts no token in a TextMatch: %v", err)
	}
	for i, e := range encrypted {
		keys, terms := keysAndTerms(t, e.Name)
		if keys != "bf,c,i,v" {
			t.Errorf("stored keys for %q %s, want bf,c,i,v", short[i].Name, keys)
		}
		if string(terms["bf"]) != "[]" {
			t.Errorf("stored filter for %q is %s, want []", short[i].Name, terms["bf"])
		}
	}
	decrypted, err := testusers.DecryptProfile(ctx, cipher, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	for i := range short {
		if decrypted[i] != short[i] {
			t.Errorf("row %d: %+v, want %+v", i, decrypted[i], short[i])
		}
	}
}

// bloom is the set of filter positions in a TextMatch value or query.
func bloom(t *testing.T, value []byte) map[int]bool {
	t.Helper()
	var v struct {
		BF []int `json:"bf"`
	}
	if err := json.Unmarshal(value, &v); err != nil {
		t.Fatal(err)
	}
	set := make(map[int]bool, len(v.BF))
	for _, p := range v.BF {
		set[p] = true
	}
	return set
}

func subset(a, b map[int]bool) bool {
	for p := range a {
		if !b[p] {
			return false
		}
	}
	return true
}

func TestV4QueriesMatchTheRustFixture(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	raw, err := os.ReadFile(fixturePath("v4_queries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Table string
		Name  struct {
			Plaintext string
			Query     string
		}
		Age struct {
			Plaintext int32
			Query     string
		}
		Rank struct {
			Plaintext int64
			Query     string
		}
		Weight struct {
			Plaintext float32
			Query     string
		}
		Price struct {
			Plaintext float64
			Query     string
		}
		Email struct {
			Plaintext string
			Query     string
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Table != "profiles" {
		t.Fatalf("the fixture's table changed: %q", fixture.Table)
	}

	// Byte for byte what eql-bindings' own dispatch derived under the same
	// index key: the Go field runs its v4 type's plan and no other.
	name, err := testusers.ProfileFields.Name.Matches(ctx, cipher, fixture.Name.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if string(name.Query()) != fixture.Name.Query {
		t.Errorf("Name.Matches = %s\nwant             %s", name.Query(), fixture.Name.Query)
	}
	equality := []struct {
		field string
		query func() ([]byte, error)
		want  string
	}{
		{"Age", func() ([]byte, error) {
			return testusers.ProfileFields.Age.Eq(ctx, cipher, fixture.Age.Plaintext)
		}, fixture.Age.Query},
		{"Rank", func() ([]byte, error) {
			return testusers.ProfileFields.Rank.Eq(ctx, cipher, fixture.Rank.Plaintext)
		}, fixture.Rank.Query},
		{"Weight", func() ([]byte, error) {
			return testusers.ProfileFields.Weight.Eq(ctx, cipher, fixture.Weight.Plaintext)
		}, fixture.Weight.Query},
		{"Price", func() ([]byte, error) {
			return testusers.ProfileFields.Price.Eq(ctx, cipher, fixture.Price.Plaintext)
		}, fixture.Price.Query},
		{"Email", func() ([]byte, error) {
			return testusers.ProfileFields.Email.Eq(ctx, cipher, fixture.Email.Plaintext)
		}, fixture.Email.Query},
	}
	for _, eq := range equality {
		got, err := eq.query()
		if err != nil {
			t.Fatal(err)
		}
		if eq.want == "" || string(got) != eq.want {
			t.Errorf("%s.Eq = %s\nwant     %s", eq.field, got, eq.want)
		}
	}

	// And a stored value holds every filter bit of a query for text it
	// contains, which is what `@@` tests, and not those of text it lacks.
	// The first is a property of the filter. The second is not: a Bloom
	// filter can cover an absent needle's bits by chance, and "zzz" and
	// "bob" are clear of it under testSeed and the pinned configuration
	// only, so a change to either can flip them with no bug behind it.
	encrypted, err := testusers.EncryptProfile(ctx, cipher, profiles[:1])
	if err != nil {
		t.Fatal(err)
	}
	all := bloom(t, encrypted[0].Name)
	for needle, contained := range map[string]bool{"alice": true, "LIC": true, "zzz": false, "bob": false} {
		q, err := testusers.ProfileFields.Name.Matches(ctx, cipher, needle)
		if err != nil {
			t.Fatal(err)
		}
		if got := subset(bloom(t, q.Query()), all); got != contained {
			t.Errorf("%q in %q: %v, want %v", needle, profiles[0].Name, got, contained)
		}
		// Verify decides on the decrypted text, under TextMatch's own
		// tokenizer, whatever the filter says. Verify takes any decrypted
		// values, so the page also holds the case the tokenizer folds and
		// text holding every 3-gram of the needle out of order.
		names := []string{profiles[0].Name, profiles[1].Name, strings.ToUpper(needle), scrambled(needle)}
		verified, err := q.Verify(ctx, names)
		if err != nil {
			t.Fatal(err)
		}
		for i, name := range names {
			if want := holdsTrigrams(name, needle); verified[i] != want {
				t.Errorf("Verify(%q) over %q = %v, want %v", needle, name, verified[i], want)
			}
		}
	}

	// The fetch is sized from the twin's bits: with no measured histogram a
	// data plan states no prior, so no finite fetch is promised.
	q, err := testusers.ProfileFields.Name.Matches(ctx, cipher, "alice")
	if err != nil {
		t.Fatal(err)
	}
	limit, err := q.TargetLimit(ctx, 10, encrypt.Stats{Rows: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if rows, bounded := limit.Rows(); bounded {
		t.Errorf("TargetLimit with no histogram = %d, want unbounded", rows)
	}
	limit, err = q.TargetLimit(ctx, 10, encrypt.Stats{Rows: 1000, Histogram: []encrypt.Bucket{{Bits: 60, Rows: 1000}}})
	if err != nil {
		t.Fatal(err)
	}
	if rows, bounded := limit.Rows(); !bounded || rows < 10 {
		t.Errorf("TargetLimit with a histogram = %d (bounded %v), want at least 10", rows, bounded)
	}

	// A needle that cuts no token (one letter, or none) has no filter bits,
	// and an empty filter would be a subset of every row's: the engine
	// refuses it.
	for _, short := range []string{"", "a"} {
		if q, err := testusers.ProfileFields.Name.Matches(ctx, cipher, short); err == nil {
			t.Errorf("Name.Matches(%q) = %s, want a refusal", short, q)
		}
	}
	// A two-letter word is a token of its own in EQL v4's match types, so a
	// two-letter surname is a query, and Verify keeps the rows holding it as
	// a word.
	ng, err := testusers.ProfileFields.Name.Matches(ctx, cipher, "Ng")
	if err != nil {
		t.Fatalf("Name.Matches(%q): %v", "Ng", err)
	}
	if ok, err := ng.Verify(ctx, []string{"Ng", "Mike Ng", "Nguyen"}); err != nil || !ok[0] || !ok[1] || ok[2] {
		t.Errorf("Verify(Ng, Mike Ng, Nguyen) = %v, %v, want true, true, false", ok, err)
	}
	// A query of three characters or more keeps no two-letter word. So a
	// name typed in part finds the longer name too.
	mikeNg, err := testusers.ProfileFields.Name.Matches(ctx, cipher, "Mike Ng")
	if err != nil {
		t.Fatalf("Name.Matches(%q): %v", "Mike Ng", err)
	}
	if ok, err := mikeNg.Verify(ctx, []string{"Mike Ng", "Mike Nguyen", "Ng"}); err != nil || !ok[0] || !ok[1] || ok[2] {
		t.Errorf("Verify(Mike Ng, Mike Nguyen, Ng) = %v, %v, want true, true, false", ok, err)
	}
}

// rowsFixture is v4_rows.json: the profiles above as the generated code seals
// them under the deterministic guest and testSeed. The Rust suite opens them
// with stack-kms's DeterministicSource over the same seed, and inserts and
// queries them in PostgreSQL.
type rowsFixture struct {
	Comment string `json:"_comment"`
	// Producer is set only on the rows the exchange hands to the other
	// runner; the committed fixtures carry none.
	Producer *rowsProducer `json:"producer,omitempty"`
	Seed     string        `json:"seed"`
	Table    string        `json:"table"`
	Rows     []fixtureRow  `json:"rows"`
}

// rowsProducer says who sealed an exchanged rows file: the SDK and its
// version, the backend and engine it ran, and the EQL schema the rows are
// stored as. A consumer refuses rows its own language wrote.
type rowsProducer struct {
	Language   string         `json:"language"`
	SDK        string         `json:"sdk"`
	SDKVersion string         `json:"sdk_version"`
	Backend    string         `json:"backend"`
	Engine     exchangeEngine `json:"engine"`
	Schema     string         `json:"schema"`
}

type fixtureRow struct {
	ID        int64                      `json:"id"`
	Plaintext fixturePlain               `json:"plaintext"`
	Stored    map[string]json.RawMessage `json:"stored"`
}

type fixturePlain struct {
	Visits  int32   `json:"visits"`
	Balance int64   `json:"balance"`
	Active  bool    `json:"active"`
	Ratio   float32 `json:"ratio"`
	Score   float64 `json:"score"`
	Note    string  `json:"note"`
	Name    string  `json:"name"`
	Age     int32   `json:"age"`
	Rank    int64   `json:"rank"`
	Weight  float32 `json:"weight"`
	Price   float64 `json:"price"`
	Email   string  `json:"email"`
}

// TestV4RowsMatchTheCommittedFixture checks the committed v4_rows.json
// against what the generated code seals today. The deterministic guest
// derives every data key from the seed, so the envelopes and the terms
// (`bf`) are the same every run; the AEAD nonce inside each `c` is random,
// so `c` is not. The test therefore compares everything but `c`, and opens
// the committed `c` values with today's code.
//
// EQL_UPDATE_FIXTURES rewrites the file only when something other than the
// ciphertexts moved, so a regeneration that changes nothing leaves no diff.
// EQL_V4_ROWS_OUT names a file to write today's rows to, ciphertexts and
// all: CI hands it to the Rust suite (EQL_V4_ROWS), so the ciphertexts the
// Go SDK seals now are opened by Rust, not only the committed ones.
func TestV4RowsMatchTheCommittedFixture(t *testing.T) {
	c := deterministicEQLClient(t)
	encrypted, err := testusers.EncryptProfile(context.Background(), c.DefaultKeyset(), profiles)
	if err != nil {
		t.Fatal(err)
	}
	fixture := rowsFixture{
		Comment: "Profile rows sealed by the Go SDK's generated code over the deterministic EQL guest with the seed below; the Rust suite opens and queries them. Regenerate with EQL_UPDATE_FIXTURES=1 go test ./encrypt -run TestV4Rows, do not edit. After regenerating, run pnpm run code:fix.",
		Seed:    string(testSeed[:]),
		Table:   "profiles",
	}
	for i, e := range encrypted {
		p := profiles[i]
		row := fixtureRow{
			ID:        p.ID,
			Plaintext: plainOf(p),
			Stored:    map[string]json.RawMessage{},
		}
		for column, value := range stored(e) {
			row.Stored[column] = json.RawMessage(value)
		}
		fixture.Rows = append(fixture.Rows, row)
	}
	rendered, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	rendered = append(rendered, '\n')
	if out := os.Getenv("EQL_V4_ROWS_OUT"); out != "" {
		// The rows handed to the Rust suite say who sealed them; the
		// committed file does not.
		exchanged := fixture
		sdk, version := exchangeSDK()
		exchanged.Comment = "Profile rows sealed by the Go SDK's generated code over the deterministic EQL guest with the seed below, for the Rust suite to open. Written by this run; never committed."
		exchanged.Producer = &rowsProducer{
			Language: "go", SDK: sdk, SDKVersion: version, Backend: "wasi",
			Engine: exchangeGuestEngine(t, "stack_encrypt_guest_eql_deterministic.wasm"),
			Schema: "eql_v4",
		}
		data, err := json.MarshalIndent(exchanged, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := fixturePath("v4_rows.json")
	var committed rowsFixture
	committedBytes, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(committedBytes, &committed)
	}
	same := err == nil && bytes.Equal(withoutCiphertexts(t, committed), withoutCiphertexts(t, fixture))
	if os.Getenv("EQL_UPDATE_FIXTURES") != "" {
		if same {
			t.Logf("%s: unchanged beyond the ciphertexts; left as it is", path)
		} else {
			if err := os.WriteFile(path, rendered, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: rewritten", path)
			committed, same = fixture, true
		}
	}
	if err != nil && !same {
		t.Fatalf("%v: run with EQL_UPDATE_FIXTURES=1 to write it", err)
	}
	if !same {
		t.Errorf("%s differs from what the generated code seals today beyond the ciphertexts; regenerate it with EQL_UPDATE_FIXTURES=1", path)
	}

	// The committed ciphertexts still open, to the committed plaintexts.
	opensToItsPlaintexts(t, c, committed.Rows)
}

// TestFrozenV4RowsStillOpen holds stored_v4_rows_v1.json, rows the Go SDK
// stored with the next build. Unlike v4_rows.json it is never regenerated:
// nothing writes it. Sealing its plaintexts today must give the same rows
// apart from each `c` (the envelopes and the terms), and its committed `c`
// values must still open to its plaintexts. A failure here means a change
// broke rows already stored; see the README in that directory before
// touching the file.
func TestFrozenV4RowsStillOpen(t *testing.T) {
	raw, err := os.ReadFile(fixturePath("stored_v4_rows_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frozen rowsFixture
	if err := json.Unmarshal(raw, &frozen); err != nil {
		t.Fatal(err)
	}
	if frozen.Seed != string(testSeed[:]) || frozen.Table != "profiles" || len(frozen.Rows) == 0 {
		t.Fatalf("the frozen fixture changed shape: seed %q, table %q, %d rows", frozen.Seed, frozen.Table, len(frozen.Rows))
	}
	c := deterministicEQLClient(t)
	in := make([]testusers.Profile, len(frozen.Rows))
	for i, row := range frozen.Rows {
		in[i] = profileOf(row.ID, row.Plaintext)
	}
	encrypted, err := testusers.EncryptProfile(context.Background(), c.DefaultKeyset(), in)
	if err != nil {
		t.Fatal(err)
	}
	today := rowsFixture{Comment: frozen.Comment, Seed: frozen.Seed, Table: frozen.Table}
	for i, e := range encrypted {
		row := fixtureRow{ID: frozen.Rows[i].ID, Plaintext: frozen.Rows[i].Plaintext, Stored: map[string]json.RawMessage{}}
		for column, value := range stored(e) {
			row.Stored[column] = json.RawMessage(value)
		}
		today.Rows = append(today.Rows, row)
	}
	if !bytes.Equal(withoutCiphertexts(t, frozen), withoutCiphertexts(t, today)) {
		t.Errorf("sealing the frozen rows' plaintexts today stores different envelopes or terms: a change broke stored rows. Do not regenerate stored_v4_rows_v1.json")
	}
	opensToItsPlaintexts(t, c, frozen.Rows)
}

// withPrefix is an EQL value with the prefix of its `c` replaced by
// prefix. The base64 after the prefix does not change.
func withPrefix(t *testing.T, value []byte, prefix string) []byte {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(value, &raw); err != nil {
		t.Fatal(err)
	}
	var c string
	if err := json.Unmarshal(raw["c"], &c); err != nil {
		t.Fatal(err)
	}
	body, ok := strings.CutPrefix(c, "stack-encrypt:1:")
	if !ok {
		t.Fatalf("c does not start with stack-encrypt:1: %q", c)
	}
	renamed, err := json.Marshal(prefix + body)
	if err != nil {
		t.Fatal(err)
	}
	raw["c"] = renamed
	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withPrefixes is a profile with the prefix of every column's `c`
// replaced by prefix.
func withPrefixes(t *testing.T, e testusers.EncryptedProfile, prefix string) testusers.EncryptedProfile {
	t.Helper()
	return testusers.EncryptedProfile{
		ID:      e.ID,
		Visits:  withPrefix(t, e.Visits, prefix),
		Balance: withPrefix(t, e.Balance, prefix),
		Active:  withPrefix(t, e.Active, prefix),
		Ratio:   withPrefix(t, e.Ratio, prefix),
		Score:   withPrefix(t, e.Score, prefix),
		Note:    withPrefix(t, e.Note, prefix),
		Name:    withPrefix(t, e.Name, prefix),
		Age:     withPrefix(t, e.Age, prefix),
		Rank:    withPrefix(t, e.Rank, prefix),
		Weight:  withPrefix(t, e.Weight, prefix),
		Price:   withPrefix(t, e.Price, prefix),
		Email:   withPrefix(t, e.Email, prefix),
	}
}

// A stored value whose `c` starts with `rc:1:` opens to the same
// plaintext as the value with `stack-encrypt:1:` and the same base64.
// A new value is still written with `stack-encrypt:1:`, and any other
// prefix is refused.
func TestV4ValuesUnderTheRCPrefixOpen(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	encrypted, err := testusers.EncryptProfile(ctx, cipher, profiles)
	if err != nil {
		t.Fatal(err)
	}
	renamed := make([]testusers.EncryptedProfile, len(encrypted))
	for i, e := range encrypted {
		for column, value := range stored(e) {
			var env struct{ C string }
			if err := json.Unmarshal(value, &env); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(env.C, "stack-encrypt:1:") {
				t.Errorf("row %d %s: a new value is not written with stack-encrypt:1: %q", i, column, env.C)
			}
		}
		renamed[i] = withPrefixes(t, e, "rc:1:")
	}
	decrypted, err := testusers.DecryptProfile(ctx, cipher, renamed)
	if err != nil {
		t.Fatal(err)
	}
	for i := range profiles {
		if decrypted[i] != profiles[i] {
			t.Errorf("row %d under rc:1: opens to %+v, want %+v", i, decrypted[i], profiles[i])
		}
	}

	// The frozen rows, renamed in memory: the committed file does not
	// change.
	raw, err := os.ReadFile(fixturePath("stored_v4_rows_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frozen rowsFixture
	if err := json.Unmarshal(raw, &frozen); err != nil {
		t.Fatal(err)
	}
	if len(frozen.Rows) == 0 {
		t.Fatal("the frozen fixture has no rows")
	}
	for _, row := range frozen.Rows {
		for column, value := range row.Stored {
			row.Stored[column] = json.RawMessage(withPrefix(t, value, "rc:1:"))
		}
	}
	opensToItsPlaintexts(t, c, frozen.Rows)

	for _, prefix := range []string{"xx:1:", "rc:2:", "stack-encrypt:2:", "RC:1:", ""} {
		other := encrypted[0]
		other.Email = withPrefix(t, other.Email, prefix)
		if _, err := testusers.DecryptProfile(ctx, cipher, []testusers.EncryptedProfile{other}); err == nil {
			t.Errorf("a value under %q opened", prefix)
		} else if !strings.Contains(err.Error(), "unsupported EQL ciphertext producer or version") {
			t.Errorf("a value under %q is refused with %v", prefix, err)
		}
	}
}

// TestV4RowsTheRustSuiteSealedOpenInGo is the other direction of the fresh
// exchange: rows the Rust suite sealed with eql-bindings' typed targets
// (EQL_V4_RUST_ROWS names the file its rows_rust_seals_open_in_the_go_sdk
// test wrote in this run) open through the generated code to the
// plaintexts Rust sealed, and each equality column's stored term is the
// term the generated query derives for its plaintext. The variable is set
// by the exchange task; without it there is nothing to open, so the test
// skips, and the task counts that as a failure.
func TestV4RowsTheRustSuiteSealedOpenInGo(t *testing.T) {
	path := os.Getenv("EQL_V4_RUST_ROWS")
	if path == "" {
		t.Skip("EQL_V4_RUST_ROWS is not set; the exchange task provides the rows the Rust suite sealed")
	}
	var fresh rowsFixture
	readConformanceJSON(t, path, &fresh)
	if fresh.Seed != string(testSeed[:]) || fresh.Table != "profiles" || len(fresh.Rows) == 0 {
		t.Fatalf("the Rust-sealed rows are not this fixture's shape: seed %q, table %q, %d rows", fresh.Seed, fresh.Table, len(fresh.Rows))
	}
	// A misrouted file, the Go SDK's own rows included, is refused.
	if p := fresh.Producer; p == nil || p.Language != "rust" || p.Backend != "native" || p.SDK != "eql-bindings" || p.SDKVersion == "" ||
		p.Engine.Name != "stack-encrypt" || p.Engine.Version == nil || p.Schema != "eql_v4" {
		t.Fatalf("the rows are not the Rust suite's: producer %+v", fresh.Producer)
	}
	ctx := context.Background()
	c := deterministicEQLClient(t)
	cipher := c.DefaultKeyset()
	columns := make([]string, 0, len(stored(testusers.EncryptedProfile{})))
	for column := range stored(testusers.EncryptedProfile{}) {
		columns = append(columns, column)
	}
	sort.Strings(columns)
	for _, row := range fresh.Rows {
		for _, column := range columns {
			value, ok := row.Stored[column]
			if !ok {
				t.Fatalf("row %d: no %s", row.ID, column)
			}
			keysOf(t, column, value)
		}
	}
	// Decrypted values, never ciphertext bytes: each column opens to what
	// Rust sealed.
	opensToItsPlaintexts(t, c, fresh.Rows)
	// Query semantics: the `hm` term Rust stored for an equality column is
	// the one the generated query derives for the same plaintext here.
	for _, row := range fresh.Rows {
		p := row.Plaintext
		queries := map[string]func() ([]byte, error){
			"age":    func() ([]byte, error) { return testusers.ProfileFields.Age.Eq(ctx, cipher, p.Age) },
			"rank":   func() ([]byte, error) { return testusers.ProfileFields.Rank.Eq(ctx, cipher, p.Rank) },
			"weight": func() ([]byte, error) { return testusers.ProfileFields.Weight.Eq(ctx, cipher, p.Weight) },
			"price":  func() ([]byte, error) { return testusers.ProfileFields.Price.Eq(ctx, cipher, p.Price) },
			"email":  func() ([]byte, error) { return testusers.ProfileFields.Email.Eq(ctx, cipher, p.Email) },
		}
		for column, query := range queries {
			derived, err := query()
			if err != nil {
				t.Fatalf("row %d %s: %v", row.ID, column, err)
			}
			if got, want := hmOf(t, derived), hmOf(t, row.Stored[column]); got != want {
				t.Errorf("row %d %s: the query's hm %q is not the stored %q", row.ID, column, got, want)
			}
		}
	}
}

// opensToItsPlaintexts opens each row's committed `c` values with today's
// code and checks them against the row's plaintext.
func opensToItsPlaintexts(t *testing.T, c *encrypt.Client, rows []fixtureRow) {
	t.Helper()
	sealed := make([]testusers.EncryptedProfile, len(rows))
	for i, row := range rows {
		sealed[i] = testusers.EncryptedProfile{
			ID:      row.ID,
			Visits:  []byte(row.Stored["visits"]),
			Balance: []byte(row.Stored["balance"]),
			Active:  []byte(row.Stored["active"]),
			Ratio:   []byte(row.Stored["ratio"]),
			Score:   []byte(row.Stored["score"]),
			Note:    []byte(row.Stored["note"]),
			Name:    []byte(row.Stored["name"]),
			Age:     []byte(row.Stored["age"]),
			Rank:    []byte(row.Stored["rank"]),
			Weight:  []byte(row.Stored["weight"]),
			Price:   []byte(row.Stored["price"]),
			Email:   []byte(row.Stored["email"]),
		}
	}
	opened, err := testusers.DecryptProfile(context.Background(), c.DefaultKeyset(), sealed)
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		if got := plainOf(opened[i]); got != row.Plaintext {
			t.Errorf("row %d opens to %+v, want %+v", row.ID, got, row.Plaintext)
		}
	}
}

// profileOf is the profile a fixture row records.
func profileOf(id int64, p fixturePlain) testusers.Profile {
	return testusers.Profile{
		ID: id, Visits: p.Visits, Balance: p.Balance, Active: p.Active, Ratio: p.Ratio, Score: p.Score,
		Note: p.Note, Name: p.Name, Age: p.Age, Rank: p.Rank, Weight: p.Weight, Price: p.Price, Email: p.Email,
	}
}

// plainOf is a profile's plaintext as the fixture records it.
func plainOf(p testusers.Profile) fixturePlain {
	return fixturePlain{p.Visits, p.Balance, p.Active, p.Ratio, p.Score, p.Note, p.Name, p.Age, p.Rank, p.Weight, p.Price, p.Email}
}

// withoutCiphertexts renders a fixture with every stored value's `c`
// removed: the part of the file that is the same on every run.
func withoutCiphertexts(t *testing.T, f rowsFixture) []byte {
	t.Helper()
	out := f
	out.Rows = nil
	for _, row := range f.Rows {
		stripped := fixtureRow{ID: row.ID, Plaintext: row.Plaintext, Stored: map[string]json.RawMessage{}}
		for column, value := range row.Stored {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(value, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, "c")
			b, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			stripped.Stored[column] = b
		}
		out.Rows = append(out.Rows, stripped)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// holdsTrigrams is TextMatch's verify as a test oracle: the value holds
// every 3-gram of the query, both lower-cased (EqlMatch's options are 3-grams
// with downcasing), and the query cuts at least one.
func holdsTrigrams(value, query string) bool {
	have := map[string]bool{}
	for _, g := range trigrams(strings.ToLower(value)) {
		have[g] = true
	}
	want := trigrams(strings.ToLower(query))
	for _, g := range want {
		if !have[g] {
			return false
		}
	}
	return len(want) > 0
}

func trigrams(s string) []string {
	r := []rune(s)
	var out []string
	for i := 0; i+3 <= len(r); i++ {
		out = append(out, string(r[i:i+3]))
	}
	return out
}

// scrambled holds every 3-gram of s, last first, with a space between them:
// no substring of it is s, and a token test still passes it.
func scrambled(s string) string {
	g := trigrams(s)
	slices.Reverse(g)
	return strings.Join(g, " ")
}
