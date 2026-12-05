package encrypt_test

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/encrypt/eql"
	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/gensupport"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// eqlMatchIndex is a match index under the options of EQL's match types
// (eql-bindings' EqlMatch): 3-grams, lower case, short words, k = 6 and
// m = 2048.
func eqlMatchIndex() encrypt.Index {
	return encrypt.Match(
		encrypt.MatchNgram(3),
		encrypt.MatchDowncase(true),
		encrypt.MatchShortWords(true),
		encrypt.MatchK(6),
		encrypt.MatchM(2048),
	)
}

// positions is the set of a match term's filter positions.
func positions(t *testing.T, term encrypt.MatchTerm) map[int]bool {
	t.Helper()
	list, err := term.Positions()
	if err != nil {
		t.Fatal(err)
	}
	set := make(map[int]bool, len(list))
	for _, p := range list {
		set[int(p)] = true
	}
	return set
}

func sorted(set map[int]bool) []int { return slices.Sorted(maps.Keys(set)) }

// A field with a match index under EQL's options stores the filter that
// EQL's TextMatch stores for the same text. Its query term is the filter in
// TextMatch's query. Both fields are declared with the public API and
// sealed through the deterministic guest with the EQL types.
func TestAMatchIndexUnderEQLsOptionsGivesTextMatchsFilter(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	plain := gensupport.NewField[string](gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, eqlMatchIndex()), "name")
	typed := gensupport.NewField[string](gensupport.Declare("profiles").EncryptInto("name", gensupport.String, "TextMatch"), "name")

	for _, text := range []string{"Ada Lovelace", "Mike Ng", "Ng"} {
		stored, err := plain.Encrypt(ctx, cipher, text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		want, err := typed.Encrypt(ctx, cipher, text)
		if err != nil {
			t.Fatalf("%q through TextMatch: %v", text, err)
		}
		if got, want := sorted(positions(t, stored.Match)), sorted(bloom(t, want.EQL)); !slices.Equal(got, want) {
			t.Errorf("%q: the stored filter is %v, and TextMatch stores %v", text, got, want)
		}

		query, err := gensupport.Matches(ctx, plain, cipher, text)
		if err != nil {
			t.Fatalf("%q: query: %v", text, err)
		}
		wantQuery, err := gensupport.EQLMatches[eql.TextMatchQuery](ctx, typed, cipher, text)
		if err != nil {
			t.Fatalf("%q: TextMatch's query: %v", text, err)
		}
		if got, want := sorted(positions(t, query.Term())), sorted(bloom(t, []byte(wantQuery.Query()))); !slices.Equal(got, want) {
			t.Errorf("%q: the query term is %v, and TextMatch's query holds %v", text, got, want)
		}
	}

	// The query checks its rows under the field's options. "Ng" is a
	// query only with short words on, and it finds the word "Ng" alone.
	query, err := gensupport.Matches(ctx, plain, cipher, "Ng")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := query.Verify(ctx, []string{"Mike Ng", "Nguyen", "Ada Lovelace"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(verified, []bool{true, false, false}) {
		t.Errorf("Verify = %v, want [true false false]", verified)
	}

	// A control: the bare match index cuts another filter. It refuses the
	// query "Ng", because "Ng" cuts no 3-gram.
	bare := gensupport.NewField[string](gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, encrypt.Match()), "name")
	stored, err := bare.Encrypt(ctx, cipher, "Ada Lovelace")
	if err != nil {
		t.Fatal(err)
	}
	withOptions, err := plain.Encrypt(ctx, cipher, "Ada Lovelace")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Equal(sorted(positions(t, stored.Match)), sorted(positions(t, withOptions.Match))) {
		t.Error("the bare match index gave the filter of EQL's options")
	}
	if _, err := gensupport.Matches(ctx, bare, cipher, "Ng"); !errors.Is(err, encrypt.ErrTerm) {
		t.Errorf("the bare match index's query of \"Ng\": %v, want ErrTerm", err)
	}
}

// A field with a bare match index stores the term it stored before: the
// term in the Rust record fixture, under the fixture's seed.
func TestABareMatchIndexStoresTheFixturesTerm(t *testing.T) {
	f := readFixture(t)
	seed, err := hex.DecodeString(f.KeySource.Seed)
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed: %v (%d bytes)", err, len(seed))
	}
	c, err := encrypt.NewDeterministicClient(context.Background(), [32]byte(seed))
	if errors.Is(err, encrypt.ErrDeterministicGuestNotBuilt) || errors.Is(err, encrypt.ErrGuestNotBuilt) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	email := gensupport.NewField[string](gensupport.Declare("users").EncryptIndex("email", gensupport.String, encrypt.Equality, encrypt.Match()), "email")
	out, err := email.Encrypt(context.Background(), c.DefaultKeyset(), f.Plaintext.Email)
	if err != nil {
		t.Fatal(err)
	}
	want := hexField(t, f.Records["lowering"], "email", "match")
	if hex.EncodeToString(out.Match) != hex.EncodeToString(want) {
		t.Fatalf("match term = %x\nthe fixture's   %x", []byte(out.Match), want)
	}
}

// Each option a program gives reaches the index's options, and Match with
// none has none: the plan then writes the bare word.
func TestMatchOptionsReachTheIndex(t *testing.T) {
	if options, err := encrypt.Match().MatchOptions(); options != nil || err != nil {
		t.Fatalf("Match() = %+v, %v; want no options", options, err)
	}
	options, err := eqlMatchIndex().MatchOptions()
	if err != nil {
		t.Fatal(err)
	}
	if options.Tokenizer == nil || options.Tokenizer.Standard || options.Tokenizer.Ngram != 3 ||
		options.Downcase == nil || !*options.Downcase ||
		options.ShortWords == nil || !*options.ShortWords ||
		options.K == nil || *options.K != 6 ||
		options.M == nil || *options.M != 2048 {
		t.Fatalf("EQL's options = %+v", options)
	}
	standard, err := encrypt.Match(encrypt.MatchStandard()).MatchOptions()
	if err != nil || standard.Tokenizer == nil || !standard.Tokenizer.Standard || standard.Downcase != nil || standard.K != nil {
		t.Fatalf("Match(MatchStandard()) = %+v, %v", standard, err)
	}
	for _, idx := range []encrypt.Index{encrypt.Equality, encrypt.Ore, encrypt.Ope} {
		if options, err := idx.MatchOptions(); options != nil || err != nil {
			t.Errorf("%s has match options %+v, %v", idx, options, err)
		}
	}
	if eqlMatchIndex().Output() != record.Match || eqlMatchIndex().String() != "match" {
		t.Fatalf("a match index with options is %s, %s", eqlMatchIndex().Output(), eqlMatchIndex())
	}
}

// A wrong option, or one given twice, is refused, and the error names the
// option. The declaration that contains it is refused before a value is
// read, so the error contains no plaintext.
func TestAWrongMatchOptionIsRefusedByName(t *testing.T) {
	cases := []struct {
		name    string
		options []encrypt.MatchOption
		want    string
	}{
		{"k below 3", []encrypt.MatchOption{encrypt.MatchK(2)}, "match option k"},
		{"k above 16", []encrypt.MatchOption{encrypt.MatchK(17)}, "match option k"},
		{"m not a power of two", []encrypt.MatchOption{encrypt.MatchM(3000)}, "match option m"},
		{"m below 32", []encrypt.MatchOption{encrypt.MatchM(16)}, "match option m"},
		{"m above 65536", []encrypt.MatchOption{encrypt.MatchM(131072)}, "match option m"},
		{"an n-gram of 0", []encrypt.MatchOption{encrypt.MatchNgram(0)}, "match option tokenizer"},
		{"short words beside the standard tokenizer", []encrypt.MatchOption{encrypt.MatchStandard(), encrypt.MatchShortWords(true)}, "match option short_words"},
		{"short words beside 2-grams", []encrypt.MatchOption{encrypt.MatchNgram(2), encrypt.MatchShortWords(true)}, "match option short_words"},
		{"k given twice", []encrypt.MatchOption{encrypt.MatchK(6), encrypt.MatchK(6)}, "match option k is given twice"},
		{"two tokenizers", []encrypt.MatchOption{encrypt.MatchStandard(), encrypt.MatchNgram(3)}, "match option tokenizer is given twice"},
		{"a nil option", []encrypt.MatchOption{nil}, "a match option is nil"},
	}
	c := deterministicEQLClient(t)
	ctx := context.Background()
	const secret = "a private name"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx := encrypt.Match(tc.options...)
			if _, err := idx.MatchOptions(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("MatchOptions: %v, want an error containing %q", err, tc.want)
			}
			field := gensupport.NewField[string](gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, idx), "name")
			_, err := field.Encrypt(ctx, c.DefaultKeyset(), secret)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `field "name"`) {
				t.Fatalf("Encrypt: %v, want an error naming the field and containing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("the error holds the plaintext: %v", err)
			}
		})
	}
}

// The host refuses a set of match options exactly when stack-encrypt does.
// record.Plan.Validate checks each set. The guest's se_plan_check checks
// the same plan, with no host check first.
func TestTheHostRefusesTheMatchOptionsTheEngineRefuses(t *testing.T) {
	wasm, err := encrypt.PlainGuest()
	if errors.Is(err, encrypt.ErrGuestNotBuilt) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	checker, err := encrypt.NewCheckerOver(ctx, wasm)
	if err != nil {
		t.Fatal(err)
	}
	defer checker.Close()

	yes, no := true, false
	n := func(v int) *int { return &v }
	ngram := func(length int) *record.Tokenizer { return &record.Tokenizer{Ngram: length} }
	standard := &record.Tokenizer{Standard: true}
	cases := []struct {
		name    string
		options record.MatchOptions
		ok      bool
	}{
		{"none set", record.MatchOptions{}, true},
		{"EQL's", record.MatchOptions{Tokenizer: ngram(3), Downcase: &yes, ShortWords: &yes, K: n(6), M: n(2048)}, true},
		{"standard", record.MatchOptions{Tokenizer: standard}, true},
		{"standard, short words off", record.MatchOptions{Tokenizer: standard, ShortWords: &no}, true},
		{"1-grams", record.MatchOptions{Tokenizer: ngram(1)}, true},
		{"0-grams", record.MatchOptions{Tokenizer: ngram(0)}, false},
		{"a negative n-gram", record.MatchOptions{Tokenizer: ngram(-1)}, false},
		{"short words, default tokenizer", record.MatchOptions{ShortWords: &yes}, true},
		{"short words, 3-grams", record.MatchOptions{Tokenizer: ngram(3), ShortWords: &yes}, true},
		{"short words, 2-grams", record.MatchOptions{Tokenizer: ngram(2), ShortWords: &yes}, false},
		{"short words, standard", record.MatchOptions{Tokenizer: standard, ShortWords: &yes}, false},
		{"no downcase", record.MatchOptions{Downcase: &no}, true},
		{"k 3", record.MatchOptions{K: n(3)}, true},
		{"k 16", record.MatchOptions{K: n(16)}, true},
		{"k 2", record.MatchOptions{K: n(2)}, false},
		{"k 17", record.MatchOptions{K: n(17)}, false},
		{"k negative", record.MatchOptions{K: n(-3)}, false},
		{"m 32", record.MatchOptions{M: n(32)}, true},
		{"m 65536", record.MatchOptions{M: n(65536)}, true},
		{"m 16", record.MatchOptions{M: n(16)}, false},
		{"m 48", record.MatchOptions{M: n(48)}, false},
		{"m 131072", record.MatchOptions{M: n(131072)}, false},
		{"m 0", record.MatchOptions{M: n(0)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := tc.options
			plan := &record.Plan{Context: []string{"profiles"}, Fields: []record.Field{
				{Name: "name", Kind: record.String, Outputs: []record.Output{record.Ciphertext, record.Match}, Match: &options},
			}}
			hostErr := plan.Validate()
			encoded, err := frame.Marshal(plan.Wire())
			if err != nil {
				t.Fatal(err)
			}
			engineErr := checker.CheckFrameForTest(ctx, encoded)
			if (hostErr == nil) != tc.ok || (engineErr == nil) != tc.ok {
				t.Fatalf("host: %v; engine: %v; want accepted = %v from both", hostErr, engineErr, tc.ok)
			}
		})
	}
}
