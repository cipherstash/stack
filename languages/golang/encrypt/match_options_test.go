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

// The options MatchOptions returns are a copy: a change to them changes
// no plan built from the index.
func TestMatchOptionsReturnsACopy(t *testing.T) {
	idx := encrypt.Match(encrypt.MatchNgram(4), encrypt.MatchDowncase(false), encrypt.MatchShortWords(true), encrypt.MatchK(6), encrypt.MatchM(2048))
	got, err := idx.MatchOptions()
	if err != nil {
		t.Fatal(err)
	}
	got.Tokenizer.Ngram, *got.Downcase, *got.ShortWords, *got.K, *got.M = 3, true, false, 3, 256
	got.Tokenizer = &record.Tokenizer{Standard: true}

	d := gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, idx)
	checker := plainChecker(t)
	contexts, err := d.Contexts(context.Background(), checker)
	if err != nil {
		t.Fatal(err)
	}
	if contexts == "" {
		t.Fatal("no contexts")
	}
	again, err := idx.MatchOptions()
	if err != nil {
		t.Fatal(err)
	}
	if again.Tokenizer.Standard || again.Tokenizer.Ngram != 4 || *again.Downcase || !*again.ShortWords || *again.K != 6 || *again.M != 2048 {
		t.Fatalf("a change to the returned options reached the index: %+v", again)
	}
}

// plainChecker is a checker over the guest without the EQL types, or a
// skip when it is not built.
func plainChecker(t *testing.T) *encrypt.Checker {
	t.Helper()
	wasm, err := encrypt.PlainGuest()
	if errors.Is(err, encrypt.ErrGuestNotBuilt) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	checker, err := encrypt.NewCheckerOver(context.Background(), wasm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = checker.Close() })
	return checker
}

// An option given twice, or a nil option, is a mistake only the host can
// see. The declaration reports it when it is built, through Err.
func TestADeclarationReportsARepeatedMatchOption(t *testing.T) {
	cases := []struct {
		name    string
		options []encrypt.MatchOption
		want    string
	}{
		{"k given twice", []encrypt.MatchOption{encrypt.MatchK(6), encrypt.MatchK(6)}, "match option k is given twice"},
		{"two tokenizers", []encrypt.MatchOption{encrypt.MatchStandard(), encrypt.MatchNgram(3)}, "match option tokenizer is given twice"},
		{"a nil option", []encrypt.MatchOption{nil}, "a match option is nil"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx := encrypt.Match(tc.options...)
			if _, err := idx.MatchOptions(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("MatchOptions: %v, want an error containing %q", err, tc.want)
			}
			d := gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, idx)
			if err := d.Err(); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `field "name"`) {
				t.Fatalf("Err: %v, want an error naming the field and containing %q", err, tc.want)
			}
		})
	}
	if err := gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, nil).Err(); err == nil || !strings.Contains(err.Error(), "an index is nil") {
		t.Fatalf("a nil index: %v", err)
	}
}

// wide is 1 << bits as an int, computed when the test runs. A Go int of 32
// bits holds no such value, so there the shift gives 0. Stack Encrypt
// refuses 0 with the same reason.
func wide(bits uint) int {
	n := 1
	return n << bits
}

// Stack Encrypt checks each option's value, and its refusal names the
// option in its reason and its message. A checker refuses the declaration
// before any call sends the plan. Encrypt refuses it too, and its error
// contains no plaintext.
func TestAWrongMatchOptionIsRefusedByName(t *testing.T) {
	cases := []struct {
		name    string
		options []encrypt.MatchOption
		reason  string
		option  string
	}{
		{"k below 3", []encrypt.MatchOption{encrypt.MatchK(2)}, "match_k", `"k"`},
		{"k above 16", []encrypt.MatchOption{encrypt.MatchK(17)}, "match_k", `"k"`},
		{"a negative k", []encrypt.MatchOption{encrypt.MatchK(-3)}, "match_k", `"k"`},
		{"m not a power of two", []encrypt.MatchOption{encrypt.MatchM(3000)}, "match_m", `"m"`},
		{"m below 32", []encrypt.MatchOption{encrypt.MatchM(16)}, "match_m", `"m"`},
		{"m above 65536", []encrypt.MatchOption{encrypt.MatchM(131072)}, "match_m", `"m"`},
		{"m too wide for 32 bits", []encrypt.MatchOption{encrypt.MatchM(wide(40))}, "match_m", `"m"`},
		{"an n-gram of 0", []encrypt.MatchOption{encrypt.MatchNgram(0)}, "match_tokenizer", `"tokenizer"`},
		{"a negative n-gram", []encrypt.MatchOption{encrypt.MatchNgram(-1)}, "match_tokenizer", `"tokenizer"`},
		// The guest is wasm32, where a usize has 32 bits.
		{"an n-gram the guest cannot read", []encrypt.MatchOption{encrypt.MatchNgram(wide(32))}, "match_tokenizer", `"tokenizer"`},
		{"short words beside the standard tokenizer", []encrypt.MatchOption{encrypt.MatchStandard(), encrypt.MatchShortWords(true)}, "match_short_words", `"short_words"`},
		{"short words beside 2-grams", []encrypt.MatchOption{encrypt.MatchNgram(2), encrypt.MatchShortWords(true)}, "match_short_words", `"short_words"`},
	}
	checker := plainChecker(t)
	c := deterministicEQLClient(t)
	ctx := context.Background()
	const secret = "a private name"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := gensupport.Declare("profiles").EncryptIndex("name", gensupport.String, encrypt.Match(tc.options...))
			if err := d.Err(); err != nil {
				t.Fatalf("the host refused a value Stack Encrypt checks: %v", err)
			}
			_, early := d.Contexts(ctx, checker)
			_, err := gensupport.NewField[string](d, "name").Encrypt(ctx, c.DefaultKeyset(), secret)
			for when, err := range map[string]error{"the checker": early, "Encrypt": err} {
				var diagnostic *encrypt.Diagnostic
				if !errors.Is(err, encrypt.ErrEncoding) || !errors.As(err, &diagnostic) {
					t.Fatalf("%s: %v, want an encoding diagnostic", when, err)
				}
				if diagnostic.Reason() != tc.reason || diagnostic.Field() != "name" {
					t.Fatalf("%s: reason %q, field %q; want %q on \"name\"", when, diagnostic.Reason(), diagnostic.Field(), tc.reason)
				}
				if !strings.Contains(err.Error(), tc.option) {
					t.Fatalf("%s: %v, want the option %s named", when, err, tc.option)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("%s: the error contains the plaintext: %v", when, err)
				}
			}
		})
	}
}
