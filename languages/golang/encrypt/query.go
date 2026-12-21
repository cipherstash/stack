package encrypt

import (
	"context"
	"database/sql/driver"
	"fmt"
	"io"
	"log/slog"
	"math"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// Queries named by operator (ADR-0009; ADR-0007, amended 2026-10-16): the
// guest's se_query_term, se_verify and se_target_limit exports, for
// generated code. A query names a field of a declaration and an operator,
// and the engine picks the index that answers it, or refuses an operator
// the field does not answer as it refuses a mistyped value.

// QueryTerm is the query term the engine derives for one field, an operator
// and its input.
type QueryTerm struct {
	// Operator is the operator the term answers: eq, lt, lte, gt, gte,
	// between or matches.
	Operator string
	// Fidelity is how far the server's answer can be trusted. A
	// [record.Probabilistic] term's rows are checked with [Cipher.Verify]
	// after decrypt, and its fetch sized with [Cipher.TargetLimit].
	Fidelity record.Fidelity
	// Index is the field's index that answers the operator.
	Index record.Output
	// Domain is the PostgreSQL domain the term is cast to, for a field
	// that names an EQL type; "" for a field with indexes, whose terms are
	// bytes.
	Domain string
	// Terms is the term: one, or for between two, the low bound's then the
	// high's. For a field that names an EQL type it is the query value's
	// JSON. Empty when the term is Text.
	Terms [][]byte
	// Encoding says what the term holds: bytes (an index term), eql (an EQL
	// query value's JSON), text (a JSON path's selector or one node's
	// token, in Text[0]) or text_array (a read's tokens, in Text).
	Encoding string
	// Text is the term as text, for the text and text_array encodings: what
	// a document's selector, children, child_count and subtree operators
	// derive. It binds as SQL text, or text[].
	Text []string
}

// Bucket is one bar of a histogram of the stored match filters' set-bit
// counts: Rows rows whose filter sets Bits bits.
type Bucket struct {
	Bits uint32
	Rows uint64
}

// Stats is what [Cipher.TargetLimit] knows of the table: how many rows the
// query scans, how full their stored filters are, and the confidence to
// size the fetch at. None of it is secret: the server holds the filters and
// the catalog holds the row count.
type Stats struct {
	// Rows is the rows the query scans, such as reltuples from pg_class
	// read with a reltuples >= 0 filter. reltuples is -1 for a table never
	// vacuumed or analysed: that is an unknown count, not an empty table,
	// and a count of 0 would promise a fetch of exactly want. While the
	// count is unknown, call no TargetLimit and page with a cursor, or run
	// ANALYZE first.
	Rows uint64
	// Histogram is a measured histogram of the stored filters' set-bit
	// counts. With none, the engine uses the index's declared prior, and
	// a field declared as data has none, so the limit is unbounded.
	Histogram []Bucket
	// Confidence is the probability that the fetch holds the rows wanted
	// when the table has that many; 0 is the engine's default, 99%.
	Confidence float64
}

// wire is the statistics as se_target_limit reads them.
func (s Stats) wire() value.Object {
	out := value.Object{{Key: "rows", Value: s.Rows}}
	if s.Histogram != nil {
		buckets := make([]any, len(s.Histogram))
		for i, b := range s.Histogram {
			buckets[i] = []any{b.Bits, b.Rows}
		}
		out = append(out, value.Field{Key: "histogram", Value: buckets})
	}
	if s.Confidence != 0 {
		out = append(out, value.Field{Key: "confidence", Value: s.Confidence})
	}
	return out
}

// Limit is how many rows a probabilistic query should fetch: a number, or
// unbounded when the statistics say nothing of the stored filters or the
// confidence is not below 1, in which case a caller pages with a cursor.
type Limit struct {
	rows    uint64
	bounded bool
}

// Rows is the rows to fetch, and false when no finite fetch can be
// promised.
func (l Limit) Rows() (uint64, bool) { return l.rows, l.bounded }

// FetchOr is the rows to fetch, or page when no finite fetch can be
// promised, for a caller that pages either way. Never more than
// math.MaxInt64, the largest LIMIT PostgreSQL and database/sql take: a
// larger page is cut to it.
func (l Limit) FetchOr(page uint64) uint64 {
	if l.bounded {
		return l.rows
	}
	return min(page, math.MaxInt64)
}

// QueryTerm derives the query term for one field of the plan, from an
// operator and its input, under the keyset of this cipher. The form of the
// input depends on the operator:
//
//   - For between, the input is a slice of two elements: the low value, then
//     the high value.
//   - For an operator on a document, such as contains, eq_at, or selector,
//     the input is the named inputs of the operator, in order. A JSON value
//     is given as JSON text. Generated code builds this input.
//   - For every other operator, the input is one value.
//
// The engine reads the input as the declared type of the field. The engine
// then finds the index that supports the operator, and derives the term of
// that index under the context of the field. For a field that names an EQL
// type, the engine runs the query of that type.
//
// QueryTerm returns [ErrEncoding], naming the field, in three cases:
//
//   - The field does not support the operator.
//   - The engine does not know the operator.
//   - The value has the wrong type.
//
// QueryTerm returns [ErrTerm] for match text that produces no token. A range
// whose low value is above its high value is not refused. Such a range
// matches no row, as BETWEEN does in SQL.
//
// A query through a cipher with a binding is refused as [ErrEncoding]: a
// binding is in no query context. Three operators prepare a read of a
// document: selector, subtree, and children. A cipher with a binding does
// not refuse them. Their operand derives under the cipher's scopes alone,
// as a query's term does. The read uses the cipher's binding when it opens
// ([Cipher.JSONOpen]).
// No data key is minted. For generated code.
func (cph *Cipher) QueryTerm(ctx context.Context, plan *record.Plan, field, operator string, input any) (QueryTerm, error) {
	p, err := cph.operandPlan(plan, field, operator)
	if err != nil {
		return QueryTerm{}, err
	}
	encodedInput, err := frame.Marshal(input)
	if err != nil {
		return QueryTerm{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	// The input is plaintext: its transport copy is wiped once it is in the
	// guest.
	defer wipe(encodedInput)
	encodedPlan, err := frame.Marshal(p.Wire())
	if err != nil {
		return QueryTerm{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.termCall().marshal()
	if err != nil {
		return QueryTerm{}, err
	}
	out, err := cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.queryTerm, buf(encodedInput), buf(encodedPlan), buf([]byte(field)), buf([]byte(operator)), buf(opts))
	})
	if err != nil {
		return QueryTerm{}, err
	}
	decoded, err := guest.DecodeAnswer("se_query_term", out)
	if err != nil {
		return QueryTerm{}, err
	}
	term, err := parseQueryTerm(decoded)
	if err != nil {
		return QueryTerm{}, guest.BadAnswer("se_query_term", err)
	}
	return term, nil
}

// parseQueryTerm reads se_query_term's object: exactly the keys operator,
// fidelity, index, domain (a string or null), encoding and term, in the
// shapes the engine writes and no other: encoding bytes is a term of bytes
// (a list of two for between) with no domain; eql is bytes (two for
// between_at) with a domain; text is one string; text_array is a list of
// strings, perhaps empty. The operator, fidelity and index take only the
// values the engine writes, as the catalog reader's do.
func parseQueryTerm(decoded any) (QueryTerm, error) {
	obj, ok := decoded.(value.Object)
	if !ok {
		return QueryTerm{}, fmt.Errorf("it is %s, not an object", guest.KindOf(decoded))
	}
	var t QueryTerm
	var shape string
	seen := map[string]bool{}
	for _, f := range obj {
		if seen[f.Key] {
			return QueryTerm{}, fmt.Errorf("key %q twice", f.Key)
		}
		seen[f.Key] = true
		var err error
		switch f.Key {
		case "operator":
			var s string
			if s, err = targetString(f); err == nil {
				t.Operator, err = parseOperatorName(s)
			}
		case "fidelity":
			var s string
			if s, err = targetString(f); err == nil {
				t.Fidelity, err = parseFidelity(s)
			}
		case "index":
			var s string
			if s, err = targetString(f); err == nil {
				t.Index, err = parseOperatorIndex(s)
			}
		case "domain":
			t.Domain, err = targetOptionalString(f)
		case "encoding":
			var s string
			if s, err = targetString(f); err == nil {
				switch s {
				case "bytes", "eql", "text", "text_array":
					t.Encoding = s
				default:
					err = fmt.Errorf("unknown encoding %q", s)
				}
			}
		case "term":
			switch v := f.Value.(type) {
			case []byte:
				t.Terms = [][]byte{v}
				shape = "bytes"
			case string:
				t.Text = []string{v}
				shape = "text"
			case []any:
				shape = "list"
				for _, item := range v {
					switch x := item.(type) {
					case []byte:
						t.Terms = append(t.Terms, x)
					case string:
						t.Text = append(t.Text, x)
					default:
						return QueryTerm{}, fmt.Errorf("a term part is %s", guest.KindOf(item))
					}
				}
				if t.Terms != nil && (len(t.Terms) != 2 || t.Text != nil) {
					return QueryTerm{}, fmt.Errorf("a range of %d terms", len(t.Terms))
				}
				if t.Text == nil && t.Terms == nil {
					// An empty list is a read that sends no token.
					t.Text = []string{}
				}
			default:
				return QueryTerm{}, fmt.Errorf("term is %s", guest.KindOf(f.Value))
			}
		default:
			return QueryTerm{}, fmt.Errorf("unknown key %q", f.Key)
		}
		if err != nil {
			return QueryTerm{}, err
		}
	}
	if len(seen) != 6 {
		return QueryTerm{}, fmt.Errorf("%d keys, not 6", len(seen))
	}
	// The encoding, the term's shape and the domain agree, as the engine
	// writes them.
	var fits bool
	switch t.Encoding {
	case "bytes":
		fits = t.Terms != nil && t.Domain == ""
	case "eql":
		fits = t.Terms != nil && t.Domain != ""
	case "text":
		fits = shape == "text" && t.Domain != ""
	case "text_array":
		fits = shape == "list" && t.Terms == nil && t.Domain != ""
	}
	if !fits {
		return QueryTerm{}, fmt.Errorf("a %s term of %d texts and %d byte strings (a %s), domain set %t", t.Encoding, len(t.Text), len(t.Terms), shape, t.Domain != "")
	}
	return t, nil
}

// Verify reports, for each of a page of decrypted values, whether it really
// matches a probabilistic query: one call into the guest for the page. The
// query is named as it was derived, by the field, the operator and the
// input; the engine cuts the input's tokens again with the field's own
// tokenizer, so nothing here holds a copy of it. A nil value is false. An
// exact operator has nothing to verify and is [ErrEncoding]. Uses no key.
// For generated code.
func (cph *Cipher) Verify(ctx context.Context, plan *record.Plan, field, operator string, input any, values []any) ([]bool, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	encodedInput, err := frame.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	defer wipe(encodedInput)
	if values == nil {
		values = []any{}
	}
	encodedValues, err := frame.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	// The values are decrypted plaintext: wiped once they are in the guest.
	defer wipe(encodedValues)
	encodedPlan, err := frame.Marshal(p.Wire())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	out, err := cph.client.call(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.verify, buf(encodedInput), buf(encodedValues), buf(encodedPlan), buf([]byte(field)), buf([]byte(operator)))
	})
	if err != nil {
		return nil, err
	}
	decoded, err := guest.DecodeAnswer("se_verify", out)
	if err != nil {
		return nil, err
	}
	return parseVerified(decoded, len(values))
}

// parseVerified reads the answer of se_verify. The answer has one boolean
// for each of the count values that the caller sent.
func parseVerified(decoded any, count int) ([]bool, error) {
	list, ok := decoded.([]any)
	if !ok {
		return nil, guest.BadAnswer("se_verify", fmt.Errorf("it is %s, not a list", guest.KindOf(decoded)))
	}
	if len(list) != count {
		return nil, guest.BadAnswer("se_verify", countMismatch("values", len(list), count))
	}
	verified := make([]bool, len(list))
	for i, v := range list {
		b, ok := v.(bool)
		if !ok {
			return nil, guest.BadAnswer("se_verify", fmt.Errorf("answer %d is %s, not a boolean", i, guest.KindOf(v)))
		}
		verified[i] = b
	}
	return verified, nil
}

// TargetLimit is how many rows to fetch so that, at the confidence stats
// names, want of them verify: term is the probabilistic term's bytes as
// [Cipher.QueryTerm] returned them. An exact operator has no fetch to size
// and is [ErrEncoding], as are bytes the field's index would not derive.
// Uses no key. For generated code.
func (cph *Cipher) TargetLimit(ctx context.Context, plan *record.Plan, field, operator string, term []byte, want uint64, stats Stats) (Limit, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return Limit{}, err
	}
	encodedStats, err := frame.Marshal(stats.wire())
	if err != nil {
		return Limit{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	encodedPlan, err := frame.Marshal(p.Wire())
	if err != nil {
		return Limit{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	out, err := cph.client.call(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.limit, buf(term), buf(encodedStats), buf(encodedPlan), buf([]byte(field)), buf([]byte(operator)), scalar(want))
	})
	if err != nil {
		return Limit{}, err
	}
	decoded, err := guest.DecodeAnswer("se_target_limit", out)
	if err != nil {
		return Limit{}, err
	}
	return parseLimit(decoded)
}

// parseLimit reads the answer of se_target_limit. The answer is null when
// there is no bound, or the number of rows.
func parseLimit(decoded any) (Limit, error) {
	switch v := decoded.(type) {
	case nil:
		return Limit{}, nil
	case uint64:
		return Limit{rows: v, bounded: true}, nil
	default:
		return Limit{}, guest.BadAnswer("se_target_limit", fmt.Errorf("it is %s, not a row count or null", guest.KindOf(decoded)))
	}
}

// Range is a between query on a field declared with an order index: the
// term of the low bound and the term of the high bound, both inclusive,
// derived under one context. Its answer is exact, so it has nothing to
// verify. A range binds as two parameters, one for each bound, and each
// bound implements driver.Valuer.
//
// An [OreTerm] does not order as its plaintext under plain byte order: a
// Range of them is compared in Go, with [OreTerm.Compare], not in SQL on a
// byte column. A Range of [OpeTerm] values orders under byte order, so a
// database compares it with no custom operator.
type Range[T OreTerm | OpeTerm] struct {
	// Low is the low bound's term.
	Low T
	// High is the high bound's term.
	High T
}

// MatchQuery is a matches query on a field declared with a match index: the
// term to bind in SQL, and the two questions its probabilistic answer
// leaves, [MatchQuery.Verify] and [MatchQuery.TargetLimit]. The server
// answers a matches query with every row whose stored filter holds the
// query's bits, which can include rows that do not hold the query's text,
// so a caller decrypts the rows it fetched and verifies them.
//
// A MatchQuery keeps the text it was derived from, because Verify cuts that
// text's tokens again in the engine, with the field's own tokenizer: no
// term carries them, as they are plaintext. Go cannot wipe a string, so the
// text stays in memory until the garbage collector reclaims it, as the
// string the caller passed in does. A MatchQuery never prints it: fmt,
// slog and %#v show the field and the term's size only, and the text sits
// behind a pointer, so a verb fmt reports as wrong (%p) or a MatchQuery in
// an unexported struct field, which fmt prints by reflection, shows an
// address.
//
// T is the field's Go type. The zero MatchQuery holds no query, and its
// methods return [ErrEncoding].
type MatchQuery[T ~string] struct {
	q *matchQuery
}

// EQLMatchQuery is a matches query on a field that names an EQL type with a
// match index, such as TextMatch: the type's query value to bind in SQL
// ([EQLMatchQuery.Query], cast to the type's query domain), and the same
// two questions a [MatchQuery] leaves, [EQLMatchQuery.Verify] and
// [EQLMatchQuery.TargetLimit].
//
// Like a MatchQuery it keeps the text it was derived from, for Verify, and
// never prints it. Q is the EQL query type (eql.TextMatchQuery), T the
// field's Go type. The zero EQLMatchQuery holds no query, and its methods
// return [ErrEncoding].
type EQLMatchQuery[Q ~[]byte, T ~string] struct {
	q *matchQuery
}

// matchQuery is what both match query types hold: the term the server is
// sent (a match term, or an EQL query value's JSON) and what Verify and
// TargetLimit need, the text among them. Always behind a pointer, so the
// text is never one reflection step from a print.
type matchQuery struct {
	term   []byte
	domain string // the EQL query domain, or "" for a match term
	cipher *Cipher
	plan   *record.Plan
	field  string
	text   string
}

var errNoMatchQuery = fmt.Errorf("%w: the zero match query holds no query; derive one with the field's Matches", ErrEncoding)

// deriveMatchQuery derives the matches query for text on one field through
// [Cipher.QueryTerm], and checks the answer is one probabilistic match
// term, under a query domain when eql is set.
func deriveMatchQuery(ctx context.Context, cph *Cipher, plan *record.Plan, field, text string, eql bool) (*matchQuery, error) {
	if cph == nil {
		return nil, fmt.Errorf("%w: field %q: a matches query needs a cipher", ErrEncoding, field)
	}
	term, err := cph.QueryTerm(ctx, plan, field, "matches", text)
	if err != nil {
		return nil, err
	}
	if term.Fidelity != record.Probabilistic || term.Index != record.Match || len(term.Terms) != 1 || (term.Domain != "") != eql {
		return nil, fmt.Errorf("%w: field %q: matches came back as a %s %s term of %d parts under domain %q", ErrInternal, field, term.Fidelity, term.Index, len(term.Terms), term.Domain)
	}
	return &matchQuery{term: term.Terms[0], domain: term.Domain, cipher: cph, plan: plan, field: field, text: text}, nil
}

func (q *matchQuery) verify(ctx context.Context, values []string) ([]bool, error) {
	if q == nil {
		return nil, errNoMatchQuery
	}
	page := make([]any, len(values))
	for i, v := range values {
		page[i] = v
	}
	return q.cipher.Verify(ctx, q.plan, q.field, "matches", q.text, page)
}

func (q *matchQuery) targetLimit(ctx context.Context, want uint64, stats Stats) (Limit, error) {
	if q == nil {
		return Limit{}, errNoMatchQuery
	}
	return q.cipher.TargetLimit(ctx, q.plan, q.field, "matches", q.term, want, stats)
}

func (q *matchQuery) describe(kind string) string {
	if q == nil {
		return "encrypt." + kind + "{}"
	}
	if q.domain != "" {
		return fmt.Sprintf("encrypt.%s{field: %q, domain: %q, query: %d bytes}", kind, q.field, q.domain, len(q.term))
	}
	return fmt.Sprintf("encrypt.%s{field: %q, term: %d bytes}", kind, q.field, len(q.term))
}

func (q *matchQuery) logValue() slog.Value {
	if q == nil {
		return slog.GroupValue()
	}
	if q.domain != "" {
		return slog.GroupValue(slog.String("field", q.field), slog.String("domain", q.domain), slog.Int("query_bytes", len(q.term)))
	}
	return slog.GroupValue(slog.String("field", q.field), slog.Int("term_bytes", len(q.term)))
}

func textsOf[T ~string](values []T) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return out
}

// NewMatchQuery derives the matches query for text on one field of the
// plan under this cipher's keyset, through [Cipher.QueryTerm]. For
// generated code: a program calls the field's Matches method.
func NewMatchQuery[T ~string](ctx context.Context, cph *Cipher, plan *record.Plan, field string, text T) (MatchQuery[T], error) {
	q, err := deriveMatchQuery(ctx, cph, plan, field, string(text), false)
	return MatchQuery[T]{q: q}, err
}

// Term is the match term to bind in SQL: the bits the query sets in the
// field's filter, which a stored filter must hold for the row to match.
// Nil for the zero MatchQuery.
func (q MatchQuery[T]) Term() MatchTerm {
	if q.q == nil {
		return nil
	}
	return MatchTerm(q.q.term)
}

// Value implements driver.Valuer: the term's bytes. The zero MatchQuery
// returns [ErrEncoding] rather than binding NULL, which would match no row
// without an error.
func (q MatchQuery[T]) Value() (driver.Value, error) {
	if q.q == nil {
		return nil, errNoMatchQuery
	}
	return q.q.term, nil
}

// Verify reports, for each of a page of decrypted values of the field,
// whether it really holds the query's text, in order: one call into the
// engine for the page, with no key. Keep the rows it reports true; the
// others are the false positives of the server's answer.
func (q MatchQuery[T]) Verify(ctx context.Context, values []T) ([]bool, error) {
	return q.q.verify(ctx, textsOf(values))
}

// TargetLimit is how many rows to fetch so that, at the confidence stats
// names, want of them verify: the LIMIT to send with the query. A field
// declared with tags states no expected token count, so with no measured
// [Stats.Histogram] the limit is unbounded, and a caller pages with
// [Limit.FetchOr]. Uses no key.
func (q MatchQuery[T]) TargetLimit(ctx context.Context, want uint64, stats Stats) (Limit, error) {
	return q.q.targetLimit(ctx, want, stats)
}

// String names the field and the term's size, never the text.
func (q MatchQuery[T]) String() string { return q.q.describe("MatchQuery") }

// GoString is what %#v prints: [MatchQuery.String].
func (q MatchQuery[T]) GoString() string { return q.String() }

// Format prints [MatchQuery.String] for every verb fmt hands it.
func (q MatchQuery[T]) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, q.String()) }

// LogValue is what slog records: the field and the term's size.
func (q MatchQuery[T]) LogValue() slog.Value { return q.q.logValue() }

// NewEQLMatchQuery derives the matches query for text on one field of the
// plan that names an EQL type, under this cipher's keyset, through
// [Cipher.QueryTerm]. For generated code: a program calls the field's
// Matches method.
func NewEQLMatchQuery[Q ~[]byte, T ~string](ctx context.Context, cph *Cipher, plan *record.Plan, field string, text T) (EQLMatchQuery[Q, T], error) {
	q, err := deriveMatchQuery(ctx, cph, plan, field, string(text), true)
	return EQLMatchQuery[Q, T]{q: q}, err
}

// Query is the EQL query value to bind in SQL, cast to its query domain.
// Nil for the zero EQLMatchQuery.
func (q EQLMatchQuery[Q, T]) Query() Q {
	if q.q == nil {
		return nil
	}
	return Q(q.q.term)
}

// Value implements driver.Valuer: the query value's JSON text. The zero
// EQLMatchQuery returns [ErrEncoding], as the zero [MatchQuery] does.
func (q EQLMatchQuery[Q, T]) Value() (driver.Value, error) {
	if q.q == nil {
		return nil, errNoMatchQuery
	}
	return string(q.q.term), nil
}

// Verify reports, for each of a page of decrypted values of the field,
// whether it really holds the query's text, in order: one call into the
// engine for the page, with no key, under the EQL type's match options.
// Keep the rows it reports true.
func (q EQLMatchQuery[Q, T]) Verify(ctx context.Context, values []T) ([]bool, error) {
	return q.q.verify(ctx, textsOf(values))
}

// TargetLimit is how many rows to fetch so that, at the confidence stats
// names, want of them verify: the LIMIT to send with the query. With no
// measured [Stats.Histogram] the limit is unbounded, and a caller pages
// with [Limit.FetchOr]. Uses no key.
func (q EQLMatchQuery[Q, T]) TargetLimit(ctx context.Context, want uint64, stats Stats) (Limit, error) {
	return q.q.targetLimit(ctx, want, stats)
}

// String names the field, the query domain and the value's size, never the
// text.
func (q EQLMatchQuery[Q, T]) String() string { return q.q.describe("EQLMatchQuery") }

// GoString is what %#v prints: [EQLMatchQuery.String].
func (q EQLMatchQuery[Q, T]) GoString() string { return q.String() }

// Format prints [EQLMatchQuery.String] for every verb fmt hands it.
func (q EQLMatchQuery[Q, T]) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, q.String()) }

// LogValue is what slog records: the field, the domain and the value's
// size.
func (q EQLMatchQuery[Q, T]) LogValue() slog.Value { return q.q.logValue() }
