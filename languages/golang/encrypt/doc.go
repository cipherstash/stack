// Package encrypt is the Stack Encrypt Go SDK: searchable, field-level
// encryption under per-value ZeroKMS data keys, running the stack-encrypt
// Rust engine unmodified inside a WASI guest under wazero (CGO_ENABLED=0).
//
// # Use the SDK
//
// 1. Add the generator to your module (Go 1.26.10 or later, or 1.27.3 or later
// on 1.27: the first releases whose crypto/x509 blocks the compromised eMudhra
// intermediate CAs, CVE-2026-111943):
//
//	go get -tool github.com/cipherstash/stack/languages/golang/cmd/stashgen
//
// 2. Put a stash tag on every exported field of the struct, and a go:generate
// comment beside it:
//
//	//go:generate go tool stashgen -type User
//	type User struct {
//		_     struct{} `stash:"context=users"`
//		ID    int64    `stash:"id,passthrough"`
//		Email string   `stash:"email,encrypt_into=TextEq"`
//		Name  string   `stash:"name,encrypt_into=TextMatch"`
//		Age   int32    `stash:"age,encrypt_into=Integer"`
//	}
//
// encrypt_into names the EQL type the field is stored as. The Go field type
// must match it: TextEq, TextMatch and Text take a string, Smallint and
// SmallintEq an int16, Integer and IntegerEq an int32, Bigint and BigintEq
// an int64, Boolean a bool, Real and RealEq a float32, Double and DoubleEq a
// float64, Date and DateEq a [Date], Timestamp and TimestampEq a time.Time,
// and Numeric and NumericEq a [Decimal]. An integer EQL type
// also takes any other built-in Go integer type, sealed at the type's width:
// one every value of which fits it (an int16 into Integer) always seals, and
// a wider one (an int64 into Integer) is range checked, a value that does not
// fit refused with [ErrEncoding]. The *Eq types answer Eq; the *Ord and
// *OrdOpe types (IntegerOrd, SmallintOrd, BigintOrd, RealOrd, DoubleOrd,
// TextOrd and their OrdOpe twins) answer Lt, Lte, Gt and Gte, and Eq too on
// text; Smallint, Integer, Bigint, Boolean, Real, Double, Text, Date,
// Timestamp and Numeric are stored and read only. NumericEq compares
// decimals with their scale normalised (1.5 = 1.50), and TimestampEq
// compares instants to the microsecond, truncated, never rounded.
//
// 3. Run the generator. It writes user_stash.go beside the struct:
//
//	go generate ./...
//
// 4. Commit the generated file.
//
// 5. Call the generated functions where you write and read:
//
//	client, err := encrypt.NewClient(ctx)
//	if err != nil {
//		return err
//	}
//	defer client.Close()
//	cipher := client.Keyset(encrypt.KeysetName("tenant-42"))
//	encrypted, err := users.Encrypt(ctx, cipher, people) // []users.EncryptedUser
//	opened, err := users.Decrypt(ctx, cipher, encrypted) // []users.User
//	term, err := users.Fields.Email.Eq(ctx, cipher, "bob@example.com")
//
// Encrypt and Decrypt send one ZeroKMS request for each 500 sealed values in
// the batch, plus one the first time a keyset is used. A query derives its
// term locally, with no request of its own; only the first use of a keyset,
// by a query or anything else, loads it from ZeroKMS. See Queries below.
//
// 6. Store the encrypted type. Each encrypt_into field is one EQL v4 column
// (an eql.TextEq goes in a public.eql_v4_text_eq column), implementing
// driver.Valuer and sql.Scanner, so a database library binds and scans it
// like any other value. Install EQL v4 into PostgreSQL first, with the
// eql-v4-install.sql attached to the release. A query casts its parameter to
// the column's query type:
//
//	SELECT id, email, name, age FROM users WHERE email = $1::eql_v4.query_text_eq
//
// A field tagged encrypt or index= stores its ciphertext ([Ciphertext]) and
// each term as separate byte columns instead; see Terms below.
//
// 7. Run the generator again after each change to the struct or to a tag. A
// change to the fields of the struct stops the build until you do.
//
// 8. In CI, run the generator and fail when a generated file changes:
//
//	go generate ./... && git diff --exit-code && test -z "$(git status --porcelain)"
//
// git diff sees only tracked files; the git status check also fails on a
// generated file that was never committed.
//
// The rest is the reference. The generator's own reference — the tag
// grammar, the flags, what it writes and what it refuses — is in
// cmd/stashgen/README.md.
//
// # Shape
//
// A [Client] is one wasm instance and one ZeroKMS client: [NewClient]
// resolves the client's [Credentials], instantiates the embedded guest, hands
// it the client key once — the [ClientKey] the credentials resolved to is
// consumed and wiped, whatever the outcome — and loads the client's default
// keyset. It takes functional options ([ClientOption]), every one with a
// default, so NewClient(ctx) alone is a working client. [Client.Close] runs
// the guest's shutdown so the client key and every loaded index key are
// wiped before the instance is freed.
//
// A [Cipher] is the client bound to one keyset ([Client.Keyset] and
// [Client.DefaultKeyset]) and to any extension of the context
// ([Cipher.Extend]): what changes from one caller to the next — a tenant, a
// region — attaches here and not to each call, so the write, the query and
// the read cannot use different ones. A Cipher opens only its own keyset's
// records; the [Client] opens records from any of its keysets. Both are a
// [Decrypter], which the generated Decrypt functions take.
//
// [Cipher.Audit] gives a cipher audit metadata: facts about the calls made
// through it, which ZeroKMS writes to its audit log with each data-key
// request. See [AuditMetadata].
//
// # Declarations
//
// A struct's stash tags declare how each field is encrypted: the context of
// the struct, and for each field whether it is sealed, which indexes are
// derived beside it, or whether it passes through as it is. stashgen reads
// the tags and writes the encrypted type, Encrypt, Decrypt and Fields into
// the struct's package; the generated code hands the declaration to the
// engine as data through package gensupport, and the engine runs the same
// plan the Rust chain and the derive run. A program never builds or names a
// plan, and no call takes a context or an index choice of its own.
//
// A sealed field outside an opaque struct is one value: a string, []byte,
// bool, an integer of any width (int8 to int64, uint8 to uint64, int, uint,
// or [Int128] and [Uint128]), a float32 or float64, a [Decimal], a [Date] or a
// time.Time (a timestamp), or a type defined over one of the built-in types.
// Each integer seals at its own width. Equality applies to every one but a
// bool. ORE and OPE apply to integers of 16 bits or more, floats, text,
// bytes, decimals, dates and timestamps. A bool or an 8-bit integer takes no
// order index, since over so few values its ordering terms would show which
// rows hold which value.
//
// A passthrough field never crosses from Go to the engine. The engine does
// nothing to a passthrough value that a program could observe. The codec
// also cannot encode every Go type that a program stores beside a
// ciphertext, such as a driver.Valuer or a sql.NullTime.
//
// An opaque struct crosses to the engine as one storage blob, in version 1
// of the storage profile. The struct is one column. A row that an earlier
// release sealed as a JSON document still opens.
//
// # Terms
//
// A sealed field with an index gets a term beside its ciphertext:
// [EqualityTerm], [MatchTerm], [OreTerm] or [OpeTerm], byte-equal to the ones
// the Rust crate derives, so a term from a generated Fields entry compares
// against a stored term from any language. The indexes are [Equality],
// [Match], [Ore] and [Ope]; [JSON] is declared and refused until the engine
// derives it.
//
// Each stored value is one column. [Ciphertext], the term types and every
// value and query type in package eql implement driver.Valuer, and a
// pointer to each implements sql.Scanner. So a database library binds each
// one, and scans into its address. The struct that generated code
// writes for a field's outputs (EncryptedUserEmail, with Ciphertext and
// Equality fields) implements neither. Bind and scan each of its fields as
// its own column. A passthrough field implements them only when its own Go
// type does.
//
// A match index stores text with no token (an empty string, separator-only
// text, or text shorter than the n-gram length of 3 characters) as the empty
// filter: a valid value that no query matches, so an optional or short value
// can live under match. The empty filter tells anyone who can read the
// column that the value is one of those. A match *query* of such text is
// refused with [ErrTerm], because an empty filter as a query would match every
// row.
//
// [Match] takes the options of Stack Encrypt's match index, by its names:
// tokenizer ([MatchNgram] or [MatchStandard]), downcase ([MatchDowncase]),
// short_words ([MatchShortWords]), k ([MatchK]) and m ([MatchM]). An option
// left out takes Stack Encrypt's default: 3-grams, lower case, no short-word
// tokens, k = 3 and m = 256. EQL's match types use 3-grams, lower case,
// short words, k = 6 and m = 2048:
//
//	encrypt.Match(encrypt.MatchNgram(3), encrypt.MatchDowncase(true),
//		encrypt.MatchShortWords(true), encrypt.MatchK(6), encrypt.MatchM(2048))
//
// A stored filter and a query term agree only under the same options, and a
// query of a field uses the field's options. stashgen does not write index
// options yet.
//
// An option given twice, or a nil option, is an error from the
// declaration's Err when it is built. Stack Encrypt checks each option's
// value when it reads the plan. Its refusal names the option. A [Checker]
// gives that refusal before any call sends the plan, and so does the first
// call.
//
// # Queries
//
// A generated Fields entry has one method for each operator the engine
// answers on the field, named for it: Eq, Lt, Lte, Gt, Gte, Between and
// Matches. A field has no method for an operator it does not answer, so
// such a query does not compile; the generator asks the engine which
// operators each field answers, and holds no copy of the rules. Each method
// takes the field's own Go type.
//
// Eq returns an [EqualityTerm] (or, for a field with encrypt_into, the EQL
// type's query value), an ordering an [OreTerm] or [OpeTerm], and Between a
// [Range] of two. Their answers are exact. The orderings are answered on
// integers, on floats, which order as PostgreSQL's float8 does (-0.0 ties
// 0.0, NaN sorts last), on text, which orders by its folded form (case and
// accents folded, under Unicode 16), so Café and cafe tie and alice orders
// before Zoe, and on a [Decimal], which orders by value (1.5 ties 1.50), a
// [Date], and a time.Time, which orders by the microsecond. Matches returns a [MatchQuery],
// whose answer can hold rows that do not match: size the fetch with
// [MatchQuery.TargetLimit], then decrypt the rows and keep those
// [MatchQuery.Verify] reports true, one call into the engine for the page.
// On a field with encrypt_into=TextMatch, Matches returns an
// [EQLMatchQuery], the type's query value with the same two methods.
// [EqualityTerm], [OreTerm], [OpeTerm], [MatchQuery], [EQLMatchQuery] and
// every query type in package eql implement driver.Valuer. Each binds as
// one parameter through database/sql or pgx. A [Range] does not: bind its
// Low and High as two parameters. With separate byte columns, as the example/
// program declares its fields (Email `stash:"email,encrypt,index=equality;match"`,
// Age `stash:"age,encrypt,index=equality;ore"`), not the encrypt_into User
// above:
//
//	q, err := users.Fields.Email.Matches(ctx, cipher, "alice")
//	limit, err := q.TargetLimit(ctx, 10, encrypt.Stats{Rows: rowCount})
//	rows, err := db.QueryContext(ctx, `SELECT id, email, email_eq, email_match, age, age_eq, age_ore
//		FROM users WHERE match_positions(email_match) @> match_positions($1)
//		ORDER BY id LIMIT $2`, q, limit.FetchOr(50))
//	// scan into []users.EncryptedUser, then
//	people, err := users.Decrypt(ctx, cipher, encrypted)
//	emails := make([]string, len(people))
//	for i, p := range people {
//		emails[i] = p.Email
//	}
//	verified, err := q.Verify(ctx, emails) // one bool per row
//
// match_positions is a SQL function of your own that reads a match term's
// little-endian uint16 positions into an int[]; the package README has one.
// A MatchQuery keeps the text it was derived from, because Verify cuts its
// tokens again in the engine. Go cannot wipe a string, so the text stays in
// memory until the garbage collector reclaims it; a MatchQuery never prints
// it.
//
// # Encrypted JSON documents
//
// A field tagged encrypt_into=JsonSearch is stored as one encrypted JSON
// document. Declare it as a json.RawMessage, which holds the document's JSON
// text, or as a struct, map or slice type. The generated code marshals such
// a type with encoding/json when it seals the field. It unmarshals the
// opened text into the declared type, so integers to 64 bits and finite
// float64s come back exactly. The rest comes back as encoding/json reads
// what it wrote, which is not always the value sealed: invalid UTF-8 in a
// string becomes U+FFFD, with no error (a property of the value, which the
// generated code does not walk, so check it with utf8.ValidString first); a
// nil map or slice is stored as JSON null, which a needle of an empty one
// does not match; and a time.Time inside a document is stored as RFC 3339
// text in its own offset, so EqAt with a time in another zone misses and
// an ordering on that path orders the text, not the instants. Store a time
// you query as an integer, such as t.UnixNano().
//
// The field's operands are Go values. Contains and ContainedBy take a
// needle, and EqAt and the orderings take a scalar. Each is a
// json.RawMessage of JSON text or any value encoding/json writes:
//
//	q, err := customers.Fields.Profile.Contains(ctx, cipher, map[string]any{"tier": "gold"})
//	older, err := customers.Fields.Profile.At.Age.Gt(ctx, cipher, 40)
//
// A Go string is the string value itself, never parsed. So Contains and
// ContainedBy refuse a string needle, or a pointer to one; put JSON text in
// a json.RawMessage. They refuse a needle that writes JSON null (nil, or a
// nil pointer, map or slice) too: only a null document contains it.
//
// A document contains a needle when it holds every member the needle writes.
// encoding/json writes a struct field that has no omitempty even when the
// field is zero. So a zero field narrows the query to documents that hold
// that zero. Give a needle struct pointer fields with omitempty, or use a
// map. Contains refuses a needle of the field's own type when that type
// holds a struct, the likeliest way to make this mistake, a slice of
// structs included: for a []Visit document, pass a slice of a needle type
// with pointer fields. ContainedBy takes one: there a zero field widens
// the query.
//
// A selection or a subtree read opens values as JSON text ([JSONValue],
// [JSONRead.Open]). [DecodeJSON] reads JSON text into a Go type.
//
// A children read ([JSONChildren]) reads one level of a document. Your app
// derives the parent's token. The database (EQL) returns the parent's
// direct children as encrypted entries. Your app then opens each entry to
// the child's key or index and its JSON text ([JSONChildValue]).
//
// A document sealed through a cipher with a binding ([Cipher.Bind]) is read
// through a cipher with the same scopes and binding. Selector, Subtree, and
// Children take such a cipher. The selector or the tokens derive under its
// scopes alone, as a query's term does. The entries open under the scopes
// and the binding.
//
// Every row of one Open call opens under that binding, so a read through a
// cipher with a binding reads that binding's row. A query
// (Contains, EqAt, Match and the rest) opens nothing, so it takes no
// binding, and a query through a cipher with one is refused.
//
// The SQL side of every JSON query, including extraction by selector,
// ordered comparison at a path, subtree reads, and children, is documented
// for SQL authors in the EQL v4 reference page, at
// packages/eql/docs/reference/json-tree.md in the repository.
//
// Two queries at an array's paths can each be answered by a different
// element. To test several members of one element together, use Match on
// the array's accessor under Elements, which a field has for each array
// whose elements have an ordered member. The generated Paths names those
// members, nested as the JSON nests them, and [AtPath] makes a predicate
// from one:
//
//	q, err := customers.Fields.Profile.Elements.Visits.Match(ctx, cipher, encrypt.JSONReadOptions{},
//		encrypt.AtPath(customers.Paths.Profile.Visits.Place).Eq("home"),
//		encrypt.AtPath(customers.Paths.Profile.Visits.At).Gt(15),
//	)
//	// WHERE eql_v4.json_tree_element_match(profile, $1::eql_v4.query_json_elements)
//
// A [Path] carries its array and the member's Go type, so a value of
// another type, or a predicate on another array's member, does not
// compile. For a filter built at run time, the array accessor's Member
// names the member as text: Visits.Member("place").Eq("home").
//
// Each comparison is of the member's ordering term, so [MemberTest.Eq]
// compares text case- and accent-folded, and integers past 2^53 can tie. A row whose
// array is longer than [JSONReadOptions.WildcardBound] (64 by default)
// fails the query with SQLSTATE 22023.
//
// A whole filter binds as one parameter with the field's Match: a jsonpath
// predicate and its variables, as plaintext jsonb_path_match takes them.
// The engine parses the predicate and compiles it into a tree of the
// operands above; nothing in Go reads it.
//
//	q, err := customers.Fields.Profile.Match(ctx, cipher,
//		`$."name" == $name && $."age" < $max`,
//		map[string]any{"name": "Alice", "max": 40}, encrypt.JSONReadOptions{})
//	// WHERE profile @@ $1::eql_v4.query_json_predicate
//
// Pass an empty map when the predicate has no variables. A nil vars binds
// as SQL NULL, as it does over plaintext, and matches no row.
//
// A predicate the engine cannot answer is refused as a [Diagnostic]
// wrapping [ErrEncoding], whose Reason, Construct and At name the refusal
// and the byte offset in the predicate where it starts. The tree is
// evaluated inside eql_v4.json_tree_match, so no index engages: a query
// that needs one writes its leaves with EqAt, Contains and At.<Path>.
//
// # Cancellation
//
// Every call takes a [context.Context], and a call whose context is
// cancelled or passes its deadline fails with that context's error. Only
// that call fails: one Client is shared by every request in a service, and
// one request giving up never closes it for the others. A call waiting
// for the client, which runs one call at a time, leaves the queue when its
// context ends and never starts. A call waiting on ZeroKMS has that request
// cancelled; its error matches both the context's error and
// [ErrTransport]. A call waiting on its auth strategy for a token returns
// too, with the context's error. If the strategy is refreshing a device
// session, the refresh finishes in the background, for up to 10 seconds:
// the service rotates the refresh token when it answers, and dropping that
// answer would leave the strategy unable to refresh.
//
// A Client closes itself, and every later call returns [ErrState], only
// when the guest's state is unknown. Either the guest trapped, or a call
// ran on for 30 seconds after its context ended, which means a bug, not a
// caller that gave up. Nothing can interrupt such a call, so its own
// caller waits until it returns. Every other call returns ErrState at
// once, and Close returns it without waiting for the stuck call. A
// service that sees ErrState from a client it did not close builds a new
// one.
//
// # Transport and auth
//
// The guest imports exactly one host function, a bearer-token fetch, served
// by the credentials' auth strategy. It never performs a request itself: an
// operation that needs ZeroKMS pauses and hands the request to the client,
// which sends it with any [net/http.RoundTripper] and resumes the operation
// with the response. What crosses per ZeroKMS call is what would cross TLS
// anyway; derived key material never leaves the guest. Under
// [AutoCredentials], [AccessKeyCredentials], [OIDCFederation], and
// [OIDCFederationWithDetectedWorkspace] the same RoundTripper also carries
// the authentication requests to CTS, so one scoped to the ZeroKMS host
// alone is not enough. Under [NewCredentials]
// those requests go through the store the caller opened the strategy from.
//
// # Credentials
//
// A [Credentials] supplies the client id, the client key and the auth
// strategy the token comes from, and NewClient resolves it host-side: the
// crypto guest is never given the environment or a filesystem to find them
// in. The default, [AutoCredentials], mirrors the Rust client — the
// environment first (CS_CLIENT_ACCESS_KEY with CS_WORKSPACE_CRN for the
// token, CS_CLIENT_ID with CS_CLIENT_KEY for the key), then the developer
// profile, which it reads through the auth package's credential guest.
// CS_ZEROKMS_HOST (or CS_VITUR_HOST) pins the endpoint whatever the
// credentials.
//
// [AccessKeyCredentials] takes four values from a struct the program fills.
// The struct's fields have env tags, so a configuration loader such as
// go-envconfig can fill it. [NewCredentials] takes a client id, a client
// key, and a strategy explicitly. [OIDCFederation] exchanges a token from an
// identity provider for a CipherStash token.
// [OIDCFederationWithDetectedWorkspace] does the same for the workspace
// CS_WORKSPACE_CRN names, else the CLI's current workspace.
//
// None takes a raw token: a token is always a strategy's, since a raw one
// cannot be refreshed when it expires. Credentials that cannot be resolved
// fail NewClient with [ErrNoCredentials]; credentials that resolve but do
// not work fail it too, at the one ZeroKMS round trip it makes.
//
// # Errors
//
// The generator and the compiler find a mistake in a declaration, so no call
// returns an error for one. A call returns an error for a key, for the
// network, or for stored data, or because its context ended (see
// Cancellation): [ErrForeignKeyset] when a *Cipher is given a
// record another keyset sealed, [ErrAuthentication] or [ErrForbidden] for a
// ciphertext that does not open under its field's context, [ErrEncoding] for
// a stored value that does not fit its declaration. Read the kind with
// errors.Is, and the detail behind a failure the engine reports (its code,
// help, structured fields and causes) with errors.As into a [*Diagnostic].
// No error, warning or log line holds a plaintext value; a generated type
// hides its sealed fields when a program prints it.
//
// # Host runtime
//
// The guest also imports WASI random_get and clock_time_get, and the
// cipher's security rests on the first: ZeroKMS IVs and AEAD nonces are
// drawn from it. wazero's defaults for both are deterministic, so every
// instance is configured with the process CSPRNG ([crypto/rand.Reader]) and
// the system clocks.
//
// # Memory
//
// Every key the guest holds — the client key, each loaded index key, each
// data key for the length of a call — lives in the guest's linear memory,
// and the package supplies that memory itself: reserved once so growth never
// copies it, locked in RAM (mlock, VirtualLock) so it is never written to
// swap, excluded from core dumps on Linux (MADV_DONTDUMP), and wiped before
// it is released, on every release path. That is done at allocation, where
// the caller cannot get it wrong, and not at exit, where they cannot be
// relied on.
//
// The lock is best effort: RLIMIT_MEMLOCK defaults to 64 KiB on many Linux
// hosts and the guest is larger, so it is commonly refused, and a client
// then works on with memory that may be swapped. [Client.MemoryLocked]
// reports the outcome and [Client.MemoryLockError] the reason, naming the
// limit to raise. [WithRequireLockedMemory] turns a refusal into a
// [NewClient] failure with [ErrMemoryLock], and refuses any later growth of
// the guest's memory that cannot be locked. A Client prints its memory state
// ([Client.String]) and logs it ([Client.LogValue]).
//
// Between calls the guest holds the client key and its keyset cache. Data
// keys are per-call values, wiped when the export returns, and every buffer
// staged for a call is wiped before the call's result is returned. One
// exception remains: after Decrypt, one unwiped copy of each opened string
// stays in the guest's freed heap until that memory is reused. The test
// TestPlaintextDoesNotRemainInGuestMemoryAfterDecrypt records the gap and is
// skipped until vitaminc wipes that copy.
package encrypt
