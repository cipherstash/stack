# Changelog

Changes to the Go module `github.com/cipherstash/stack/languages/golang`:
the SDK (`encrypt`), the generator (`stashgen`, `cmd/stashgen`) and the
credential package (`auth`). From rc.6 it also covers the module
`github.com/cipherstash/stack/languages/golang/encrypt/encrypttest`, which
is released at the same version.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
The module is pre-1.0, so a minor version may break the API; every break is
listed under **Breaking**. Releases are tagged `languages/golang/vX.Y.Z`,
and `languages/golang/encrypt/encrypttest/vX.Y.Z` on the same commit.

## [Unreleased]

### Changed

- **Tokens are refreshed in the background, before they expire** (#1962).
  An access-key or device-session `auth.Strategy` now runs a goroutine that
  refreshes its token between 90 seconds and two minutes before the token
  expires. So no call waits for the token service while its token has more
  than 30 seconds left. That includes the call that used to start the
  refresh.
  - The refresh runs only while the strategy is in use. A strategy no call
    has used since its last refresh is left alone, so an idle process does
    not keep calling the service.
  - After a refresh fails, the next attempt waits about a second, doubling
    with each failure up to 30 seconds. Meanwhile a call whose token still
    works gets it. A call whose token has expired fails at once with the
    failed refresh's error, rather than each call asking the service again.
  - `Strategy.Close` and `ProfileStore.Close` stop the goroutine, as does
    the strategy being garbage collected.
  - A call whose token has less than 30 seconds left refreshes it, or
    waits for the refresh already running. It does not get back a token
    that may expire before it is used. `auth.WithRefreshFloor` sets this
    refresh floor for an access-key or device-session strategy. For
    short-lived tokens, keep it at or below half the token's lifetime.
  - An OIDC strategy has no such goroutine. Its provider is asked for a JWT
    on every call. A timer cannot ask for one. The refresh floor does not
    apply to it: a call inside the 90 seconds before expiry refreshes.

### Added

- **`Diagnostic.Location` names the location of a refused value**
  (#2157). It returns the steps from the root to the value, as
  `encrypt.Step`s. A step is a field or an element: read it with
  `Step.Field` and `Step.Element`, and build one for a test with
  `encrypt.FieldStep` and `encrypt.ElementStep`. `auth.Step` is the same
  type.
  An error from this SDK names no location inside a field. So its location
  has one step, the field that `Field` returns, or is nil when the error
  names no field. In a batch, `Row` names the row. The refusals that
  `Seal` makes itself name their location too.

- **A ciphertext tree has a label node.** A label is a part of a context
  that is safe to show, such as a field path or a row ID. It is kept
  beside the value that it is bound to.
  - The new type `frame.Label` has the label's value in `V`.
    `frame.EncodeCipherText` writes it as kind `0x09`, then a `u32` length
    and the value.
  - `frame.Visitor` has a new method, `Label`. `frame.DefaultVisitor`
    refuses a label, so a type that embeds it needs no change.
  - Stack Encrypt writes no label yet.

- **`frame.DecodeCipherText` reads a ciphertext tree with a visitor.**
  A type that is built from a ciphertext tree implements `frame.Visitor`:
  one method for each kind of node it stores. The type embeds
  `frame.DefaultVisitor`. That default refuses every other kind with
  `frame.ErrUnsupportedShape`. The reader builds no tree of its own.
  - A visitor reads a sequence with `frame.NextElement`, and a map with
    `MapReader.NextKey` and `frame.NextValue`, in the order they were
    written. The reader skips
    each child that the visitor does not read.
  - The reader checks the whole tree before it calls a visitor, and holds
    a child it skips to the same rules as one it reads. Bad bytes are
    `frame.ErrMalformed`.
  - The SDK reads the answer of an encrypt call with visitors, with no
    tree in between.
- **A match index takes its options.** `encrypt.Match` takes the options
  of Stack Encrypt's match index, by its names: `encrypt.MatchNgram` or
  `encrypt.MatchStandard` (the tokenizer), `encrypt.MatchDowncase`,
  `encrypt.MatchShortWords`, `encrypt.MatchK` and `encrypt.MatchM`. An
  option left out takes Stack Encrypt's default. Before, `encrypt.Match`
  had no option to take.
  - The plan writes a match index with options in the object form that
    Stack Encrypt reads. A match index with no options writes the same
    bytes as before.
  - A query of the field, its `Verify` and its `TargetLimit` use the
    field's options, so its query terms agree with its stored filters.
  - With EQL's options (3-grams, lower case, short words, `k` = 6,
    `m` = 2048), a field stores the filter that EQL's `TextMatch` stores
    for the same text.
  - An option given twice, or a nil option, is an error from the
    declaration's `Err` when it is built. Stack Encrypt checks each
    option's value when it reads the plan. Its refusal names the option in
    the message and in the reason: `match_tokenizer`, `match_downcase`,
    `match_short_words`, `match_k` or `match_m`. An `encrypt.Checker` gives
    that refusal before any call sends the plan.
  - `MatchOptions` returns a copy, so a change to it changes no plan.
  - The SDK names the field behind a failed term by deriving it again.
    That step derives a match term under the default options only. So it
    now refuses a match index with options.
  - `encrypt.Index` has a new method, `MatchOptions`.
  - `stashgen` still refuses index options, now because it does not write
    them.
- A stored EQL value whose `c` starts with `rc:1:` decrypts. With the same
  base64 after the prefix, it opens to the same value as one whose `c`
  starts with `stack-encrypt:1:`. The SDK still writes values with
  `stack-encrypt:1:`. A later release writes `rc:1:`. A release before
  this one cannot read that prefix. So upgrade every program that reads EQL
  values to this release before any program that writes them moves to
  the later release.
- `gensupport.UUID`, the kind `"uuid"`: a field that the engine seals and
  opens as a UUID. A UUID is sixteen bytes with the logical type UUID. The
  field takes an equality index, and no order or match index. The value of
  the field is an `encrypt.UUID`. A value of any other type whose
  underlying type is `[16]byte`, such as `github.com/google/uuid.UUID`, is
  converted to an `encrypt.UUID`. `stashgen` does not yet map a Go type to
  this kind.
- `encrypt.UUID` and `ParseUUID`: sixteen bytes that are sealed as a UUID.
  An opened UUID has this type. `encrypt.UUID` is an alias of `value.UUID`.
- `encrypt.Encryptable` and `encrypt.Encoder`, aliases of
  `frame.Encryptable` and `frame.Encoder`, for a type that writes its own
  value. Give the type a method `EncryptValue(enc encrypt.Encoder) error`.
  A field of that type is sealed as the one value that the method writes,
  with one of the Encoder's methods, such as `Int64`, `String`, or `Date`.
  `Encoder.Err` returns the first error of the encode.

  The zero Encoder keeps nothing and does not panic. The `Err` method of
  the zero Encoder returns an error that says so. A unit test of your type
  can therefore pass the zero Encoder to `EncryptValue`.
- Two public packages, moved here from vitaminc: `encrypt/frame`, the frame
  codec and the storage profile (vitaminc's `vcffi`), and `encrypt/value`,
  the value types that the codec reads and writes (vitaminc's `vcvalue`).

- `Diagnostic.Row` and `Diagnostic.Found` (#1985). The two accessors give
  more detail for an error about a plan, a record, or a stored row that is
  not an object:
  - `Found` is the kind of value that the engine got, such as `"null"`,
    `"array"`, `"string"`, `"passthrough"`, or `"sealed"`. `Found` never
    contains the value.
  - `Row` is the position of the row in a batch, counted from 0. The
    message names the row too, as in `row 2 of the records to decrypt is
    a passthrough value, not an object of stored fields`.
  - `Found` names a kind only for a value that the program sent, or for a
    node in the unencrypted structure of a stored row. An error about a
    decrypted value never names the kind that the value decrypted to.

### Breaking

- **A search term is a node of its own in a ciphertext tree.** The bytes
  of a ciphertext tree between Go and Stack Encrypt change. Stack Encrypt
  is built into this module, so only code that reads or writes those bytes
  itself has to change. The sealed values and the terms are the same bytes
  as before.
  - Stack Encrypt now writes each index output (`eq`, `match`, `ore`,
    `ope`) as a term node. A visitor reads it with its `Term` method, as
    the new type `frame.Term`. A `frame.Term` has the term's bytes.
    Before, an index output came back as a `value.Plain` of bytes.
  - `frame.MarshalCipherText` writes a `frame.Term` as kind `0x08`, then a
    `u32` length and the bytes.
  - A passthrough node now gives the length of its frame before the frame.
    The decoder refuses a passthrough whose frame ends early or leaves
    bytes over.
  - A visitor that reads index outputs needs a `Term` method.
  - A diagnostic's `Found` can be `"term"`, for a search term where a
    sealed value must be.
- **`frame.MarshalCipherText` is now `frame.EncodeCipherText`.** The
  function takes the same arguments and writes the same bytes.
- **`frame.UnmarshalCipherText` and `frame.LeafSet.Make` are removed.**
  Read a ciphertext tree with `frame.DecodeCipherText` and a visitor that
  builds the values you need. A `LeafSet` now has only `Classify`, for
  `EncodeCipherText`.
- **A `TextMatch` field stores text that cuts no token.** Such text is an
  empty string, one letter, or separators alone. Before, `Encrypt` refused
  it with `ErrTerm`. Now the value is stored with an empty match filter, as
  a `TextSearch` field and a plain `match` index store it. So a match filter
  is built the same way in every type.
  - A program that relied on the refusal to reject short text has to check
    the text itself.
  - No `Matches` query finds a value with an empty filter. A `Matches` query
    of such text is still refused with `ErrTerm`.
  - The empty filter tells anyone who can read the column that the value
    cuts no token.
- **vitaminc's Go packages `vcvalue` and `vcffi` are now `encrypt/value`
  and `encrypt/frame`.** `encrypt.Date`, `Decimal`, `Int128` and `Uint128`
  are still aliases, now of the types in `encrypt/value`. Code that names
  only `encrypt` types needs no change. The stored format is unchanged:
  every value has the same ciphertext and the same terms as before.

  Code that imports `vcvalue` or `vcffi` changes like this:

  - Import `github.com/cipherstash/stack/languages/golang/encrypt/value` in
    place of `vcvalue`, and `.../encrypt/frame` in place of `vcffi`. Or use
    the `encrypt` names: `encrypt.Date`, `encrypt.UUID`,
    `encrypt.Encoder`, and so on.
  - The unsigned methods of the Encoder are `Uint8` to `Uint128`, not
    `UInt8` to `UInt128`.
  - Error text starts with "value: " or "frame: ", not "vcvalue: " or
    "vcffi: ". `errors.Is` matches the same error values as before.
  - What only vitaminc's own binding used is gone: `Sealed`,
    `SealedEmptySeq`, `SealedEmptyMap`, `TypedNull`, `FixedType`,
    `ErrInvalidFixedType`, `Plain.Value`, `Encoder.TypedNull`,
    `FixedWidth` and `VCValueLeaves`.
  - Without `FixedWidth`, a nil pointer to an `Encryptable` is written as
    a null. The engine pads a sealed null to the width of the type that the
    field declares, as it does for every null. A field that declares no
    type has no width to pad to, so the length of the stored null would
    show that it is a null. `Cipher.Seal` therefore refuses a nil
    `Encryptable` for such a field, with `ErrEncoding`. Generated code
    always declares a type.

- **`Match` refuses `vars` that are not a JSON object with the reason
  `json_vars_not_object`, not `json_input`** (#1987). If your program
  compares `Reason()` with `json_input` for this case, change it to the
  new name. The error also has more detail:
  - `Found` is the kind of value that the vars are, such as `"array"`,
    `"uint64"`, or `"null"`.
  - `Field` names the field.
  - The message for vars that are null is `the vars of the match are
    null, not a JSON object`. The field follows.

### Changed

- **The module no longer depends on vitaminc's Go packages.** The frame
  codec, the storage profile and the value types are now in this module,
  in `encrypt/frame` and `encrypt/value`. `go.mod` therefore names no
  vitaminc module, so a final version of the module can be released. The
  codec writes the same bytes as before. The tests of the codec read the
  same value corpus and storage corpus as the Rust codec, from this
  repository.

- **A decrypt error names the field and the Go type that the field
  needs, and never the kind that the value decrypted to** (#1987). The Go
  type, the kind, and the length of a decrypted value were inside the
  ciphertext, so an error message leaves them out.
  - A map field has the type `map[string]V`, `Values`, or
    `map[string]any`. The stored value of a map field can decrypt to
    something that is not an object. The message is then `decrypt: field
    "tags": ... the decrypted value is not an object, and map[string]any
    needs an object`. Before, the message said `opened as []interface {},
    not an object`.
  - The message for every other mismatch says `the decrypted value is not
    of type`, then the type that the field needs. Those mismatches are:
    - a value of another type
    - a null for a type that does not take a null
    - a list or an array of another length
    - a document that is not its JSON text
    - an opaque value that is not bytes

- **An error about a guest answer that this module cannot read says that
  the fault is internal** (#1987). A guest is a WebAssembly module that
  this module embeds. An answer is the value that an exported function of
  a guest returns. This module cannot read an answer that does not decode,
  or that does not have the format that the function writes. The error for
  such an answer is still `ErrInternal`. The message of the error now has
  more detail:
  - The message names the exported function, as in `cannot read the
    guest's answer from se_query_term`.
  - The message says that the cause is a bug, or a guest that does not
    match the version of this module. The cause is not the program's
    input.
  - When the answer is not plaintext, the message names the kind of value
    that the answer is.

  The change covers the answers of `se_query_term`, `se_targets`,
  `se_operators`, `se_contexts`, `se_verify`, `se_target_limit`,
  `se_json_open`, `se_encrypt_record`, `se_decrypt_record`, `se_io`,
  `sa_token`, `sa_secret_key`, `sa_device_identity`,
  `sa_list_workspaces`, `sa_auth_runnable`, and `sa_auth_io`. The encrypt
  guest also returns steps. A step is a request for the host to do I/O.
  The error for a step that this module cannot read is now `ErrInternal`
  too.

- **A record field converts a number of another width or kind, as a
  query does.** A value sealed through `Cipher.Seal` for a field that
  declares a type is read as that type when the conversion is exact: an
  `int16` 1 for an `int8` field, an `int64` for an `int128`, a `float64`
  34 for an `int32`, an `int32` for a `float64` or a `decimal`, a
  `float64` 1.5 for a `float32`. It is stored as the same number sent at
  the declared width, so the stored bytes and terms do not change. A
  conversion that would lose something is still refused with
  `ErrEncoding`, reason `field_type`: a fraction or an out-of-range number
  for an integer, a number a float type would round, a float for a
  `decimal`. Text, a date, a timestamp or a UUID never converts to or
  from a number. Generated code already sends each value at its field's
  width, so it does not change.

### Fixed

- **A `[]any` nested more than 64 levels deep now encodes.** The frame
  encoder counted each element of a `[]any` as one level, and the `[]any`
  as another. So it refused a value nested past 64 levels. The decoders, in
  Go and in Rust, read values nested to 128 levels. A passthrough value
  that the SDK read could then fail to encode again. The encoder also
  refused an empty sequence or map at the deepest level. Now the encoder
  takes what the decoders take.
- **Other calls no longer wait behind a token refresh** (#1958). An
  `auth.Strategy` is shared by every encrypt and decrypt in a process, and
  about once every 15 minutes its token is refreshed with the token
  service. That request held the strategy until the service answered, so
  every other call that needed a token waited for it too, for as long as
  the request took: a new connection each time, and about a second when the
  service was slow. Now a refresh holds up only the call that started it,
  for every strategy: an access key, OIDC and a device session. Other calls
  get the current token at once while it still works. A call that finds no
  usable token, at startup or after the token has expired, waits for the
  exchange already in flight rather than starting a second one.
  - `ProfileStore.Close` waits for a token request already sent, so a
    device session's refresh in flight saves the rotated refresh token
    before the profile closes. Token calls waiting behind it fail with
    `ErrState`.
  - A device session's refresh still held up at the 30-second backstop now
    fails as a transport failure, and the profile stays open. Before, the
    backstop closed the profile.

### Fixed

- **The `encrypt` and `stashgen` READMEs say a query through a cipher with
  a binding is refused** (#1862). The refusal is `ErrEncoding`. Query
  through a cipher with the same scope and no binding, then open the row
  through the cipher with the binding. The READMEs did not say that such a
  query is refused.
- **The `encrypt` README's note on the context names bindings** (#1862).
  The context binds each value to its scopes and any bindings too. The
  note now gives `cipher.Scope(tenant).Bind(rowID)` as a way to tie a
  value to its row. A cipher with a binding cannot query. The note also
  keeps the `context_field` way. A `context_field` can query within one
  context. Before, the note offered only the `context_field`.

### Fixed

- **`stashgen -output` reads an absolute path as given** (#1901). Before
  this fix, it joined an absolute path to the package directory. So
  `-output /abs/path/file.go` wrote to `abs/path/file.go` in the package,
  or failed when that directory did not exist. On Windows, a path with a
  drive or a root, such as `\out\user_stash.go`, is also kept as given. A
  relative path is still relative to the package directory.
- **`stashgen` refuses an `-output` file outside the package's own
  folder.** The file declares the package's name and uses its names
  unqualified. So in another folder, or in a subfolder, it stopped that
  folder building, and `stashgen` still exited 0. Now `stashgen` exits
  non-zero, writes nothing, and names both folders. The rule is new,
  and also refuses a relative path such as `-output ../other/user_stash.go`.
  Before, `stashgen` accepted that path.
- **A second `stashgen` run through a symbolic link replaces its own
  file.** Say the package folder was reached through a link, and
  `-output` named the file by its real path. Then the second run did not
  recognise the file the first run wrote. The second run stopped because
  the file's names were already declared. `stashgen` now compares the files
  themselves, not only their paths.

### Changed

- **The two warnings your program prints at run time now start with
  `encrypt:`** (#1898). They started with `stashgen:`, although your
  program prints them, not stashgen. One says that a type prints its
  sealed fields in the clear. The other says that unexported fields are
  not encrypted and not stored. Each is printed at the same times as
  before.
- **No warning tells you to run stashgen with `-redact` for a type from
  another package** (#1898). That flag refuses such a type. The warning
  your program prints, and the one stashgen prints when it writes the
  file, now say that stashgen cannot add print methods to a type from
  another package. For a type in your own package, both still suggest
  `-redact`. The warnings that stashgen prints still start with
  `stashgen:`.

### Added

- `encrypt.ReleaseEngine` frees the compiled engine at once. Without it,
  the compiled engine is freed one minute after the last client closes.
  `ReleaseEngine` is safe to call more than once. A client or checker that
  is open when it is called keeps working. The compiled engine is then
  freed when the last of them closes. In a test binary, `ReleaseEngine`
  does not free the test builds that `encrypttest` clients and checkers
  run: those are kept until the test binary exits.

### Fixed

- A program that opens and closes clients one after another compiles the
  engine once, not once per client. Before, the compiled engine was freed
  when the last open client closed. So the next `NewClient` or
  `NewChecker` compiled it again, for about 1 second each. Now the
  compiled engine is kept for one minute after the last client or checker
  closes. The first compile also uses every core. `encrypt.ReleaseEngine`
  frees the compiled engine sooner.

- `encrypttest.AssertContexts` and `encrypttest.Contexts` compile the
  engine once per test binary, not once per call. Before, each call
  compiled it: about 1 second, or 10 to 50 seconds under the race
  detector. They now ask the test build that `encrypttest.NewClient` runs,
  so a test binary that uses both compiles one build. In this module's own
  tests, the three `AssertContexts` tests took 138 seconds under `-race`,
  and now take 5. A checkout of the repository now needs the test build
  for them (`mise run wasm:guest:build:deterministic`), as `NewClient`
  already does. A released module includes it.

- `encrypttest.NewClient` compiles the engine once per test binary, not
  once per client. A suite that started a client in each test compiled the
  engine again in every test. Under `go test -race` that took about 11
  seconds a test. Now the first client compiles it, on every core. Every
  later client starts in about 0.25 seconds under `-race`, and about 30
  milliseconds without it. Parallel tests that start clients at once wait
  for one compile, where before each compiled the engine itself.

## [0.1.0-rc.7] - 2026-11-25

### Upgrading from rc.6

Update the SDK, and `encrypttest` if your program imports it. The two
modules are released at the same version:

```sh
go get github.com/cipherstash/stack/languages/golang@v0.1.0-rc.7
go get github.com/cipherstash/stack/languages/golang/encrypt/encrypttest@v0.1.0-rc.7
```

If a `[]byte` field has an order index (`index=ore` or `index=ope`),
remove the index from its tag and run `go generate ./...` again. rc.7
refuses that index, and the calls that fail until the type is generated
again are listed under Breaking.

Code generated by rc.6 otherwise still compiles and runs. Generating again
also gives `Children` its new return type,
`encrypt.JSONChildren[eql.JSONEntry]`, which opens the children. Code that
keeps the result as an `encrypt.JSONToken` then takes `.Token()`.

Before you upgrade, check that no value you have stored is outside the new
range: an `encrypt.Date` from `-9999-01-01` to `9999-12-31`, and a
`time.Time` from `-009999-01-02T01:59:59Z` to
`9999-12-30T22:00:00.999999999Z`. A stored value outside it no longer
decrypts, and is reported as `ErrAuthentication`. The Breaking section
says how to check.

The EQL SQL has not changed since rc.6. The `eql-v4-install.sql` attached
to this release differs from rc.6's only in its version stamp. If you
installed rc.6's bundle, you do not need to run it again.

### Added

- **Read one child of a JSON node** (#1677). Your app can now read one
  level of a `JsonSearch` document without fetching the parent's whole
  subtree. The read takes three steps.
  1. Your app calls `Children(ctx, c, path)` on the field. `Children` now
     returns an `encrypt.JSONChildren[eql.JSONEntry]`.
  2. The database (EQL) runs `eql_v4.json_tree_children(col, $1::text)`,
     with `Token()` as `$1`. The database returns the parent's direct
     children as encrypted entries.
  3. Your app passes the entries to `Open(ctx, entries)`. `Open` checks
     each entry, then decrypts it.

  More detail:

  - Each entry opens to an `encrypt.JSONChildValue`. `Key()` gives a
    member's key, and `Index()` gives an element's index. `JSON` is the
    child's value as JSON text, or `{}` or `[]` for an empty object or
    array.
  - The key or index is encrypted with the value, and authenticated. The
    database returns an object's members in a random order. So the key is
    how your app tells the members apart.
  - `Open` checks each entry against the node at `path`. The entry's
    selector must be that path extended by its key or index. The entry's
    self tag must be the one that key or index gives under the parent's
    token.
  - An entry that is not a child of that node is `ErrEncoding`, with code
    `stack_encrypt::json_wrong_entry`.
  - `Open` does not check that the database returned every child, or which
    row an entry came from.
  - Within an array, the tags are not authenticated, and the database has
    the parent's token, so it can compute them. A database that forges them
    can return the children of `$.items[0]` for a read of `$.items[1]`, and
    `Open` accepts them. See the EQL `json_tree` leakage reference.
  - A child that is an object or an array with members does not open
    alone. `Open` refuses it as `ErrEncoding`, with code
    `stack_encrypt::json_not_a_leaf`. Read such a child with `Subtree` at
    its own path.
  - No guest export is added. `se_json_open` takes the operation
    `"children"`, and returns each child's key or index with its value.
    `Cipher.JSONOpen` refuses that operation. Open a children read with
    `JSONChildren.Open`.
  - `JSONChildren` prints and logs with the path and the token redacted,
    as `JSONSelection` and `JSONRead` do. `JSONChildValue` prints and logs
    redacted, since a key can be a customer's data.

- **Audit metadata for the ZeroKMS audit log** (#1067). ZeroKMS logs every
  data-key request with the identity that made it. `encrypt.AuditMetadata`
  adds facts about the call to that log, such as its purpose or a request
  ID. `cipher.Audit(metadata)` returns a cipher that sends the facts with
  every data-key request. `client.Audit(metadata)` returns a `Decrypter`
  that does the same for rows from any keyset.
  - Build the metadata with `encrypt.NewAuditMetadata()` and one method for
    each fact: `Text`, `Bool`, `Int`, `Int64`, `Float`, `Time`, `Null`,
    `TextList`, `List`, and `Map`. The parameter type of each method is the
    type of its value, so the compiler refuses a value of another type.
    There is no method for a `[]byte` or a `uint64`: send each one as text.
  - Every `Encrypt` and `Decrypt` through the cipher sends the facts. So
    does every read of an encrypted JSON document. A query asks ZeroKMS for
    no data key, so a query sends none. Refused metadata fails a query too.
  - `Audit` adds to the facts the cipher has. A fact replaces one that has
    the same key.
  - A time is sent as RFC 3339 text in UTC. A time outside the years 0 to
    9999 is refused with `ErrEncoding`. So is a key or a text that is not
    valid UTF-8, and maps and lists nested more than 32 levels deep. A
    float that is not finite is sent as null.
  - Printing an `AuditMetadata` shows its keys, quoted, and never a value.
  - ZeroKMS does not verify the facts, and a decrypt does not need them.
    ZeroKMS writes them to its logs. Do not send plaintext, anything
    derived from plaintext, or secrets.

- `encrypt.OIDCFederationWithDetectedWorkspace(provider, opts...)` and
  `auth.ProfileStore.OIDCWithDetectedWorkspace(ctx, provider, opts...)` use
  OIDC federation without naming the workspace. The workspace is
  `CS_WORKSPACE_CRN` if it is set. Otherwise it is the workspace of the
  session `stash auth login` saved for the CLI's current workspace. A
  `CS_WORKSPACE_CRN` that is not a CRN is an error, and the profile is not
  read. With neither, the error says to set `CS_WORKSPACE_CRN` or run
  `stash auth login`. `OIDCFederation` and `OIDC` with a named CRN work as
  before. (#1724)

### Breaking

- **Dates and timestamps must be in years -9999 to 9999.** The range was
  years -262143 to 262142. The engine now uses vitaminc 0.10, whose range
  is the `jiff` crate's. Every language's binding uses the same range, so
  every binding can decrypt a value any binding encrypts. The exact limits:
  - an `encrypt.Date` from `-9999-01-01` to `9999-12-31`;
  - a `time.Time` from `-009999-01-02T01:59:59Z` to
    `9999-12-30T22:00:00.999999999Z`.

  A date or instant outside the range is refused with `ErrEncoding`,
  naming the field, when it is encrypted or queried. The stored format is
  unchanged: a value in range has the same ciphertext and the same terms as
  before.

  A row stored earlier with a date or instant outside the range still
  passes authentication, but no longer decrypts. It is reported as
  `ErrAuthentication`, the error for a damaged ciphertext, because the
  engine reads its value as malformed. cipherstash/vitaminc#630 tracks a
  clearer error. PostgreSQL's `date` and `timestamptz` allow years after
  9999. If you might have stored one, check before you upgrade. Decrypt
  the column with the release you run now, or check its plaintext source.

- **An order index on bytes is refused** (#1577). A `[]byte` field tagged
  `index=ore` or `index=ope` is now a field error from `stashgen`. A plan
  built by hand with an `ore`, `ope` or `ore_block` output on a `bytes`
  field is refused by the guest (`index_not_admitted`) before any key is
  requested. No ordering operator
  is answered over bytes, so the field stored an order term that anyone
  who read the column could compare and that no query could use.
  `stashgen`'s notice for an index no generated method queries is gone
  with the case it described.
  - Code that rc.6 or earlier generated for such a field still compiles,
    but the guest refuses its plan when it is parsed. Until the tag is
    edited and `stashgen` is run again, `Encrypt` and `Decrypt` of that
    record type fail with `index_not_admitted`, as does its bytes field's
    `Field.Encrypt`. That includes rows that were stored correctly.
  - To upgrade, remove the index from the tag and generate again. Once the
    code is generated again, rows stored with the term still open: opening
    ignores a stored term the plan does not declare. The stored terms stay
    in the database until the row is written again or the column is
    dropped.

- **`Children` returns `encrypt.JSONChildren[E]`, not `encrypt.JSONToken`**
  (#1677). `stashgen` writes `encrypt.JSONChildren[eql.JSONEntry]`. The new type contains the token and opens the children.
  Regenerate with `stashgen` to get it.
  - Code that passes the result to a query keeps working, because
    `JSONChildren` binds as its token.
  - Code that keeps the result as a `JSONToken` takes `.Token()`.
  - `ChildCount` still returns a `JSONToken`.
  - A `*_stash.go` file generated before this release still compiles and
    runs. Its `Children` returns a `JSONToken`, and a cipher with a binding
    still refuses it.

### Changed

- **Against rc.6, a decrypt uses 13 times less CPU and 5 times less wall
  time.** The benches in cipherstash/benches#31 ran both releases as
  tagged, in alternating rounds. They ran on one Apple silicon laptop
  against ZeroKMS, with the CPU clock held steady. Each figure is the
  median of all 54 calls (6 rounds of 9) for 100 rows of 14 columns
  (1,400 values). "Native Rust" is the same engine, stack-encrypt, called
  from Rust with no WebAssembly.
  - Decrypt: 29 ms of CPU, against 390 ms in rc.6. Wall time: 114 ms,
    against 624 ms. Native Rust: 10 ms of CPU, 97 ms of wall time.
  - Decrypt a page of 100 rows from a 1M-row table: 29 ms of CPU, against
    400 ms. Wall time: 116 ms, against 641 ms.
  - Encrypt: 33 ms of CPU, against 444 ms. Wall time: 99 ms, against
    618 ms. Native Rust takes 97 ms, about the same wall time as rc.7.

  The items below each measure one change against the guest just before
  it, in a run of their own. Their figures are not comparable with these,
  or with each other.
- **Dropping a wazero option and building the guest for speed cut decrypt
  CPU to about a tenth.** The guest's runtime was built with wazero's
  `WithCloseOnContextDone`. That option
  puts a call back into Go at the top of every loop the guest runs, and the
  guest's cryptography is almost all loops. The runtime no longer sets the
  option, and the guest is now built at `opt-level = 3` rather than for
  size. These figures are medians of 9 calls on one Apple silicon laptop,
  with its CPU clock held steady.
  - 100 rows of 14 columns, against ZeroKMS: about 400 ms of CPU before,
    about 39 ms now. Wall time falls from about 660 ms to 280.
  - 100 rows of one 2 KB text or JSON column: 90 to 105 ms of CPU before,
    about 8 ms now.
  - The EQL build of the guest is about 1.9 MB larger: 6.8 MB, against
    4.9 MB.
  - The option's calls into Go were also the points where the Go
    scheduler could stop a running guest call. A garbage collector
    stop-the-world pause waits for the guest call in progress. So the
    guest now yields to the host every 64 data keys while it derives keys
    or opens or seals a batch (#1762). Decrypting 1,410 values against
    ZeroKMS, its longest step falls from 42 ms to 11 ms, and most steps
    take 1 to 2 ms. The step that decodes each ZeroKMS response is still
    long. The step that built a batch was long too (36 ms to encrypt 1,410
    values, which derives every search term): see the next item.
- **Building a batch no longer holds the guest in one long step**
  (#1768). The first step of an encrypt or a decrypt built every row of
  the batch before it paused, and for an encrypt that derives every search
  term. The guest now builds a batch's rows 64 data keys' worth at a time,
  and yields to the host between two chunks, as it does while it seals or
  opens them. So a batch yields about twice as often as before. A call
  that succeeds returns the same output. Fields with an EQL type (the
  types in `encrypt/eql`) are not built in chunks yet: the first step
  still prepares every such field of every row before it yields, and for
  an encrypt that derives all of their search terms. A decrypt of a batch
  with more than one row refused before any request to ZeroKMS now
  reports the first of those rows in row order, with the rows that leave
  out the same optional fields taken together, in the order the first of
  them appears. Before, within one such group of rows, a row whose stored
  context field was refused (not a context, or not the context the cipher
  names) was reported ahead of an earlier row whose context was refused as
  it was opened. Across groups the order does not change. A row whose
  stored fields do not fit the type is still refused first, before any row
  is built. The error now comes after the steps that build the rows before
  it, still with no request to ZeroKMS. Figures against a fake ZeroKMS
  that answers after 40 ms, for 3,334 rows of 3 sealed fields (10,002
  values):
  - Encrypt: the first step takes about 27 ms, against about 450 ms
    before. Each chunk takes about 3 ms.
  - Decrypt: the first step takes about 20 ms, against about 49 ms.
  - The first step still decodes and checks every row, and the last step
    writes the whole result (about 22 ms to encrypt, 10 ms to decrypt).
    Those two are now the longest steps.
- **A batch waits for ZeroKMS once per 1,500 keys, not once per 500.** The
  guest split a batch into requests of 500 keys and sent them one after
  another. The guest now sends up to 3 at the same time, and the client
  performs them in parallel. Decrypting 100 rows of 14 columns (1,400
  values) takes 134 ms of wall time, against 290 ms before the change.
  Encrypting them takes 115 ms, against 224 ms before. Each figure is the median of 6 rounds of 9 calls against
  ZeroKMS (3 rounds to encrypt). The rounds alternate with the previous
  guest, and the CPU clock was held steady. CPU time does not change, and the guest still yields
  every 64 keys. The guest holds at most 1,500 keys' wrapped material from
  ZeroKMS at a time.
- **Deriving a data key uses wasm SIMD** (#1779). The guest now depends on
  `zerokms-keyset` 0.3.4, in place of `recipher` 0.3.1. It builds that
  crate with SIMD: instructions that work on several values at once.
  Re-encrypting key material is the costly part of deriving a data key.
  Under wazero, 20,000 derivations take 65 ms with SIMD, against 315 ms
  without, and give the same keys. Decrypting 100 rows of 14 columns
  against ZeroKMS took about 38 ms of CPU without SIMD, in an earlier run
  of the same benches, and takes about 29 ms in rc.7
  (cipherstash/benches#31). That drop of 24% is close to the 23% that SIMD
  saved in a test of key derivation alone, but SIMD was not measured on
  its own in rc.7. wazero runs SIMD by default, so your app needs
  no change.
- **A stuck call is no longer interrupted.** A call that runs on 30 seconds
  after its context ended is a bug. The option that interrupted it is gone,
  so it now runs on.
  - The stuck call's own caller now waits until the call returns. Before,
    it got an error about 30 seconds after its context ended.
  - The client still closes. The calls queued behind the stuck call, and
    every later call, return `ErrState` at once. That includes a call
    waiting for one of the 64 slots for calls that reach ZeroKMS, or
    for its token.
  - `Close` releases the credentials and returns `ErrState` without
    waiting for the stuck call. If the call returns, the guest's memory
    is wiped and released.
- An `eq` query on a `TextOrdOre` field of text that ends in NUL, or is too
  long for block ORE, is refused before any key is requested, as an
  ordering of the same text is (#1668). It was refused with the same error
  after the keyset's index key was loaded.
- `Children` through a cipher with a binding now prepares the read, as
  `Selector` and `Subtree` do (#1677). Before, the cipher refused it. The
  token derives under the cipher's scopes alone. The children open under
  the scopes and the binding. A cipher with a binding still refuses
  `ChildCount`, since a count opens nothing.

- `vcffi` and `vcvalue` move to vitaminc `f1fc9ae74`, the commit vitaminc
  0.10.0 was released from. The host now checks the same date and
  timestamp range as the guests.

### Fixed

- **`Matches` on `TextMatch`, `TextSearch`, and `TextSearchOre` finds a
  name typed in part again** (#1398). Before this fix, "Mike Ng" did not
  find "Mike Nguyen". A stored value contains its 3-grams, and each
  two-letter word as a whole word. A 3-gram is a run of three characters,
  such as "mik" in "Mike". A query also asked for each of its two-letter
  words as a whole word. "Nguyen" contains "ng" only inside a longer word,
  so the query missed it.

  Now a query asks for its two-letter words only when the whole query is
  one two-letter word. A query of three characters or more asks for its
  3-grams alone.
  - "Mike Ng" finds "Mike Ng" and "Mike Nguyen".
  - "ke Ng" finds "Mike Ng".
  - "Ng" still asks for the whole word. The query finds "Ng" and "Mike
    Ng", and not "Nguyen".

  `Verify` keeps the same rows that the filter selects. Stored values do
  not change, so nothing needs re-encrypting.

- **A client goes on working after its RoundTripper panics during a
  ZeroKMS request** (#1780). A panic in the `http.RoundTripper` given to
  `WithTransport`, while it sends a ZeroKMS request, reaches the caller,
  which can recover it, as `net/http` does in each handler. But the
  operation that sent the request stayed paused in the guest.
  - A panic in `NewClient`, while it loaded the default keyset, left the
    client it was building open, with its guest memory and credentials.
    The caller never got that client, so could not close it.
  - Each panic during an encrypt or decrypt held one of the 64 slots for
    calls that reach ZeroKMS. Once enough were held, calls failed with "too
    many operations are paused". After 64, every such call failed.
  - The paused operation kept its plaintext and keys in the guest's
    memory until the client closed.

  The operation is now dropped, and its memory wiped, before the panic
  reaches the caller. `NewClient` also closes the client it was building.

- **ZeroKMS requests no longer fail when ZeroKMS closes an HTTP/2
  connection** (#1781). ZeroKMS closes each connection after a fixed number
  of requests, and tells the client which requests it did not process. Go
  sends those again on a new connection, but only when it can read the
  request body again, and the SDK gave it no way to. So a long-lived
  client saw an occasional encrypt or decrypt fail with `ErrTransport`:
  6 to 13 of 10,000 one-value decrypts, 16 at a time, in rc.6. The request
  now gives Go a fresh copy of its body each time it asks, and each copy is
  wiped when it is closed.

- **A panic or a hang in the application's code during a token request no
  longer closes the auth profile** (#1793, #1795). The `auth` package calls
  the application's own code during a call to its profile: the
  `http.RoundTripper` given to `auth.WithRoundTripper` (or to
  `encrypt.WithTransport`, which passes it on), and an `OIDCProvider`.
  - A panic there was recovered by wazero as a guest trap. That closed the
    profile for good, and the caller never saw the panic. Every later call
    that needed a token failed until the application opened the profile
    again. Now the panic reaches the caller, which can recover it, as
    `net/http` does in each handler, and the profile stays open.
  - A RoundTripper or provider that ignored its context held the profile's
    lock until it returned, so every caller that needed a token waited
    behind it. After 30 seconds the stuck-call backstop closed the profile.
    Now the call returns at its caller's deadline, other callers go on, and
    what the hung code returns later is discarded. At most 4 such calls are
    left running per profile; past that a call fails at once, with
    `ErrTransport`, until one returns. A device session's refresh is the
    exception: it is waited for until the backstop, so a rotated refresh
    token that comes back late is still kept.
  - Either way, the request body, which carries the access key or the
    refresh grant, is wiped.

## [0.1.0-rc.6] - 2026-11-18

### Upgrading from rc.5

Update the SDK:

```sh
go get github.com/cipherstash/stack/languages/golang@v0.1.0-rc.6
```

If your program imports `encrypttest`, add its module at the same version.
Without it, the program does not build. The Breaking section explains why.

```sh
go get github.com/cipherstash/stack/languages/golang/encrypt/encrypttest@v0.1.0-rc.6
```

The EQL SQL has not changed since rc.5. The `eql-v4-install.sql` attached
to this release differs from rc.5's only in its version stamp. If you
installed rc.5's bundle, you do not need to run it again.

Run `go generate ./...` again only if you generate code under Go 1.27 and
a struct has a `json.RawMessage` field. The Fixed section describes the
change.

### Added

- **`encrypttest.NewClient`: a client for your application's tests that
  needs no network and no CipherStash credentials** (#1696). It returns a
  real `*encrypt.Client` over a test build of the engine. Each data key
  derives from a seed in place of ZeroKMS. Your generated code runs
  unchanged, and EQL v4 columns accept the values it writes. Every keyset
  exists, selected by name or id. A cipher still refuses another keyset's
  value with `ErrForeignKeyset`, and a wrong context fails with
  `ErrForbidden`. `encrypttest.WithSeed` chooses the seed. The keys are not
  secret, so import `encrypttest` only from `_test.go` files.
  The release ships the two test builds of the engine in the `encrypttest`
  module, so a program that does not import it does not download them.

### Breaking

- **`encrypttest` is a module of its own:
  `github.com/cipherstash/stack/languages/golang/encrypt/encrypttest`.** Its
  import path is unchanged. A program that imports it, for
  `encrypttest.AssertContexts` for example, stops building with "no required
  module provides package" until you add the module at the SDK's version:
  `go get github.com/cipherstash/stack/languages/golang/encrypt/encrypttest@<version>`.
  `encrypttest.NewClient` fails the test when the two versions differ.

### Fixed

- **`stashgen` accepts an alias of `json.RawMessage` on Go 1.27.**
  Go 1.27 turns on `GOEXPERIMENT=jsonv2` by default, and under it
  `json.RawMessage` is itself an alias of `jsontext.Value`. A field declared
  with an alias of it, such as `type Doc = json.RawMessage`, was refused as
  a base64 byte slice: the generator looked only at the field's own type and
  at the type the whole alias chain stands for. It now looks at every type
  along the chain. A field declared as `json.RawMessage` itself was not
  affected.

- **`stashgen` writes the same file on Go 1.26 and Go 1.27 for a
  `json.RawMessage` member of an ordered path's array element.** Under
  `GOEXPERIMENT=jsonv2` the member's `encrypt.Path` was written with
  `jsontext.Value`, and the file then did not build on Go 1.26. It now
  names `json.RawMessage`. A field declared as `jsontext.Value` is still
  refused, now with a reason that asks for `json.RawMessage` in place of
  calling it a base64 string.

## [0.1.0-rc.5] - 2026-11-16

### Upgrading from rc.4

Install the `eql-v4-install.sql` attached to this release. Your Go code
needs no change. `AccessKeyCredentials` and its `Secret` type are new. You
can choose to use them.

The rc.4 bundle gives wrong results in two cases. The Fixed section
describes both. The rc.5 bundle corrects the first case and refuses the
second. If either case applies to your application, check the results it
got from rc.4.

The bundle drops the `eql_v4` and `eql_v4_internal` schemas with `CASCADE`,
and creates them again. Your columns and their data stay, because the
column types are in the `public` schema.

But PostgreSQL also drops every object of yours that uses an EQL function or
operator. That includes indexes, views, row-level security policies, and
`CHECK` constraints. PostgreSQL drops them without an error. When it drops a
restrictive policy, more rows of the table become visible. PostgreSQL's
notice lists only the first 100 objects it drops.

Do these steps before you install the bundle:

1. List your objects that use EQL. Run this query in each database that has
   EQL installed:

   ```sql
   WITH eql AS (
     SELECT 'pg_proc'::regclass AS classid, p.oid AS objid
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('eql_v4', 'eql_v4_internal')
     UNION ALL
     SELECT 'pg_operator'::regclass, o.oid
     FROM pg_operator o JOIN pg_proc p ON p.oid = o.oprcode
     JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('eql_v4', 'eql_v4_internal')
     UNION ALL
     SELECT 'pg_type'::regclass, t.oid
     FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE n.nspname IN ('eql_v4', 'eql_v4_internal')
   )
   SELECT DISTINCT pg_describe_object(d.classid, d.objid, 0) AS object
   FROM pg_depend d
   JOIN eql ON eql.classid = d.refclassid AND eql.objid = d.refobjid
   CROSS JOIN LATERAL pg_identify_object(d.classid, d.objid, 0) AS id
   WHERE d.deptype = 'n'
     AND coalesce(id.schema, '') NOT IN ('eql_v4', 'eql_v4_internal')
     AND d.classid NOT IN ('pg_operator'::regclass, 'pg_cast'::regclass,
                           'pg_amop'::regclass, 'pg_amproc'::regclass,
                           'pg_opclass'::regclass, 'pg_opfamily'::regclass)
   ORDER BY 1;
   ```

2. Save the definition of each object the query lists. For example, use
   `pg_dump --schema-only`, or `pg_get_viewdef` and `pg_get_indexdef`.
3. Install the bundle: `psql -f eql-v4-install.sql`.

Do these steps after you install the bundle, and before the application
sends queries:

4. Create each saved object again. Then run the query from step 1 again,
   and check that it lists the same objects.
5. If the application connects as a role other than the one that installed
   EQL, grant that role access again. The bundle issues no `GRANT`. The role
   needs `USAGE` on the schemas `eql_v4` and `eql_v4_internal`, and
   `EXECUTE` on all their functions. EQL's
   [permissions reference](../../packages/eql/docs/reference/permissions.md)
   lists the `GRANT` statements. The reference's examples name `eql_v3`, so
   write `eql_v4`.
6. Run `ANALYZE`.

### Added

- `encrypt.AccessKeyCredentials`: credentials from a struct your program
  fills. The struct has four fields: the client id, the client key, the
  client access key, and the workspace CRN (Cloud Resource Name).
  `NewClient` does not read the environment or the developer profile for
  these credentials. Each field has an `env` tag that names its `CS_*`
  variable, so a configuration loader such as go-envconfig or caarlos0/env
  can fill the struct. Pass it to `encrypt.WithCredentials`.
- `encrypt.Secret`: the type of the struct's two key fields. `fmt` and
  `slog` print a `Secret` as `[redacted]`. Every encoder that uses
  `encoding.TextMarshaler` writes it as `[redacted]` too, including the
  standard JSON and XML packages. Keep the credentials in an exported field
  of anything you print. `fmt` prints a value in an unexported field in
  full.

### Fixed

- **Comparisons on ORE columns gave wrong results when `public` was not on
  the `search_path`** (#1551, #1667). ORE is order-revealing encryption.
  This affected columns of the `…OrdOre` types and `TextSearchOre`. The rc.4
  functions `eql_v4.eq`, `eql_v4.lt`, `eql_v4.between`, and the other
  comparison functions for these columns used a bare `<` or `=`. A session
  can leave `public` off its `search_path`. Examples are a
  `SECURITY DEFINER` function with `SET search_path = ''`, and a role whose
  `search_path` leaves it out. In such a session, PostgreSQL used its own
  record comparison for the encrypted terms. That comparison compares the
  raw bytes, so the query returned the wrong rows, with no error. The rc.5
  functions name each operator with its schema, such as
  `OPERATOR(public.<)`.
- **PostgreSQL raises an error when a query compares two different EQL
  types** (#1547). Before, PostgreSQL compared a column of one type with a
  query value of another type as plain `jsonb`. PostgreSQL then returned
  false for equal values, with no error. Now the comparison raises
  `operator … is not supported for …`. An example is a
  `public.eql_v4_text_search` column compared with `@@` against an
  `eql_v4.query_text_match` value. A query that returned no rows now fails.
  The queries the Go SDK builds name the matching type, so they are not
  affected.
- **An oversized token lifetime no longer makes the client refresh on every
  request** (#1553). The credential guest added the server's `expires_in` to
  the clock without a limit. A value too large to add overflowed, so the
  token looked expired already. The guest now limits a token's lifetime to
  30 days.
- **The credential guest wipes the profile files it reads** (#1553). When
  it read `auth.json` or `secretkey.json`, it could leave copies of their
  contents in guest memory without wiping them. The guest now reads each
  file into a buffer that it wipes.
- **A failed write into guest memory no longer leaves the data in a guest
  buffer** (#1550). When the client could not record where a buffer was,
  the bytes stayed in guest memory. The client now checks where it will
  record the buffer before it allocates one. If a write fails after the
  allocation, the client zeroes the bytes.

### Changed

- **The bundle's other comparison functions also name the schema of each
  built-in operator and function they call** (#1551). For example, the
  functions write `OPERATOR(pg_catalog.@>)` and
  `pg_catalog.cardinality(...)`. The results of these functions do not
  change.
- **The embedded crypto guest wipes more copies of plaintext before it
  frees them** (#1643). The copies were in the match index's lowercasing,
  the decoding of JSON paths and predicates, and the opening of a sealed
  JSON document. Stored values and query terms do not change.

### Changed

- **An `encrypt_into` field takes a scope and a binding.** A cipher with a
  scope or a binding refused a struct with a field that names an EQL type,
  as `ErrEncoding`. It now seals the field as it seals any other. The scope
  and the binding come after the column in the field's context: the search
  terms derive under the column and the scope, and the value is sealed
  under the binding too. The EQL value stores the table and the column
  alone, in `i`. Open it through a cipher with the same scope and binding,
  and query it through a cipher with the same scope. `Plan.Validate` takes
  a plan with `Extension` or `Bind` and a target field. Values stored
  through a cipher with no scope and no binding do not change.
  - A `JsonSearch` document is found and read in the same way. A query,
    and a read prepared with `Selector` or `Subtree`, derive under the
    column and the scope.
  - `Cipher.JSONOpen` opens a read's rows through a cipher with a binding,
    where it refused one. Every row of one call opens under that binding.
  - `Selector` and `Subtree` take a cipher with a binding, where they
    refused one as `ErrEncoding`. The selector or the tokens derive under
    the cipher's scopes alone, so they are the ones a cipher with the same
    scopes and no binding derives. The entries open under the scopes and
    the binding. So a read through a cipher with a binding reads that
    binding's row. `Cipher.QueryTerm` takes a binding for the `selector`
    and `subtree` operators for this. A query still refuses a binding,
    and so do `Children` and `ChildCount`, whose tokens open nothing.

## [0.1.0-rc.4] - 2026-11-13

### Upgrading from rc.3

The EQL v4 SQL has not changed since rc.3, so a database with the rc.3
bundle installed needs nothing new. That includes the new `Json` type: the
rc.3 bundle already defines its column type, `public.eql_v4_json`.

In the code:

1. Remove one of the two order indexes from any field tagged with both
   (`index=ore;ope` or `index=ore;ore_block`) before you run `stashgen`
   again. `stashgen` now refuses such a field.
2. Rename `Cipher.Extend` to `Cipher.Scope` and `Cipher.Extension` to
   `Cipher.Scopes`. The old names still work until 0.1.0.

### Breaking

- **A field declares at most one order index** (#1233). The engine refuses
  a field tagged `index=ore;ope` (or `ore;ore_block`), so `stashgen` now
  reports it as a field error at generate time, and a plan built by hand
  with both is refused by the guest (`overlapping_outputs`) before any key
  is requested. Before, the field stored both terms and every query used
  the ORE one; the OPE term cost a write and told anyone who read the
  column how its values order. `stashgen`'s notice for a second order index
  is gone with the case it described; the notice for an order index on
  bytes stays.

- **`Cipher.Extend` is now `Cipher.Scope`, and `Cipher.Bind` is new**
  (#1487). A scope narrows the data and the queries over it. A binding ties
  a ciphertext to its row: it is in the stored context, after every scope,
  and in no query context. So `cipher.Scope(tenant).Bind(rowID)` seals a
  row that a query through `cipher.Scope(tenant)` still finds, and that
  opens only through a cipher with the same binding. A query through a
  cipher with a binding is refused as `ErrEncoding`. `Extend` and
  `Extension` stay as deprecated aliases of `Scope` and `Scopes` until
  0.1.0. The stored bytes of a cipher with no binding do not change.
- The plan wire form has a plan-level `bind` key, a list of parts, beside
  the field specs. `record.Plan` has a `Bind` field. An EQL type refuses a
  binding, as it refuses an extension. `bind` is a reserved field name, as
  `context_field` is: a record with a field called `bind` is refused by
  `Plan.Validate`, so every `Cipher` call on it fails with `ErrEncoding`.

### Added

- **Store a JSON document as one ciphertext, with no index: the EQL type
  `Json`** (#1636). A struct, map, slice or `json.RawMessage` field tagged
  `encrypt_into=Json` is stored as an `eql.JSON` in a `public.eql_v4_json`
  column. The stored value is `{v, i, c}`, where `c` holds the document's
  JSON text as one ciphertext. It shows the document's size and nothing
  else. Use it for a document that is read back whole and never queried.
  `JsonSearch` stays the type for a document the database searches.
  - The field takes the Go types a `JsonSearch` field takes, and the same
    rules: a document is written with `encoding/json`, text that is not a
    document is refused as `ErrEncoding`, and an optional field says
    `null=sql`.
  - The field's entry in `Fields` has `Encrypt` and no query method.
  - Before, the engine listed `Json` as a type it could not produce, and
    `stashgen` refused the tag. `eql.Types` now lists it as producible,
    with the plaintext kind `json`.
- `Checker.Contexts` and `Cipher.Contexts` show the contexts a plan's
  fields are sealed and indexed under, before any key is requested: one
  line per field, then one indented line with its context, such as
  `email\n  context: users / email\n`. A cipher shows its extension
  applied. The text is the engine's, and the same text a Rust record's
  `contexts()` prints for the same declaration, so the two SDKs agree.
  `gensupport.Declaration.Contexts` asks the same of a generated record's
  declaration.
- The `encrypttest` package: `encrypttest.AssertContexts` pins a generated
  record's contexts in a test, one `encrypttest.Field(name, parts...)` per
  field, in order. A part is a string, a fixed-width integer, a `[]byte`, a
  nested `encrypttest.List`, or a placeholder such as
  `encrypttest.Extension()`, and renders as the engine prints it, so a Rust
  test states the same parts. The failure names the first field whose
  context differs. `encrypttest.Contexts` returns the engine's text.

### Changed

- The embedded WASI guests are built with Vitamin C 0.9. Its frame codec
  writes plaintext into a buffer that wipes each allocation it outgrows, not
  only the last one. Stored values do not change, and rows that rc.3 wrote
  still open.

## [0.1.0-rc.3] - 2026-11-02

### Upgrading from rc.2

The new JSON queries need the SQL types and functions in this release's EQL
v4 bundle: `Match` binds an `eql_v4.query_json_predicate`, and
`Elements.<Array>.Match` an `eql_v4.query_json_elements`, which
`eql_v4.json_tree_match` and `eql_v4.json_tree_element_match` read. A
database with the rc.2 bundle has none of them, and PostgreSQL refuses the
query because the type does not exist. Install the `eql-v4-install.sql`
attached to this release (`psql -f eql-v4-install.sql`).

Re-running it keeps your columns and data, since the column types live in
`public`. But it drops the `eql_v4` and `eql_v4_internal` schemas with
`CASCADE` and creates them again, and it issues no `GRANT`. That removes
every index built on an `eql_v4` function (`eql_v4.ord_term(col)` and the
like) and every grant on those schemas and their functions. After it runs,
and before the application sends queries:

1. If the application connects as a role other than the one that installed
   EQL, grant it access again: `USAGE` on the schema `eql_v4` and `EXECUTE`
   on all its functions, and the same for `eql_v4_internal`, which equality,
   ordering and JSON queries reach. Any `ALTER DEFAULT PRIVILEGES` in those schemas went
   with them too. Without this the application's queries fail with
   `permission denied for schema eql_v4`. EQL's
   [permissions reference](../../packages/eql/docs/reference/permissions.md)
   lists the statements; its examples name `eql_v3`, so write `eql_v4`.
2. Re-create the indexes, then run `ANALYZE`.

### Added

- **Bind a whole jsonpath filter on a `JsonSearch` field as one parameter
  (#1443).** Every `JsonSearch` field gets
  `Fields.<Field>.Match(ctx, cipher, predicate, vars, opts)`, which takes
  what plaintext `jsonb_path_match(col, $1, $2)` takes: a jsonpath predicate
  and its variables (any value `encoding/json` writes as an object, or a
  `json.RawMessage` of one; an empty map when there are none). A nil `vars`
  (nil, or a nil map, slice or pointer) is not "no variables": it is SQL
  `NULL`, as pgx and `database/sql` bind it over plaintext, so the operand
  is empty, binds as `NULL`, and matches no row. `vars` that write the JSON `null` are refused
  as not an object, as plaintext refuses them. It returns an
  `eql.JSONSearchPredicateQuery` for
  `col @@ $1::eql_v4.query_json_predicate` or
  `eql_v4.json_tree_match(col, $1::eql_v4.query_json_predicate)`. The engine
  parses the predicate and compiles it into a tree of the operands `EqAt`,
  `Selector`, `At.<Path>` and `Elements.<Array>.Match` derive; the Go side
  reads none of it. The grammar is paths of `.key`, `."quoted key"` and
  `[*]`; `==`, `!=`, `<`, `<=`, `>`, `>=` against a variable or a JSON
  literal; `exists(path)` and `exists(path ? (@.a == $x && @.b > $y))`; and
  `&&`, `||`, `!(…)`. A construct it cannot answer is refused as an
  `*encrypt.Diagnostic` wrapping `encrypt.ErrEncoding`, never compiled to a
  tree that drops a leaf; an ordering at a path the tag does not order is
  `encrypt.ErrTerm`. Each row answers as `jsonb_path_match` does over its
  plaintext, save five documented cases (lax array unwrapping and wrapping,
  a string compared with a number, folded ordering terms, and an ordering
  of a `null` that is NULL rather than false outside an odd number of `!`,
  which returns the same rows). The tree is
  evaluated inside a function, so no index engages: `EqAt`, `Contains` and
  `At.<Path>` stay the indexed form. The embedded EQL guest names the
  `eql_v4.query_json_predicate` domain, so `Checker.Operators` lists `match`
  (input `predicate`) on every `JsonSearch` field, and the guest reports a
  refused predicate as a malformed input rather than an internal failure.

- **`Diagnostic.Construct` and `Diagnostic.At` (#1443).** A refused `Match`
  predicate names the construct in the grammar's words (`` `like_regex` ``,
  `a position (`[2]`)`) and the byte offset in the predicate where it
  starts. Neither carries text from the predicate.

- **Test several members of one array element of a `JsonSearch` field
  (#1442).** A field whose `ordered=` paths name members beneath an array's
  wildcard (`$.contacts[*].relationship;$.contacts[*].calls`) gets
  `Fields.<Field>.Elements.<Array>.Match`, one accessor per array, named as
  `At` names a path (`Elements.Contacts`). `Match(ctx, cipher, opts,
  predicates...)` returns an `eql.JSONSearchElementsQuery` for
  `eql_v4.json_tree_element_match(col, $1::eql_v4.query_json_elements)`,
  which finds a row where one element passes every predicate. An `EqAt` and
  an ordering at the array's paths can each be answered by a different
  element. The generated `Paths` names each array's ordered members, nested
  as the JSON nests them (`Paths.Profile.Contacts.Relationship`), and
  `encrypt.AtPath(path)` makes the predicates: `Eq`, `Lt`, `Lte`, `Gt`,
  `Gte` and `Between`. A path's type, `encrypt.Path[E, T]`, carries its
  array and the member's Go type from the document's struct (`any` for a
  `json.RawMessage`), so a value of another type, or a predicate on another
  array's member, does not compile. `Paths` holds only fields, so no JSON
  key is reserved. For a member named at run time, the array accessor's
  `Member("relationship")` makes the same predicates with `any` values.
  Each comparison is of the member's ordering term, so `Eq` compares text
  case- and accent-folded and integers past 2^53 can tie; `EqAt` stays
  exact. A member named at run time that the field does not order is
  refused before the engine is asked, with `encrypt.ErrTerm`, naming the
  member and the array; no predicates, a zero `ElementPredicate` and a
  member with a wildcard are refused with `encrypt.ErrEncoding`. An array
  whose members `Paths` cannot name (a key with no Go name, or one name for
  two paths) gets no accessor and a notice, as two arrays with one
  accessor name do. A row whose array is
  longer than `JSONReadOptions.WildcardBound` (64 by default) fails the
  query with SQLSTATE 22023. An `ElementPredicate` prints and logs its
  member and comparison, never its values. The embedded EQL guest now names
  the `eql_v4.query_json_elements` domain, so `Checker.Operators` lists
  `element_match` (input `path_predicates`) on a field that orders a path.

### Fixed

- **`Cipher.Seal` refuses an unknown key in every row.** A row
  (`record.Source`) that left out a `null=sql` field and carried a key the
  plan does not name had the expected number of keys, so the unknown key was
  dropped without a word. It is now refused, as it always was when the
  counts differed, with an `ErrEncoding` diagnostic naming the key
  (`unknown_field`). Code that passed such a row now gets the error.

- **An unbounded `Limit` cuts its page to the largest SQL `LIMIT`.**
  `Limit.FetchOr` returned any page it was given, so a page of 2^63 or more
  reached `database/sql` as a `uint64` it refuses. It now returns at most
  `math.MaxInt64`. The `Stats.Rows` doc no longer suggests
  `greatest(reltuples, 0)`: `reltuples` is -1 for a table never analysed,
  an unknown count rather than an empty table, so read it with a
  `reltuples >= 0` filter and page while the count is unknown.

- **A refused request from the guest wipes its bearer token.** A request
  with no method or URL was refused without wiping its headers, which carry
  the bearer token, or its body. It now wipes both, as every other refusal
  there does.

### Breaking

- **Every `encrypt/eql` type prints and logs redacted (#1443).** `String`,
  `Format` (every verb, `%#v` included) and `LogValue` write the type's
  name and `[redacted]` (`eql.TextEq{[redacted]}`, `eql.TextEq{}` when
  empty), never the bytes: a stored value holds ciphertext and terms, and a
  query value terms. Before, each type was a bare `[]byte` to `fmt` and
  `slog`: `%s` and `%q` gave its JSON, and `fmt.Sprint(v)`, `%v` and `%x`
  its bytes as numbers or hex. They now give the redacted text, with no
  error. A caller that printed or logged the JSON with `%s` calls the new
  `Reveal()` at that call (`slog.Debug("stored", "email", v.Reveal())`),
  which returns the JSON as a string; code that reads the JSON converts the
  value, `string(v)` or `json.RawMessage(v)`, or calls `v.MarshalJSON()`.
  `Value` is unchanged. Generated by eql-codegen for every type.

## [0.1.0-rc.2] - 2026-10-26

rc.1 and rc.2 were tagged without sections of their own, so this section
holds every change up to rc.2.

### Added

- **A two-letter word is searchable in `TextMatch`, `TextSearch` and
  `TextSearchOre` (#1309).** The EQL v4 match types index each two-letter
  word whole, beside the 3-grams of the text, so a two-letter surname such
  as "Ng" stores into a `TextMatch` field (it was refused with `ErrTerm`),
  and `Matches` with "ng" is a query (it was refused) that finds the rows
  holding the word "Ng", not "Nguyen". A query's two-letter words must be
  whole words of the row: "Mike Ng" does not find "Mike Nguyen". Text that
  cuts no token, an empty string or one letter, is still refused by
  `TextMatch` and stored with the empty filter by the search types. The
  word token is one more token per two-letter word, in the same filter, so
  someone who clusters tokens across rows can tell "Ng" from "Nguyen".
  A native `index=match` field takes no options yet (#1112), so this
  reaches Go through the EQL types only.

- **Encrypted JSON documents of Go types** (#1351). A struct, map or slice
  field tagged `encrypt_into=JsonSearch` is a document: the generated code
  marshals it with `encoding/json` when it seals it, and reads the opened
  document back into the declared type (`gensupport.GetDocument`,
  `GetDocumentPtr`), so 64-bit integers and finite `float64`s round-trip
  exactly. A pointer to one takes `null=sql`. The rest of a document comes
  back as `encoding/json` reads it: invalid UTF-8 in a string becomes
  U+FFFD, a nil map or slice is stored as JSON `null` (not `{}` or `[]`),
  and a `time.Time` inside a document is stored as RFC 3339 text in its
  own offset, which `EqAt` and the orderings compare as text. `stashgen` refuses, when it
  runs, a type `encoding/json` cannot carry both ways: an interface such as
  `any`, a struct field `encoding/json` drops (unexported, tagged
  `json:"-"`, or two writing one member), a field tagged
  `json:",string"` (stored as a JSON string, which a query by its number
  does not match), an embedded pointer to an
  unexported struct (written, never read back), a one-way `MarshalJSON` or
  `MarshalText`, a channel, a function, a scalar, or a `[]byte`. The `Fields` entry's operands are Go
  values now: `Contains`, `ContainedBy`, `EqAt`, `Lt`, `Lte`, `Gt`, `Gte`
  and `Between` take `any`,
  a `json.RawMessage` crossing as the JSON text it is and anything else
  marshalled (`gensupport.JSONText`); a `[]byte`, a type defined over
  one, or a pointer to either is refused, and so is a containment needle
  that is a Go string, a pointer to one, or writes JSON `null`. A zero
  struct field without `omitempty` narrows a containment query, so
  `Contains` on a field whose type holds a struct refuses a needle of that
  type (`gensupport.NewDocumentField`); the generated doc comments say how
  to write a needle. `encrypt.DecodeJSON[T]` reads a value a selection or
  subtree read opened into a Go type, numbers in an interface as
  `json.Number`. An error from either direction names a Go type and never
  the value.

- **Encrypted JSON documents with `stashgen`** (#1351, #1352). A
  `json.RawMessage` field tagged `encrypt_into=JsonSearch` (options:
  `ordered=$.a;$.b[*].c`, `sealed_root=false`) is stored as an
  `eql.JSONSearch` in a `public.eql_v4_json_search` column; a
  `*json.RawMessage` field takes `null=sql`. Its `Fields` entry has
  `Contains`, `ContainedBy`, `EqAt`, `Selector`, `Subtree`, `Children` and
  `ChildCount`, and `At.<Path>` per ordered path with `Lt`, `Lte`, `Gt`,
  `Gte`, `Between` and the path's own `Selector`; at a wildcard path their
  operands are compared over every match (`eql_v4.json_tree_path_query`),
  since `->` there returns an unspecified element. `encrypt.JSONSelection`
  and `encrypt.JSONRead` open the rows `->` and `eql_v4.json_tree_subtree`
  return against the request that prepared them (`OpenOne` refuses a
  wildcard read up front); `encrypt.JSONSelector`, `JSONToken` and
  `JSONTokens` bind as `text` and `text[]`, and a zero selector, token or
  token list is refused rather than bound. `JSONToken`, `JSONTokens`,
  `JSONSelection` and `JSONRead` print and log with the tokens, the
  selector and the path redacted; `encrypt.JSONValue` holds plaintext and
  prints it. A `json.RawMessage` sealed any other way stays
  bytes. `gensupport.JSON`, `TargetOptions`,
  `Declaration.Options` and the `JSON*` helpers are the generated code's.

- **Query and read an encrypted JSON document, at the record level**
  (#1350, #1352). `Cipher.QueryTerm` derives a document field's operands:
  `QueryTerm.Encoding` says what the term holds, and `QueryTerm.Text`
  carries a selector, a node's token or a read's tokens.
  `Cipher.JSONOpen` opens the rows a selector or subtree read returned
  against the request that prepared it. `record.Operator.Input` names an
  operator's input. Generated methods follow with `stashgen`.

- **The EQL types for an encrypted JSON document** (#1348):
  `eql.JSONSearch` (`public.eql_v4_json_search`), its containment needle
  `eql.JSONSearchQuery`, its ordering operand
  `eql.JSONSearchLeafQuery` and its entry `eql.JSONEntry`,
  generated from the EQL catalog. The names are the ones EQL v3 gives its
  searchable JSON document; `eql.JSON` stays the storage-only type. The
  engine stores one from the module's own plans, and `stashgen` generates
  fields tagged `encrypt_into=JsonSearch`.

- **Decimals, dates and timestamps take an order index (#1236).** An
  `encrypt.Decimal`, `encrypt.Date` or `time.Time` field takes `ore` and
  `ope`, and the generated code gives it `Lt`, `Lte`, `Gt`, `Gte` and
  `Between`. A decimal orders by value (`1.5` ties `1.50`), a date by its
  day, and a timestamp by the microsecond, truncated as its equality term
  is. The EQL types `DateOrd`, `DateOrdOpe`, `DateOrdOre`, `TimestampOrd`,
  `TimestampOrdOpe`, `TimestampOrdOre`, `NumericOrd`, `NumericOrdOpe` and
  `NumericOrdOre` are producible with `encrypt_into=`.
- **An optional field: a sealed field declared over a pointer (#1298).**
  `DOB *encrypt.Date` with `stash:"dob,encrypt_into=Date"` generates (it
  was refused as a composite, #1293), and `Decrypt` gives `nil` back for a
  `nil`. The new `null=` tag part says how `nil` is stored:
  `null=sealed` seals it as a null as long as a value of the field's type,
  so the column does not show which rows have no value; `null=sql` stores
  nothing, so the field's columns are SQL `NULL` and its member in the
  generated type is a pointer. `stashgen` picks `null=sealed` for a field
  whose type has a fixed width (a bool, a number, `encrypt.Date`,
  `time.Time`, `encrypt.Decimal`, the 128-bit integers) and whose only
  index, if any, is equality, and asks for `null=sql` to be written on any
  other: a null has an equality term and no other, and text shows its
  length. Beside equality a sealed null stores the term every nil of the
  field shares, and a generated `EqNull` method derives its `eq` query,
  which finds the rows whose value is absent. A generated `EncryptNull`
  method seals `nil` for an update of one such column, which writing SQL
  `NULL` would not store. A stored null read into a
  field that is not a pointer is an error from `Decrypt`. `-model` does not
  map a `null=sql` field yet.

### Breaking

- **`eql.SteVecDocument` and `eql.SteVecQuery` are gone.** They named
  EQL v4's SteVec domains, which the engine never produced and the v4
  bundle no longer carries: in v4, `public.eql_v4_json_search` is the
  JSON tree document, `eql.JSONSearch`, and `eql.Types` lists it in
  their place.

- **An opaque struct seals as a storage blob, and reads the JSON it used
  to (#1347).** `stash:"context=...,opaque"` now seals the struct as one
  blob in vitaminc's storage profile, version 1 (`vcffi.MarshalStorage`),
  the format vitaminc keeps readable across releases and languages, where
  it sealed the JSON document `encoding/json` wrote. Rows sealed before
  still decrypt: `Decrypt` reads a value that is not a blob as JSON.
  **Run stashgen again:** generated files name
  `gensupport.GeneratedVersion2`, so a file generated before does not
  compile against this release (it would seal blobs keyed by Go field
  names that the regenerated file could not read). The generated shape
  struct names each field `vc:"name,default"`, so a field added to the
  struct later reads as its zero value from a blob sealed before it, as
  it did from JSON. A field added to a nested struct type has no such
  tag: give it a pointer type, or rows sealed before it do not decrypt.
  **Upgrade every reader before any writer:** an earlier release cannot
  read a blob, so a rolling deploy or a rollback that runs an earlier
  release after this one has sealed a row fails to decrypt that row.
  What else changes for a program: a NaN or infinite float now seals
  (JSON refused it with `ErrEncoding`); a nil slice or map comes back
  empty, not nil, from a blob; `Encrypt` refuses, as `ErrEncoding`
  wrapping `vcffi.ErrUnwritable`, a string that is not UTF-8 (JSON wrote
  U+FFFD), a value nested more than 128 levels deep, and two map keys
  whose `MarshalText` spells alike. `stashgen` refuses in an opaque
  struct `encrypt.Decimal` and `encrypt.Date` (the storage profile has no
  form for them), a type with only one of `MarshalText` and
  `UnmarshalText`, a map key that is not an integer, a string, bytes or
  text, and a type that only `MarshalJSON` carries over a struct with
  unexported fields. **Rows already sealed with an `encrypt.Decimal` or
  `encrypt.Date` in an opaque struct do not decrypt under this release**,
  since no generated file can name the field: before upgrading, decrypt
  them with the earlier release, change the field to a string (or to its
  parts), and encrypt them again; the earlier release writes JSON, which
  this release reads. A blob a later release writes is
  `encrypt.ErrStorageVersion`. This takes vcffi from the unreleased
  cipherstash/vitaminc#526 by pseudo-version; the storage format is a
  compatibility commitment only once vitaminc releases it, so no Go
  release should be cut while the pin is a pseudo-version.
- **Every order term changes: re-derive stored `ore`, `ope` and
  `ore_block` index terms.** The engine moved to vitaminc 0.8, clww-ore 0.6
  (formerly cllw-ore) and ore-rs 0.10, and both order schemes now derive
  different terms for the same value, so a query term no longer compares
  with an order term stored before. Ciphertexts and equality terms are
  unchanged.
- **An `int8`, `int16`, `uint8` or `uint16` sealed field seals at its own
  width; run stashgen again.** It used to seal as a 32-bit integer. Values
  stored before do not decrypt under the regenerated declaration: the
  engine checks the stored leaf's kind against the declared one and
  refuses an int32 leaf for an `int16` field. Equality terms are the same
  at every width, order terms are not. To keep reading stored values,
  declare the field `int32` or `uint32` (or re-encrypt them).
- **Run stashgen again.** A field's query methods are now one per operator
  the engine answers on it (`Eq`, `Lt`, `Lte`, `Gt`, `Gte`, `Between`,
  `Matches`), in place of one per index (`Equality`, `Match`, `Ore`, `Ope`,
  `Query`, `JSON`). A file generated by the alpha's stashgen no longer
  compiles against this library.
- **`Cipher.Query` and `Cipher.Derive` are gone**, with the guest's
  `se_query` export. Generated methods derive terms through
  `Cipher.QueryTerm`, named by operator.
- **`gensupport.Field`** loses `Equality`, `Match`, `Ore`, `Ope`, `Query` and
  `JSON`, and gains `Term` and `Range`; `gensupport.Matches` and
  `gensupport.EQLMatches` derive match queries.
- **`stashgen.Engine.Check` returns the operators each field answers**:
  `Check(ctx, d) (map[string][]stashgen.Operator, error)`. An engine
  implemented outside this module (a wrapper, or a fake in a generator's
  tests) changes its `Check` to return them; `enginetest.Static` shows the
  table.
- **An `int8`, `uint8` or `byte` field takes no `ore` or `ope` index; drop
  the index and run stashgen again.** With 256 values, an order term ranks
  every row among 256, which a few known rows resolve to the values, the
  leak a `bool`'s order term is already refused for. The engine refuses the
  declaration as it refuses one on a `bool`, so stashgen stops at it. The
  field keeps `equality` and `Eq`; a value that must order declares a wider
  type.
- **Every ORE and OPE term changes bytes; encrypt indexed rows again.**
  Order terms now encrypt through cllw-ore's vitaminc schemes, for every
  type: integers of every width, floats, text and bytes. A term v0.1.0-alpha.1
  stored does not compare with one this release derives, and nothing
  refuses it: `Lt`, `Between` or an `ORDER BY` over a column holding the
  alpha's terms silently misses or misplaces rows. Re-derive a column's
  order terms (encrypt its rows again) before querying it.

### Added

- **The date, timestamp and numeric EQL v4 types are producible** (#1130):
  `Date` and `DateEq` from an `encrypt.Date`, `Timestamp` and `TimestampEq`
  from a `time.Time`, and `Numeric` and `NumericEq` from an
  `encrypt.Decimal`, with `encrypt_into=`. The `Eq` types answer `Eq`:
  `NumericEq` normalises the scale (`1.5 = 1.50`) and `TimestampEq` compares
  to the microsecond (truncated, never rounded), while each value opens as it was sealed. A
  `time.Time` seals its instant and opens in UTC. Their `Ord`, `OrdOpe` and
  `OrdOre` types follow (see above).
- **Every integer width, 128-bit integers, dates, timestamps and decimals
  as sealed fields** (#1144). Each integer type seals at its own width
  (`int8` as an int8, `uint16` as a uint16), so `record.Kind` and
  `gensupport` gain `Int8`, `Int16`, `Int128`, `Uint8`, `Uint16`,
  `Uint128`, `Decimal`, `Date` and `Timestamp`. A `time.Time` field seals
  as a timestamp and opens in UTC. `encrypt.Date`, `Int128`, `Uint128` and
  `Decimal` are vitaminc's `vcvalue` types, with `encrypt.DateOf`,
  `ParseInt128`, `ParseUint128` and `ParseDecimal` (which refuses NaN and
  the infinities with `ErrNonFiniteDecimal`). Equality applies to all of
  them, ORE and OPE to every integer width but 8 bits, and to decimals,
  dates and timestamps (see above). The value-kinds fixture
  test opens a record the Rust lowering sealed and derives the same terms.
- **Any built-in Go integer field takes an integer EQL type** (ADR-0002):
  an `int16` or a `uint16` into `Integer`, an `int` into `Bigint`. The
  field is sealed at the type's width and opens back into the field's
  type. A type wider than the EQL type (an `int64` into `Integer`) is range
  checked value by value, and `Encrypt` refuses a value that does not fit
  with `ErrEncoding`. `encrypt.Int128` and `Uint128` are not converted.
- **Range query types in `encrypt/eql`**, one per ordered family and order
  index: `eql.IntegerRangeOreQuery`, `eql.IntegerRangeOpeQuery`,
  `eql.TextRangeOreQuery`, `eql.TextRangeOpeQuery`, and the same for
  `smallint`, `bigint`, `date`, `timestamp`, `numeric`, `real` and `double`.
  Each holds both bounds of one `BETWEEN` (each bound the single-bound
  domain's `ob` or `op` value, in a `{v, i, lo, hi}` envelope) as the JSON
  value `eql_v4.between(column, $1::eql_v4.query_<family>_range_<ore|ope>)`
  takes, so a range binds as one parameter. The cast to the exact range
  domain is required, or the statement fails with SQLSTATE 42725. Each type
  implements `driver.Valuer`, `sql.Scanner` and JSON like the other query
  types. They are not in
  `eql.Types`, which lists stored types, and no generated method returns one
  yet: `stashgen` does not construct a range query operand, although the
  ordered EQL types are producible and expose single-bound comparisons.
- **`encrypt.MatchQuery` and `encrypt.EQLMatchQuery`**: what a `Matches`
  method returns. Each carries the term or EQL query value to bind,
  `Verify` (check decrypted rows, since a match can return false positives)
  and `TargetLimit` (size the fetch). A `TextMatch` field gets `Matches`,
  returning an `EQLMatchQuery`. Neither prints its query text, through any
  fmt verb, reflection or slog. The zero value of either returns
  `ErrEncoding` from every method, `Value` included, so it never binds as
  NULL.
- **`encrypt.Range`**: what `Between` returns, the low and high bound's
  terms.
- **`IntegerEq`, `BigintEq`, `RealEq` and `DoubleEq`**: an `int32`, `int64`,
  `float32` or `float64` field tagged `encrypt_into=` one of them gets `Eq`.
  `=` compares as PostgreSQL compares the plain types: an integer has one
  term whatever its width, and for floats `-0.0 = 0.0` and `NaN = NaN`.
- **`Smallint` and `SmallintEq`**: an `int16` field (or any Go integer
  type, range checked as for `Integer`) tagged `encrypt_into=` one of them
  seals at 16 bits; `SmallintEq` gets `Eq`, with the same equality term as
  an integer of the same value under the same column.
- **`IntegerOrd`, `SmallintOrd`, `BigintOrd`, `RealOrd`, `DoubleOrd`,
  `TextOrd` and their `OrdOpe` twins**: a field tagged `encrypt_into=` one of them gets `Lt`,
  `Lte`, `Gt` and `Gte`, and a text one `Eq` too. They store an OPE term
  that orders by ADR-0002's order key: floats as PostgreSQL's `float8`
  sorts them, text by its fold. No `Between` yet: it needs EQL v4's range
  query domains.
- **`IntegerOrdOre`, `SmallintOrdOre`, `BigintOrdOre`, `RealOrdOre`,
  `DoubleOrdOre`, `TextOrdOre` and `TextSearchOre`**: a field tagged `encrypt_into=` one of
  them gets `Lt`, `Lte`, `Gt` and `Gte` (and on text `Eq`, and on
  `TextSearchOre` `Matches`), as the `Ord` types do. They store a block ORE
  term (ore-rs's 6-bit schemes), compared by EQL v4's comparator; each
  write and each query carries a fresh nonce, so two terms of one value
  never share bytes. Text whose fold is longer than 1023 bytes or ends in
  NUL is refused, stored or queried. The engine reports their ordering
  operators through the index `ore_block` (`record.OreBlock`,
  `stashgen.IndexOreBlock`), which a struct reaches only by naming one of
  these types: it is not a tag word.
- **`TextSearch`**: a `string` field tagged `encrypt_into=TextSearch` gets
  `Eq`, `Lt`, `Lte`, `Gt`, `Gte` and `Matches`, one column for all of them.
  The stored value keeps all three terms. Text that cuts no match token,
  such as an empty string or one letter, is stored with an empty match
  filter, where `TextMatch` refuses it with `ErrTerm`: `Eq`, `Lt`, `Lte`,
  `Gt` and `Gte` find the row, and no `Matches` query does. Each query
  carries only the term its operator reads, so `Eq` and `Lt` take a
  one-letter value and `Matches` refuses one (`ErrTerm`). A two-letter
  word has its own match token, as described above. Needs the EQL v4
  SQL from this release, whose `eql_v4.query_text_search` accepts one term.
- **Ordering methods on text.** A string field with `index=ore` or
  `index=ope` gets `Lt`, `Lte`, `Gt`, `Gte` and `Between`. Text orders by its
  folded form (ADR-0002: case and accents folded, under Unicode 16), so
  `Café` and `cafe` tie and `alice` orders before `Zoe`.
- **Ordering methods on floats.** A `float32` or `float64` field with
  `index=ore` or `index=ope` gets `Lt`, `Lte`, `Gt`, `Gte` and `Between`.
  Floats order as PostgreSQL's `float8` does (ADR-0002): `-0.0` ties `0.0`,
  and every NaN is one value, above `+Inf`. A `float32` orders as the
  `float64` it widens to.
- **stashgen notices an index no generated method queries**: an `ore` or
  `ope` index on bytes (the engine answers the orderings over integers,
  floats and text only), or the second of two order indexes on a field.
  The index is still stored; the notice is on stderr and in the file.

### Changed

- **vitaminc's Go bindings at an untagged vitaminc commit (temporary).**
  `vcffi` and `vcvalue` move to vitaminc `06568ba93` on its `main`, which
  carries the storage profile (`vcffi.MarshalStorage`, from
  cipherstash/vitaminc#526); vitaminc's Go bindings have no tags, so the
  commit is the pin. One encoding changes
  with them, and it comes from vitaminc `e9c3837b` (on `main`, in no Go
  tag yet), not from the storage profile: a nil pointer to a fixed-width
  value (`(*int64)(nil)`) is written as a typed null where it was written
  as a null. The engine reads a typed null as a null, and generated code
  passes an untyped nil for a nil pointer, so this only shows in the bytes
  a hand-built `record.Source` or query input sends. The pin returns to a
  vitaminc release before this module is tagged:
  `scripts/go-release-version.mjs` refuses a final version while `go.mod`
  names a vitaminc pseudo-version.
- **An EQL v4 block ORE term is one hex string.** The `ob` of a value
  encrypted into an `_ord_ore` or `text_search_ore` EQL type is
  `"ob": "0202…"`, where it was a one-element array, and the EQL v4 bundle
  checks the shape of every `ob` and `op` it stores. A database that
  installed the EQL v4 bundle attached to `v0.1.0-alpha.1` must drop its
  stored order domains before installing the new one (EQL's upgrade note
  U-003).
- **A call whose context ends fails on its own and leaves the client
  open.** A cancelled or timed-out call used to close the `encrypt.Client`,
  or the `auth` profile behind its strategy, for every later caller, and a
  request whose deadline passed while it waited for the client closed it
  before running. Now a call waiting for the client leaves the queue with
  the context's error; a ZeroKMS request in flight is cancelled, and the
  error matches both the context's error and `ErrTransport`; a device
  session's refresh in flight finishes in the background, for up to 10
  seconds, so a rotated refresh token is never lost; and the client stays
  open. A client or profile still closes itself (`ErrState`) when the
  guest traps, or when a call runs on for 30 seconds after its context
  ended.
- **A call no longer holds the client across a ZeroKMS round trip.** The
  guest returns each ZeroKMS request to the client instead of performing it
  through a blocking host import (`transport_send` is gone; the guest's one
  import is `token_get`). The client performs the request with its lock
  free, so other callers run meanwhile, then resumes the call. A call whose
  context ends between those steps returns the context's error, matching
  `ErrTransport` too, and the guest drops the paused call, wiping what it
  held; the client stays open.
  The token is fetched once per call, before its first step and outside
  the lock. That includes a call the guest answers from its cache (a query
  term on a loaded keyset, a cached keyset lookup), which never asked for
  a token before, so a token source sees one request per such call; one
  that fails is still reported only when the guest needs the token. At
  most 64 calls that can reach ZeroKMS are in progress at once (the
  guest's cap on paused calls); one past that waits for another to finish,
  as it waited for the client before. This is the step loop an
  edge runtime's host needs, where `fetch` cannot block.
- **stashgen refuses a match index on an index-only field**
  (`stash:"name,index=match"` with no `encrypt`). A match query's rows are
  checked by decrypting them, and such a field stores no ciphertext.
- A query with a nil cipher returns `ErrEncoding` from generated code as from
  the library.
- stashgen's refusal of an EQL type it cannot produce names the issue that
  tracks the blocker, in place of telling you to wait for vitaminc 0.6.
