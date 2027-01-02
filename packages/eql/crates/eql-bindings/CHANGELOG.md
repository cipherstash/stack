# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking: a stored EQL v4 value has the optional key `l`** (#2196,
  `stack-encrypt` feature). `l` has the labels of the declaration of the
  value, other than its path, such as the tenant of a labelled partition.
  Its type is the new `v4::Labels`.
  - Each label is the value of the label in plain JSON, under its key.
    The tenant 42 is `"l":{"tenant_id":42}`. An integer of up to 64 bits
    is a JSON number. Text is JSON text.
  - Bytes are text in standard base64, the alphabet that `c` uses. The
    text has the `=` padding that base64 needs. So the bytes `[1, 2]` are
    `"AQI="`. The bytes `[1, 2, 255]` are `"AQL/"`, with no `=`.
  - An integer of 128 bits is text of its decimal digits, such as `"42"`.
    `serde_json` does not read a number above `u64::MAX` as an integer.
  - The rules apply at every depth: each value in a list, each key and
    value in an object, and the value of an enum variant. A variant with a
    value is an object with one key, such as `{"Id":"42"}`.
  - `Labels::with_label` writes a label, and `Labels::label` reads one
    back as the type that the caller names. JSON of another type is
    refused with `LabelError::Type`, such as text for a `TenantId<u64>`.
    So is a number out of the range of the type. A `u32` and a `u64` of
    42 have the same JSON, so each one reads back as the other. A value
    sealed under a `TenantId<u32>` does not open under a `TenantId<u64>`.
    Decryption refuses it with `Error::Aead`, after a key request.
  - A stored value reads back only in the form that it is written in. So
    the text `"042"`, `"+42"`, or `"-0"` is refused for an integer of 128
    bits. Base64 that lacks the padding it needs is refused for bytes,
    such as `"AQI"` for `"AQI="`. An object of a variant with no key, or
    with two keys, is refused.
  - Each of the 50 stored types of EQL v4 has the field `l`, last. Code
    that builds one of these types field by field needs
    `l: Labels::default()`.
  - A value with no label but its path leaves `l` out. So its JSON does
    not change. An empty object reads as no labels.
  - `l` is optional in the JSON Schema of each stored type, and in its
    ts-rs type: `l?: Labels`.
  - JSON with a `null` label in `l` is refused. So is JSON with a key
    that is in `l` twice. Any other JSON value is read, and the type of
    the label checks it when the label is read.
  - The older target writes no `l`. The query types, the types of EQL v3,
    and the JSON tree types other than the stored document have no `l`.
  - No SQL domain reads `l`, so the SQL does not change.

- **Breaking: `Identifier::for_column` refuses a name longer than 63
  bytes** (#2133). PostgreSQL cuts a table or column name longer than 63
  bytes, with no error. So two long names that begin with the same 63
  bytes would be one column, but two different contexts.
  - `for_column` returns the new `encryption::IdentifierError` in place
    of `stack_encrypt::EmptyError`. Its variants say which name is
    refused, and why: `EmptyTable`, `EmptyColumn`, `TableTooLong`, and
    `ColumnTooLong`. The length is counted in bytes of UTF-8, not in
    characters.
  - `Identifier::MAX_NAME_BYTES` is the limit, 63.
  - A label whose table or column is longer than 63 bytes names no
    column. `TargetError::Context` and `QueryLabelError::NotAColumn`
    refuse it, and their messages now end `each at most 63 bytes`.
  - On the data path, `stack-encrypt`'s `TargetError::Column` gives the
    same rule as its reason:
    `an EQL column is a two-segment label, table and column, each at most 63 bytes`.
  - A record field whose scope or name is longer than 63 bytes gives no
    column either.

- **Two column refusals no longer show the field's label** (#1999). A
  label is an encryption context. The message of
  `encryption::targets::TargetError::Context` now starts
  `the field's label`, and the message of
  `encryption::query::QueryLabelError::NotAColumn` now starts
  `the query's label`. `Debug` shows the label of both as
  `<redacted>`. Both variants keep their `label` field, so code that
  builds or matches them still compiles. On the data path,
  `stack-encrypt`'s `TargetError::Column` still shows the label until
  #1983 lands.
- **`TargetError::Stored` no longer quotes the stored bytes** (#1999). Its
  message and `Debug` now show only the kind, line, and column of the
  JSON parser's error. The parser's own message could quote the stored
  ciphertext it refused. The `source` field and `source()` still return
  the parser's error.
- **The by-name target entry points borrow the plaintext as a `Frame`, and
  open into an `OwnedFrame`** (#1955). `encryption::targets::encrypt`,
  `encrypt_with` and `query`, and the `v4::targets` table, take the
  plaintext as `stack_encrypt::dynamic::frame::Frame<'_>`, read only while
  the call runs: pass `owned.frame()`, or `Frame::parse(&bytes)?` for bytes
  a host handed over, with no copy. `decrypt` resolves to
  `stack_encrypt::dynamic::frame::OwnedFrame` (vitaminc's owned frame).
  Earlier unreleased builds took and returned Stack Encrypt's
  `dynamic::ValueFrame`, which is removed. The frame's bytes are the same,
  so no stored value or query changes.
- **A target's plaintext kind is a `ValueKind`.** `Target::plaintext` is
  `Option<ValueKind>` (`stack_encrypt::dynamic::ValueKind`), where it was
  the kind's name as text, and `Target::plaintext_kind` is removed. The
  generated table names each kind as `ValueKind::Int32` and so on, so a
  name cannot drift from the engine's. The `se_targets` wire format still
  writes the kind's name, so nothing a guest serializes changes.
- **A type that may hold a null reads any null as one.** A plaintext of a
  type whose terms a null has reads a plain null, and a typed null of any
  type, as absent, and seals it padded to its own type's length. A typed
  null of another type was refused before.

### Added

- **A declaration builds the stored document of a JSON column, and opens
  it** (`stack-encrypt` feature). The typed output of
  `json_tree().of::<T>()` is `EncryptedTerms<HList![JsonDocument], LABELS>`.
  - `output.transcode::<JsonTreeDocument>()` builds the document. `i` is
    the labelled path: the table, then the column. `h`, `sv`, and `q` are
    the stored tree. Under a fixed seed, they are the keys that the older
    target writes, apart from the ciphertext of each entry.
  - `keyset.encrypt_with(declaration, value)` builds it in one call.
  - `JsonTreeDocument` has the optional key `l`, last, of the type
    `v4::Labels`. It has each label of the declaration other than its
    path, such as the tenant of a labelled partition. A document with no
    label leaves `l` out, so its JSON does not change. Code that builds a
    `JsonTreeDocument` field by field needs `l: Labels::default()`.
  - `stored.into_output()` gives the output back, for `decrypt_typed` or
    `decrypt_with`. Before it asks for a key, the declaration compares
    `i` with its labelled path. So a document of another column is
    refused with `Error::ContextMismatch`, before any key request.
  - The declaration opens a document that the older target stored, and
    the older target opens a document that the declaration stored.
  - The refusals are variants of `encryption::OutputError`, as for the
    scalar types. A path is refused with `NoPath`, `PathLength`, or
    `Column`. An output is refused with `TermMissing`, `TermNotStored`,
    or `NotOneValue`. `into_output` refuses `StoredPath`, `Label`, and
    `TermNotRead`.
  - The SQL check of `public.eql_v4_json_search` accepts the key `l`. No
    SQL function reads it. `->` and the walks graft `i`, `v`, and `h` onto
    an entry, and not `l`.

- **An EQL v4 query type of one term, or a range query type, is built
  from the typed output of a query** (#2196, `stack-encrypt` feature).
  `eql-codegen` gives each one `#[derive(stack_encrypt::QueryTarget)]`. The query of a field of a
  stored record infers its query type from the stored type of the field.
  So `keyset.encrypt_with(EncryptedUser::EMAIL.query::<op::Eq>(), value)`
  returns a `TextEqQuery`, with no type on the `let`.
  - Each query type is the query struct of its own stored type, for each
    operator of the terms of that type. `TextEqQuery` is the query of
    `op::Eq` on a `TextEq`. `IntegerOrdOreQuery` is the query of
    `op::Eq`, `op::Lt`, `op::Lte`, `op::Gt`, and `op::Gte` on an
    `IntegerOrdOre`. `TextMatchQuery` is the query of `op::Matches` on a
    `TextMatch`.
  - These are the pairs that the SQL supports. EQL's SQL raises on a
    stored domain compared with the query domain of another domain, such
    as `text_ord` with `query_text_eq`. So no other pair is listed.
  - A query type of one term states the plaintexts of the older target.
    `QueryTarget` reads the same `plaintext` attributes. `TextEqQuery`
    takes a `String`, or an `Option<String>`: the query of a `None` finds
    the stored nulls.
  - The six query types of one text search term are the query structs
    of `TextSearch` and `TextSearchOre`. `TextSearchEqualityQuery` is
    the query of `op::Eq` on a `TextSearch`. `TextSearchOrderQuery` is
    the query of the four orderings, and `TextSearchMatchQuery` the
    query of `op::Matches`. The three `TextSearchOre` types of the same
    names are the queries of a `TextSearchOre`. Each converts into
    `TextSearchQuery` or `TextSearchOreQuery` with its `From` impl.
  - Each range query type is the query of `op::Between`, for each stored
    type that `between(column, range)` takes. `lo` stores the low bound,
    and `hi` the high bound. `IntegerRangeOpeQuery` is the query of
    `op::Between` on an `IntegerOrd` and on an `IntegerOrdOpe`. It states
    `plaintext = (i32, i32)`, so its query takes a pair of two bounds.
  - For one keyset, value, and column, each query type has the `v`, `i`,
    `hm`, `bf`, and `op` of the older target. Its `ob` has the order of
    the older `ob`. A range has the terms of the two single-bound queries.
  - `i` is the labelled path of the query: the table, then the column. A
    path that does not name a column of EQL is refused with
    `OutputError::Column`, inside a `TranscodeError`.
  - `QueryBloomFilter` implements `EncryptedFrom<String>`. A conversion
    of match terms with no position returns
    `OutputError::TermNotWritten`. A match query of text with no token
    does not reach it: the engine refuses that text first, with
    `TermError::EmptyTermText`.
  - The query types of two terms do not get the derive: `TextOrdQuery`,
    `TextOrdOpeQuery`, and `TextOrdOreQuery`. The query types of optional
    terms do not get it either: `TextSearchQuery` and `TextSearchOreQuery`.
    Their SQL takes a query with at least one of its three terms. A
    program converts a query type of one text search term into one of
    them.
  - The JSON tree query types and the types of EQL v3 do not change.

- **An EQL type is the type of a field of a stored record**
  (`stack-encrypt` feature). A struct with
  `#[stash(record = User, path = "users")]` can have a field of an EQL
  type, such as `email: TextEq`. The record gives each field its whole
  path, so `i` stores the table `users` and the column `email`.
  - `OutputError` converts into `TranscodeError` with
    `TranscodeError::field`. `TranscodeError` is the error of every stored
    record. The `OutputError` is the `source()` of the result.

- **An EQL text type is built from the typed output of a declaration,
  and the declaration opens it** (#2196, `stack-encrypt` feature).
  `eql-codegen` gives the types the attribute of the typed half of the
  `stack-encrypt` derives, and the derive writes the way there and the way
  back.
  - `output.transcode::<TextEq>()` builds a stored type from the typed
    output of a declaration. `i` is the labelled path: the table, then
    the column. `c`, `hm`, `ob`, and `op` have the encodings of the older
    target. Each other label is stored in `l`.
  - `stored.into_output()` gives the typed output back, for
    `decrypt_typed`. A label in `l` that the declaration does not name
    is ignored. `encryption::IntoOutput` re-exports the trait of Stack
    Encrypt.
  - Before it asks for a key, `decrypt_typed` compares `i` with the path
    segments of the declaration that are labels. It compares a label
    whose value is in the declaration with that value. A label given with
    `label(given::<TenantId<u64>>())` is compared with the value of
    `.expect(..)`. A `decrypt_typed` call does not compile until it
    expects each such label. So `.expect(TenantId(42u64))` refuses the row
    of tenant 7 before any key is requested. `i` is always stored, so a
    declaration that labels no path segment refuses the value, before any
    key is requested.
  - `Text`, `TextEq`, `TextOrd`, `TextOrdOpe`, and `TextOrdOre` each get
    a visitor, such as `TextEqVisitor<T>`, with its `Transcode` and
    `IntoOutput` impls. The struct of each type has
    `#[stash(error = crate::encryption::OutputError)]`, beside the
    attributes of the older target. No field has an attribute of the
    typed half.
  - The type of each field says which encrypted component it stores,
    through `stack_encrypt::output::stored::EncryptedFrom`:
    - `Ciphertext` stores the sealed value in `c`;
    - `Identifier` stores the path in `i`;
    - `Hmac256` stores the equality term in `hm`;
    - `Labels` stores every label in `l`;
    - the engine stores the order terms of `ob` and `op`;
    - `SchemaVersion` stores no component, so the typed half builds `v`
      with its default.
  - The declaration states its plaintext: `ciphertext().of::<String>()`.
    When `transcode` builds a type, an output of another plaintext, such
    as an `i64`, does not compile.
    `Text` and `TextEq` are also built from `of::<Option<String>>()`,
    because a null has an equality term. The ordered types are not.
  - `into_output` gives only an output of the plaintext of the type. It
    checks the format of `c` and the version of its local ciphertext,
    with no key. For a plaintext of a fixed width, it also refuses a `c`
    of another length with `OutputError::SealedValue`. Text has no fixed
    width, so a sealed `i64` in the `c` of a `TextEq` passes
    `into_output`. Decryption refuses it with `Error::OpenedType`, after
    a key request.
  - When `transcode` builds a type, the terms of the output must be in the
    order of the keys of the type. So the equality index is the first
    index of the declaration. An output with other terms, or the same
    terms in another order, does not compile.
  - The visitor of a type given a value directly, as a field of a record
    is, has neither check when the code is compiled. It is given the
    sealed value, not its plaintext. So a field of an `i64` with an
    equality index is built into a `TextEq` with no error. The visitor
    reads each order term as its type. So it refuses an OPE term over an
    `i64` for a `TextOrd`, with `OutputError::TermNotStored`, when the
    value is built. Text has no fixed width, so only decryption refuses a
    `c` of another plaintext in a text type.
  - A label of borrowed text does not compile with `into_output`. Declare
    `TenantId<NonEmpty<String>>`, not `TenantId<NonEmpty<&str>>`.
  - `OutputError` is the error of each visitor, and of `into_output`. It
    converts into `stack_encrypt::Error`.
  - A refusal of a term names the Rust type of the term, from
    `std::any::type_name`. `TermNotStored`, `TermNotWritten`, and
    `TermNotRead` have the field `term` for it. So the match terms of
    `matching()` and the match terms under `EqlMatch` read differently.
  - A declaration may state only the labelled path of the column. Then,
    for one keyset, value, and column, its `TextEq` has the `v`, the `i`,
    and the `hm` of the older target. Each one opens the `c` of the other.
    With a partition or a bind, the older target does not open the `c` of
    the declaration.
- **The EQL number, date, and timestamp types are built from the typed
  output of a declaration, and the declaration opens them** (#2196,
  `stack-encrypt` feature). As the text types do, the stored types of
  `smallint`, `integer`, `bigint`, `real`, `double`, `numeric`, `date`,
  and `timestamp` get the typed half of the derives.
  - The declaration states the plaintext of the family, and has the
    indexes of the terms of the type. An `IntegerEq` is
    `ciphertext().of::<i32>().index(equality())`. An `IntegerOrdOre` is
    `ciphertext().of::<i32>().index(ore_block::<i32>())`. An `IntegerOrd`
    and an `IntegerOrdOpe` are
    `ciphertext().of::<i32>().index(ope::<i32>())`. A number order type
    has no `hm`, so its declaration has no equality index.
  - The plaintexts are `i16`, `i32`, `i64`, `f32`, `f64`, and the
    `Decimal`, `Date`, and `Timestamp` of `v4::plaintext`.
  - When `transcode` builds a type, an output of another plaintext does
    not compile. So `transcode` does not build an `IntegerEq` from a
    declaration of an `i64`. A storage type and an equality type are also
    built from a declaration of an `Option` of the plaintext, such as
    `of::<Option<i32>>()`. An order type is not.
  - Each of these plaintexts has a fixed width. So `into_output` refuses
    a `c` of another width with `OutputError::SealedValue`, before any
    key request. An `IntegerEq` with the `c` of a `BigintEq` is refused.
    A `c` of another type of the same width, such as the `c` of a `Real`
    in an `Integer`, passes `into_output`. Decryption refuses it with
    `Error::OpenedType`, after a key request.
  - A visitor of a typed record gives the entry of each field to the
    visitor of its EQL type, such as `IntegerOrdVisitor::<i32>::new()`.
    The reader gives that visitor the full path of the field.
  - The visitor of a type given a value directly, as a field of a record
    is, has no plaintext check when the code is compiled. It is given the
    sealed value, not its plaintext. So a field of an `i64` with an
    equality index is built into an `IntegerEq` with no error. The
    visitor reads each order term as its type. So it refuses an OPE term
    over an `i64` for an `IntegerOrd`, with `OutputError::TermNotStored`.
    `into_output` refuses a `c` of another width, before any key request.
    Decryption refuses a `c` of another type of the same width.
  - A declaration may state only the labelled path of the column. Then,
    for one keyset, value, and column, each type of the declaration has
    the `v`, `i`, `hm`, and `op` of the older target. Its `ob` has the
    order of the older `ob`. Each one opens the `c` of the other. With a
    partition or a bind, the older target does not open the `c` of the
    declaration. The tests cover the minimum, the maximum, zero, minus zero, infinity,
    NaN, a date before 1970, and a time with a zone.
- **The EQL `Boolean` type is built from the typed output of a
  declaration, and the declaration opens it** (#2196, `stack-encrypt`
  feature). As the number types do, `Boolean` gets the typed half of the
  derives, with the visitor `BooleanVisitor<T>`.
  - The declaration is `ciphertext().of::<bool>()`, with no index.
    `Boolean` stores no term. `Boolean` is also built from
    `of::<Option<bool>>()`. The declaration and the older target each
    open the null of the other.
  - A `bool` has a fixed width. So `into_output` refuses a `c` of
    another width with `OutputError::SealedValue`, before any key
    request.
  - A declaration may state only the labelled path of the column. Then,
    for one keyset, value, and column, its `Boolean` has the `v` and the
    `i` of the older target. Each one opens the `c` of the other. A
    declaration opens the `Boolean` values that the Go SDK stored in the
    frozen fixture `stored_v4_rows_v1.json`.
- **The EQL text types with a match term are built from the typed
  output of a declaration, and the declaration opens them** (#2196,
  `stack-encrypt` feature). `TextMatch`, `TextSearch`, and `TextSearchOre`
  get the typed half of the derives, as the other text types do. Their
  visitors are `TextMatchVisitor<T>`, `TextSearchVisitor<T>`, and
  `TextSearchOreVisitor<T>`.
  - `BloomFilter` stores the match terms of
    `matching().under::<EqlMatch>()` in `bf`, with each position as a
    `smallint`. The terms are `MatchTerms<EqlMatch>`, so their type names
    the options of EQL. The visitor refuses the terms of `matching()`, or
    of a match index under other options, with
    `OutputError::TermNotStored`.
  - The three visitors refuse a dynamic output with the same error. Its
    match terms are always `MatchTerms<MatchIndex>`, even under the
    options of EQL.
  - The declaration of a `TextMatch` has the match index alone.
    `TextSearch` has `equality()` and `ope::<String>()`, then the match
    index. `TextSearchOre` has `ore_block::<String>()` in place of
    `ope::<String>()`.
  - A null has no match terms. So the three types are built only from a
    declaration of a `String`, as the older target builds them.
  - `into_output` refuses a `bf` with a negative position, or with a
    position outside the filter of 2048 bits. The error is
    `OutputError::TermNotRead` of the match terms.
  - The new variant `OutputError::TermNotWritten` names a term that does
    not fit its key. A stored type does not return it: every position of
    a filter under `EqlMatch` fits a `smallint`. `QueryBloomFilter`
    returns it for a conversion of match terms with no position. A match
    query of text with no token does not reach it: the engine refuses
    that text first, with `TermError::EmptyTermText`.
  - A declaration may state only the labelled path of the column. Then,
    for one keyset, value, and column, each type of the declaration has
    the `v`, `i`, `bf`, `hm`, and `op` of the older target. Its `ob` has
    the order of the older `ob`. Each one opens the `c` of the other. Text
    that cuts no token has the empty `bf` on both routes. A declaration
    opens the `TextMatch` values of the frozen `name` column of
    `stored_v4_rows_v1.json`, and seals their plaintexts to the frozen
    `bf`.

- **A stored `c` may start with `rc:1:`.** A reader takes `rc:1:` or
  `stack-encrypt:1:` before the base64 of the sealed leaf. With the same
  base64, both open to the same value. Any other prefix is still refused
  with the error "unsupported EQL ciphertext producer or version".
  - A new value is still written with `stack-encrypt:1:`.
  - A later release writes `rc:1:`. A reader from an earlier release
    refuses that prefix, so upgrade every reader to this release first.
- **Read one child of a JSON tree node** (#1677). Your app can now decrypt
  one entry that `eql_v4.json_tree_children` returned, without fetching
  the parent's whole subtree.
  - `JsonTreeChild::from_key(&key, entry)` pairs the entry with the
    `JsonSubtreeKey` of the parent's path.
  - A `JsonTreeChild` decrypts into a `JsonPlaintext` for the child's
    value. A `JsonTreeChild` also decrypts into a `JsonChildPlaintext` for
    the value with its key or index.
  - The database returns an object's members in a random order. So the key
    is how your app tells the members apart.
  - Decrypting checks the entry against the parent, as Stack Encrypt's
    `JsonSubtreeKey::open_child` does.
  - A child with members of its own does not decrypt alone. Read it
    through `JsonTreeSubtree`.
  - A field reference's `children(path).encrypt_keyed(&keyset)` returns
    the `JsonTreeToken` to send. The call also returns the key that
    decrypts what the query returns.
  - The stored format and the SQL do not change.
- **Order queries from a field reference** (#1668). The field reference of a
  field typed with an ordered EQL v4 type has `lt`, `lte`, `gt` and `gte`:
  `EncryptedMember::AGE.gt(30).encrypt(&keyset)` returns the type's query
  twin (`IntegerOrdQuery`, `DateOrdOreQuery`, …). This covers every
  producible `…Ord`, `…OrdOpe` and `…OrdOre` type. `TextOrd`, `TextOrdOpe`
  and `TextOrdOre` answer `eq` too. `TextSearch` and `TextSearchOre` answer
  `eq`, the orderings and `matches`. Each query is the one a data plan
  derives for a field that names the type, for the same operator and value,
  and binds as the twin's query domain. A block ORE term carries a random
  nonce, so its bytes differ between derivations, and it compares equal.
  - A twin that requires several terms carries all of them whatever the
    operator: a `TextOrd` query derives both its `hm` and its `op` for the
    one value, since `eql_v4.query_text_ord` requires both. A text search
    twin's terms are optional, so its query carries only the term of the
    index that answers the operator. No EQL SQL and no stored form changes.
  - `TwinIndex` takes a third type parameter, the indexes whose terms the
    twin carries. It defaults to the answering index, so
    `TwinIndex<Equality, TextEqQuery>` is unchanged. `TextOrd` answers
    `op::Lt` through `TwinIndex<Ope, TextOrdQuery, (Equality, Ope)>`.
  - `QueryTwin<T>` is implemented for an order term (`OpeTerm<S>`,
    `OreBlockTerm<S>`), for a pair `(Hmac256, OpeTerm<String>)` or
    `(Hmac256, OreBlockTerm<String>)`, and, for a twin whose terms are
    optional, once per term.
  - A query on a twin that carries an order term beside its `hm` is
    refused, before any key is requested, for what either index refuses:
    `TextOrdOre` `eq` of text that ends in NUL or is too long for block ORE
    is refused as an ordering of it is. The descriptor `EqlTargets` gives
    Stack Encrypt says which types' twins carry every term
    (`Target::query_carries_every_term`), so a data plan refuses the same
    queries at the same point.
  - The query methods of a field reference, such as `eq`, have no
    `between`. A range query sends both bounds in one operand.
    `keyset.encrypt_with(field.query::<op::Between>(), (lo, hi))` builds
    that operand, as a range query type. A data plan refuses `between` on
    an EQL type: the dynamic route does not build the operand. #1286
    tracks it.

- **A `JsonTreeDocument` field is queried from its field reference** (#1459,
  #1687). As a field of a derived record, a `JsonTreeDocument` (and an
  `Option<JsonTreeDocument>`) has Stack Encrypt's JSON field queries,
  which return the EQL query types a parameter binds as:
  `EncryptedCustomer::PROFILE.contains(doc)` gives a `JsonTreeQuery`,
  `at().age().gt(v)` a `JsonTreeLeafQuery`, `elements().visits()..` a
  `JsonTreeElementsQuery`, `predicate(text).var(name, v)` a
  `JsonTreePredicateQuery`, `at().age().selector()` a `JsonTreeSelector`
  and `children(path)` a `JsonTreeToken`. A field marked
  `#[stash(json(ordered = { "$.age": u32 }))]` is sealed under those
  options, so its orderings compare, and each declared path has a typed
  method that the compiler checks; `at_text_path(path)` and
  `elements_text_path(path)` take a path built at run time. Each operand
  is the one a data plan naming `JsonSearch` derives for the same column
  and options. `JsonTreeDocument` implements `JsonTarget` and
  `JsonQueries`.

- **A value passed by value is sealed without a copy** (#1687). Sealing
  took a copy of the value when the type had no owned form of its own.
  Both copies were wiped, so nothing leaked, but the copy was not needed.
  - `JsonTreeDocument` overrides `EncryptTarget::owned_encryption` and
    `JsonTarget::json_owned_encryption`. `encrypt_into`, and a derived
    record's `JsonTreeDocument` field, move the document out of the
    `JsonPlaintext` into the seal.
  - A data plan field that names `JsonSearch` moves the document it parses
    into the seal.
  - `Ciphertext` (`c`) has an owned form, which moves the value into the
    seal and wipes it when the context is refused. So the 11 storage-only
    v4 types (`Integer`, `Bigint`, `Smallint`, `Boolean`, `Date`,
    `Timestamp`, `Numeric`, `Real`, `Double`, `Text` and `Json`) seal with
    no copy, through `encrypt_into` and through a data plan.
  - A data plan field that names an EQL type runs the type's owned form.
    A type with search terms guards the value and wipes it, as before.
  - The stored bytes do not change. Needs the Stack Encrypt in this
    repository, which adds the owned `Encryption::storing` and
    `Encryption::over_json_plaintext`.

- **The parts of a `JsonSearch` document decrypt through the owned API**
  (#1660). `JsonTreeExtracted`, the entry `->` returns, implements
  `DecryptSource<JsonPlaintext>`. `JsonTreeSubtree`, the rows of a subtree
  read, implements `DecryptSource` for `JsonPlaintext`,
  `Option<JsonPlaintext>` and `Vec<JsonPlaintext>`. So
  `JsonPlaintext::decrypt_from_with_context(extracted, &keyset, column)`
  opens one entry, and the value is wiped when it is dropped.
  - The context is required. Pass the document's column. For a document
    that is a field of a record with scopes or bindings, pass the column,
    then those scopes and bindings.

- **EQL types as record fields** (#1658). An EQL v4 type can be a field
  of a Stack Encrypt `#[derive(EncryptTarget, DecryptSource)]` record
  with `struct = ..`. The field's column is the record's scope and the
  field's name: `scope = "members"` and the field `email` store
  `{"t": "members", "c": "email"}` in `i`. The field writes the terms the
  type writes on its own under `Identifier::for_column("members",
  "email")`, and the terms a data plan that names the type writes.
  - `Identifier` implements `stack_encrypt::context::ContextFromField`.
  - A record can list a scope or a binding, such as `scope(tenant: u64)`
    or `bind(row: u128)`, supplied by the caller or stored in the row. The
    terms of an EQL field then derive under the column and the scope. The
    ciphertext is sealed under the column, the scope and the binding. A
    field of any other type works the same way. `i` stores the column
    alone, and nothing a caller supplies. The reader supplies the scope
    and the binding again.
  - An EQL field of a record nested in another stores its own column too.
    The outer record's names come after it in the field's context.
  - A query from the field reference, such as `EncryptedMember::EMAIL.eq(..)`,
    gives the term stored in the row, for the types that answer it. For a
    record with a scope, pass the scope: `.scope(Scope::new(tenant))`.
  - A plan's query for an EQL type can carry a scope too. It gives the
    term of the values stored under that scope, so `QueryLabelError` has
    no `Extended` variant.
  - A data plan that names an EQL type takes a scope and a binding too
    (`targets` feature). `EqlTargets` runs the type under the field's
    label, then the plan's scopes and bindings, and the value stores the
    column alone. Under the same scope and binding, a data plan and a
    derived record write the same terms, and each opens the other's
    values. This is the path the Go module takes.
  - The encrypt input of an EQL type is the hidden
    `stack_encrypt::context::StoredContext<Identifier>`. A caller passes a
    `NonEmpty<Identifier>`. Generic code names the input as
    `ContextInput: AcceptsContext<Value = NonEmpty<Identifier>>`.

- **`JsonTreeDocument` implements `EncryptTarget<JsonPlaintext>` and
  `DecryptSource<JsonPlaintext>`** (#1658). It encrypts from a
  `JsonPlaintext` under the default options, with the column as its
  context, and writes the search terms that `JsonTree::default()` writes
  for the same document. It can be a record field too.

- **`Target::leaf_query_sql_domain`** (`targets` feature, #1350): the
  domain a document type's ordering at a path binds as,
  `eql_v4.query_json_leaf` for `JsonSearch` and `None` for every
  other type, which a resolver hands Stack Encrypt
  (`TargetDescriptor::with_leaf_query_sql_domain`).

- **`JsonSearch`, the `json_tree` document, by name** (`targets`
  feature, #1348, #1349). The target table has a row for it, generated
  from the catalog's document family (`eql_domains::DOCUMENT_FAMILIES`):
  produced from the `json` kind, carrying the `json` index, with
  `JsonSearchQuery` (`eql_v4.query_json`) as its needle.
  `encryption::targets::encrypt_with` takes the field's `TargetOptions`
  and seals the document's JSON text through `v4::json_tree::JsonTree`
  under them; `decrypt` opens it back to its text. A value that is not a
  JSON document is `TargetError::Json`, options on a type that takes none
  `TargetError::Options`, and a one-plaintext `query` of a document
  `TargetError::DocumentQuery` (its operands are the engine's, by JSON
  operator). `v4::all()` lists `JsonTreeDocument` and
  `v4::all_query()` lists `JsonTreeQuery` and `JsonTreeLeafQuery`. The
  contract names are the ones EQL v3 gives its searchable JSON document
  (`JsonSearch`, `JsonSearchQuery`, `JsonSearchLeafQuery`, `JsonEntry`);
  the structs keep the implementation's name, as v3's `SteVecDocument`
  does. The table no longer has a `SteVecDocument` row: the SteVec SQL is
  EQL v3 only, and `public.eql_v4_json_search` is the JSON tree document.

- **The EQL v4 `json_tree` family's types, `v4::json_tree`** (`stack-encrypt`
  feature). `JsonTreeDocument` is `public.eql_v4_json_search`, `{v, i, h, sv,
  q}`: the document's entries, one per JSON node, and `q`, its containment
  projection, which the server compares with a needle by native `jsonb @>`.
  `JsonTreeEntry` is one entry as `->` and the subtree reads return it,
  `{s, c, x, p?, op?}` with the extractors' grafted fields,
  `JsonTreeQuery` the containment needle and `JsonTreeLeafQuery` the
  ordering operand at a path. `JsonTreeSubtree` collects a read's rows
  (`eql_v4.json_tree_subtree(doc, key.tokens(), budget)`) and opens to the
  value at the path as a `Value`, to `Option<Value>` (`None` where the row
  has no node there) or to one value per concrete path as a `Vec<Value>`;
  past the read's budget the server returns the sealed root instead, which
  opens to the same answer under the read's key: the rows are built
  with `JsonTreeSubtree::from_key(&key, rows)`, and there is no
  constructor without the key.
  An entry `->` returned opens through the selector that asked for it,
  `JsonTreeExtracted::from_selector(&selector, entry)`, which refuses an
  entry carrying another selector (`stack_encrypt::Error::JsonWrongEntry`),
  and a read's rows through the key that keyed it, which checks each row
  against the path the same way; `JsonTreeEntry` does not open on its own.
  The document is an `EncryptTarget<JsonPlaintext>` and
  `DecryptSource<JsonPlaintext>` target, the extracted entry and the
  subtree open through `DecryptSource`, and the needle and
  the ordering operand convert from Stack Encrypt's `JsonQuery` and
  `JsonLeafQuery`. `JsonTree::new(options)` is the `json_tree` layout under
  index options other than the defaults (a program
  seals with `keyset.run(JsonTree::new(options).encryption(), ..)`), such
  as the paths that carry an ordering term. The wire fields are typed apart
  from the v3 hex terms, and each names its text encoding:
  `JsonTreeSelector` (`s`, and the pairs of `q`), `JsonTreeTag` (`x` and `p`),
  `JsonTreeOrderingTerm` (`op`) and `JsonTreeKeyHeader` (`h`) hold an
  `encoding::Base64Text`, padded standard base64, and `JsonTreeCiphertext`
  (`c`) an `encoding::Base85Text`, RFC 1924 base85. Each encoding newtype
  is a guarantee that its text is in that encoding: the string inside is
  private, and a value is made only by `encode`, from bytes, or by
  deserializing, which decodes the text and refuses text that is not in the
  encoding (base85 whose final group is not the one `encode` writes
  included), so `decode` cannot fail. Both serialize as the bare string and
  render as `string` in TypeScript and JSON Schema.
- **The date, timestamp and numeric ordered types are producible**
  (`stack-encrypt` feature, #1236): `DateOrd`, `DateOrdOpe`, `DateOrdOre`,
  `TimestampOrd`, `TimestampOrdOpe`, `TimestampOrdOre`, `NumericOrd`,
  `NumericOrdOpe` and `NumericOrdOre`. A date orders by its day, a
  timestamp by the microsecond (truncated, as its equality term is) and a
  decimal by value, so `1.5` and `1.50` order as equal. Block ORE puts a
  date through ore-rs's fixed-width engine and a timestamp or decimal
  through its chained one.

### Changed

- **A match query asks for its two-letter words only when the whole query
  is one two-letter word** (#1398, `stack-encrypt` feature). Before this
  fix, "Mike Ng" did not find "Mike Nguyen". `EqlMatch` stores the 3-grams
  of a value, and each two-letter word as a whole-word token. A 3-gram is
  a run of three characters, such as "mik" in "Mike". A query that
  contained a two-letter word also asked for that word whole. "Nguyen"
  contains "ng" only inside a longer word, so the query missed it.

  Now a query of three characters or more asks for its 3-grams alone.
  "Mike Ng" finds "Mike Ng" and "Mike Nguyen". "ke Ng" and "san fr" find
  the names they are part of. A query of one two-letter word asks for that
  word: "Ng" finds "Ng" and "Mike Ng", and not "Nguyen". Stored values do
  not change.
  - The `bf` of every v4 query twin is now the new
    `v4::terms::QueryBloomFilter`. A query twin is the struct that contains
    a query's terms. The twins are `TextMatchQuery`,
    `TextSearchMatchQuery`, `TextSearchOreMatchQuery`, `TextSearchQuery`,
    and `TextSearchOreQuery`. In the last two, `bf` is an
    `Option<QueryBloomFilter>`.
  - `QueryBloomFilter` has the JSON and JSON Schema of `BloomFilter`.
    `From<QueryBloomFilter> for BloomFilter` unwraps it.
  - The `EncryptTarget` of `QueryBloomFilter` derives the query's filter.
    So a query twin follows the rule however it is built: directly, by a
    field reference's `matches`, or by the by-name query dispatch.
  - `TwinIndex` forwards Stack Encrypt's `Index::query_operation` to the
    indexes whose terms its twin contains, through
    `Indexes::query_operations`. So `matches` on `TextMatch`, `TextSearch`,
    and `TextSearchOre` sends the query's filter. Every other operator
    sends the term its index stores.
- **A v4 order term is Stack Encrypt's own, typed by its plaintext**
  (`stack-encrypt` feature). An `ob` field is
  `stack_encrypt::index::OreBlockTerm<T>` and an `op` field
  `stack_encrypt::index::OpeTerm<T>`, over the type's plaintext:
  `DateOrdOre::ob` is an `OreBlockTerm<Date>`, `IntegerOrd::op` an
  `OpeTerm<i32>`. Each is one lowercase hex string on the wire (`ob` was a
  one-element array) and is decoded through `from_bytes` when a payload is
  read, so an EQL v3 term, a term of the other scheme or a malformed one is
  refused there. `v4::terms` no longer re-exports v3's `OreBlock256` and
  `OpeCllw`; the generated `v4::terms::OreBlockHex` and `OpeHex` describe
  the JSON to TypeScript and JSON Schema, with the pattern the domain CHECKs
  require.

- **`v4::plaintext::Date`, `Timestamp`, `Decimal` and `RangeError` are
  Stack Encrypt's** (`stack_encrypt::value`), re-exported at the same
  path: the engine orders them, which it can only do for types of its own.
  Nothing a caller writes changes. The `jiff` and `rust_decimal`
  features now turn on Stack Encrypt's features of those names, and the
  crate no longer depends on `recipher-aead` directly.

- **Range query operands for `eql_v4.between`** (`stack-encrypt` feature).
  Every ordered v4 family has two: `IntegerRangeOreQuery` and
  `IntegerRangeOpeQuery`, `TextRangeOreQuery` and `TextRangeOpeQuery`, and so
  on for `smallint`, `bigint`, `date`, `timestamp`, `numeric`, `real` and
  `double`, listed by `v4::all_range_query()`. Each holds both bounds of one
  `BETWEEN`: each bound is the single-bound domain's `ob` (ORE,
  `OreBlockTerm`) or `op` (OPE, `OpeTerm`) value, in a `{v, i, lo, hi}`
  envelope, so a range binds as one parameter. The parameter must be cast to
  its exact range domain (`$1::eql_v4.query_integer_range_ore`); anything else
  fails with SQLSTATE 42725. They bind the
  `eql_v4.query_<family>_range_<ore|ope>` domains in the v4 SQL bundle.
  Each range type derives `QueryTarget`, so
  `keyset.encrypt_with(field.query::<op::Between>(), (lo, hi))` builds one.
  The dynamic route and the Go SDK do not build one. There are no v3 range
  types.
- **Rust queries an EQL v4 field through a field reference**
  (`stack-encrypt` feature, #1238). On a derived record, the field reference of a
  field typed `TextEq`, `SmallintEq`, `IntegerEq`, `BigintEq`, `RealEq`,
  `DoubleEq`, `DateEq`, `TimestampEq` or `NumericEq` has `eq`:
  `EncryptedMember::EMAIL.eq(v).encrypt(&keyset)` returns the type's query
  twin (`TextEqQuery`, …). The field reference of a field typed `TextMatch` has
  `matches`, which
  returns a `MatchTwin<TextMatchQuery>`: the twin, which it serializes as,
  with `verify` and `target_limit` under `EqlMatch`. The query is the bytes
  the data path (`stack_encrypt::dynamic::query_term`) derives for the same
  field, and `verify` and `target_limit` answer as the data path's do.
  eql-codegen writes the `op::Answers` impls into `v4::answers`, which needs
  no `dynamic` layer and so not the `targets` feature, from each type's
  indexes, by the rule the data path answers an EQL type's operators
  with. A producible type whose twin carries an order term (`IntegerOrd`,
  `TextOrd`, …) answers nothing from a field reference yet: a field query sends
  one index's term as the twin, and those twins need an order term, or
  several terms at once. The encryption tests hold that gap to exactly the
  ordered types, so query them through the data path for now. An operator
  a type does not answer does not
  compile. Each answering type is an
  `op::LabelledTarget`. A field reference's label names the column, table then
  column. `eql_bindings::encryption::query` holds `TwinIndex`
  (Stack Encrypt's index, its query sent as the twin, for the twin's own
  plaintext only), `MatchTwin`, `QueryTwin` and `QueryLabelError`.
  `Hmac256` and `BloomFilter` now declare their indexes (`EncryptTarget::indexes`),
  so a type holding one declares the equality or match index, and `EqlMatch`
  implements `op::MatchCase` (case-insensitive).
- **`eql_bindings::v4` needs the `stack-encrypt` feature.** Only Stack
  Encrypt produces an EQL v4 value (ADR-0002), so the module is compiled with
  that feature alone, and its producible types derive `EncryptTarget` and
  `DecryptSource` with no attribute of their own gated on it.
- **A `targets` feature for the by-name dispatch.** `encryption::targets` and
  `v4::targets`, which name an EQL type at run time and take an `OwnedFrame`,
  need `targets`, which turns on `stack-encrypt` and Stack Encrypt's
  `dynamic` feature. `stack-encrypt` alone builds Stack Encrypt with no
  default features and no `dynamic` layer, so a Rust program that encrypts
  the v4 types through `encrypt_into` no longer compiles it.
- **`IntegerEq`, `BigintEq`, `RealEq` and `DoubleEq` are producible**
  (`stack-encrypt` feature), from `i32`, `i64`, `f32` and `f64`. Their equality term follows ADR-0002's semantic
  baseline, so `=` compares as PostgreSQL's own integer and `float8 =` do:
  one term per integer value whatever its width, `-0.0 = 0.0` and
  `NaN = NaN`. The ciphertext keeps the exact value.
- **`Smallint` and `SmallintEq` are producible** (`stack-encrypt` feature),
  from `i16`. `SmallintEq`'s equality term is the integer one: a smallint
  and an integer or bigint of the same value under one column share it.
  The `date`, `timestamp` and `numeric` families say why they are still
  unproducible: the engine has their kinds, and their Rust plaintext types
  are not chosen yet.
- **`Date`, `DateEq`, `Timestamp`, `TimestampEq`, `Numeric` and `NumericEq`
  are producible** (`stack-encrypt` feature), from the new
  `v4::plaintext::Date` (an `i32` of days since 1970-01-01),
  `v4::plaintext::Timestamp` (`i64` Unix seconds and `u32` nanoseconds,
  UTC) and `v4::plaintext::Decimal` (an `i128` mantissa and a `u8` scale).
  Each is built range checked against vitaminc's ranges (dates from
  `-009999-01-01` to `9999-12-31`, instants from `-009999-01-02T01:59:59Z`
  to `9999-12-30T22:00:00.999999999Z`), refused with a
  `v4::plaintext::RangeError` that does not show the value, wiped on drop
  (`Zeroize`, `ZeroizeOnDrop`), and not `Copy`: jiff's and
  rust_decimal's types cannot be wiped, so the by-name dispatch could not
  hold them. The `jiff` and `rust_decimal` features add conversions to
  and from jiff's `civil::Date` and `Timestamp` and rust_decimal's
  `Decimal`; an instant before jiff's own minimum is refused. `NumericEq`'s `=` normalises the scale and
  `TimestampEq`'s compares to the microsecond, truncating (never
  rounding) the nanoseconds below it. Their ordered types follow (see
  "The date, timestamp and numeric ordered types are producible").
- **The OPE-ordered types are producible** (`stack-encrypt` feature):
  `IntegerOrd`, `IntegerOrdOpe`, `SmallintOrd`, `SmallintOrdOpe`,
  `BigintOrd`, `BigintOrdOpe`, `RealOrd`, `RealOrdOpe`, `DoubleOrd`,
  `DoubleOrdOpe`, `TextOrd` and `TextOrdOpe`, from `i32`, `i16`, `i64`,
  `f32`, `f64` and `String`. Their `op` term is Stack
  Encrypt's OPE term over ADR-0002's order key, hex encoded, which EQL
  compares as bytes: floats order as PostgreSQL's `float8` does, and text by
  its fold (case and accents folded), so text order types keep `TextEq`'s
  equality term for `=`. Their query twins carry one bound, so the engine
  answers `<`, `<=`, `>` and `>=` (and `=` on text) through them, not
  `BETWEEN`.
- **`TextSearch` is producible** (`stack-encrypt` feature), from `String`.
  The stored value carries `TextEq`'s `hm`, `TextOrd`'s `op` and
  `TextMatch`'s `bf`. Some text cuts no match token, such as an empty
  string or one letter. Such text is stored with the empty filter,
  `"bf": []`, as `TextMatch` stores it. `=` and `<` find the row through
  `hm` and `op`, and no `@@` query does. (A `@@` between two stored values
  is not a query, and two stored empty filters match each other there, as
  in v3.) The `bf` field of `TextSearch`, `TextSearchOre` and `TextMatch` is
  one type, `BloomFilter`. The query of `TextSearch` is built per index,
  through
  `TextSearchEqualityQuery`, `TextSearchOrderQuery` or
  `TextSearchMatchQuery` (each `EncryptTarget<String>` and
  `Into<TextSearchQuery>`), so it carries only the term its operator reads:
  `=` and `<` on two-letter text work, and a match query on it is refused.
  The by-name dispatch picks the projection for the index it is handed.
- **The block ORE types are producible** (`stack-encrypt` feature):
  `IntegerOrdOre`, `SmallintOrdOre`, `BigintOrdOre`, `RealOrdOre` and
  `DoubleOrdOre` from `i32`, `i16`, `i64`, `f32` and `f64`, and `TextOrdOre` and `TextSearchOre` from
  `String`. Their `ob` term is Stack Encrypt's block ORE term (ore-rs's
  6-bit fixed-width scheme for the numbers, its chained scheme for text):
  one element, the hex of the whole ciphertext. This is not
  EQL v3's `ob` (cipherstash-client's 8-bit blocks, up to six per text
  value), and only EQL v4's comparator, `compare_ore_block_v2_term`, reads
  it. Every term carries a random nonce, so a query's `ob` never equals the
  stored one; the comparator orders them. A query carries the full
  ciphertext. `TextSearchOre` follows `TextSearch`: its query carries only
  the term its operator reads. Text whose fold is longer than 1023 bytes or
  ends in NUL has no block ORE term and is refused. In the target table an
  `ob` term is the index `ore_block`, not `ore`, which is CLLW ORE.
- **`encryption::targets::query` takes the index that answers the query's
  operator** (`targets` feature), an `&IndexSpec` after the name, as Stack
  Encrypt's `TargetResolver::query` hands it over. An index the type does
  not carry is refused with `TargetError::NoIndex`, before anything is
  derived.
- **`Target::match_options`** (`targets` feature): the options a type's
  match index is built under, `EqlMatch`'s, for a type that carries one
  (`TextMatch`), and `None` otherwise. Stack Encrypt answers `matches`
  through the type with them, cutting the query's tokens for `verify` as the
  stored filter was cut.
- **EQL types as plan field targets, by name** (`targets` feature).
  `eql_bindings::encryption::targets` holds a catalog-generated table
  (`targets()`) of every EQL type a Stack Encrypt data plan may name as a
  field target — name, family, suffix, plaintext `ValueKind`, SQL domain,
  indexes, query twin, and whether the engine can produce it today with the
  reason when not — serializable as the guest's `se_targets` export, and
  `encrypt` / `decrypt` / `query` entry points that dispatch on the name and
  run the type's own `EncryptTarget` / `DecryptSource`, resolving to the EQL
  value's JSON bytes through the engine's `Pending`. The plaintext crosses as
  Stack Encrypt's `dynamic::frame::OwnedFrame`, one value as its transport frame:
  `encrypt` and `query` take one, `decrypt` resolves to one, and the
  `Plaintext` trait reads a type's plaintext out of a frame (`from_frame`,
  which walks the frame into the type's own decrypt sink once its kind is
  checked) and writes it back (`into_frame`), so no value tree holds it.
  Both copies of the plaintext they make are wiped: the one read out of the
  frame when `encrypt` returns, and the opened text once `into_frame` has
  framed it (`eql-encryption-tests`' `heap_hygiene` holds every text type's
  encrypt, decrypt and query to that under an allocator that fails on an
  unwiped free). `Identifier::from_label`
  reads a two-segment plan label as the column identifier. `TextEq` is the
  one producible type; every other name is refused with its reason.

- **Scalar query-operand bindings.** Every term-bearing scalar
  domain now has a generated query twin — `IntegerEqQuery`, `IntegerOrdOpeQuery`,
  `TextSearchQuery`, … — the **enveloped term-only** operand `{v, i, <terms>}`
  (envelope minus the ciphertext `c`) for its `eql_v3.query_<name>` query
  domain, with matching TypeScript bindings (`bindings/v3/*Query.ts`) and JSON
  Schemas (`schema/v3/query_<name>.json`). Storage-only domains (no operators)
  get no twin. `QueryPayload` is now catalog-generated — a variant per query
  twin plus the SteVec containment needle — superseding the hand-written
  single-variant enum. A new `all_query()` inventory exposes the query twins
  separately from `all()` (which stays the stored + SteVec conversion-target
  inventory).

### Breaking

- **A plaintext no longer needs `Clone`** (#1734). The `Ciphertext` and
  `Hmac256` targets and the query targets bound their plaintext on
  `Encrypt + EncryptRef`, where it was `Encrypt + Clone`. `EncryptRef`
  means `&T: Encrypt`. vitaminc's types and its derive provide it.
- **`v4::plaintext::Date`, `Timestamp`, and `Decimal` are vitaminc's
  types** (#1734). The stored format is unchanged.
  - Build a `Date` from a jiff `civil::Date`, a `Timestamp` from a jiff
    `Timestamp`, and a `Decimal` from a rust_decimal `Decimal`, with
    `new` or `From`. Read one back with `to_jiff` or `to_decimal`.
  - The constructors from integers and the integer accessors are removed,
    with `v4::plaintext::RangeError`. `Timestamp::new` returns
    `v4::plaintext::OutOfRange`.
  - None of the three is `Clone`.
  - The `stack-encrypt` feature now depends on jiff and rust_decimal. The
    `jiff` and `rust_decimal` features remain, and each only turns on
    `stack-encrypt`.
- **The EQL v4 types no longer implement `EncryptFrom` and `DecryptInto`**
  (#1661, #1662). Stack Encrypt removed those traits, with `encrypt_as`,
  `decrypt_as`, the plan builder and the query chain. Every type keeps
  `EncryptTarget` and `DecryptSource`.
  - Write with `value.encrypt_into_with_context(&keyset, column)` and read
    with `P::decrypt_from_with_context(stored, &keyset, column)`, or
    `P::decrypt_from(stored, &keyset)` to open under the stored column.
  - A typed query is a field reference of a derived record:
    `EncryptedMember::EMAIL.eq("bob").encrypt(&keyset)` gives the
    `TextEqQuery`. `cipher.query(op::Eq, ..).on(&plan)` and `.via(..)` are
    gone.
  - A JSON document is a `JsonPlaintext`, not a `serde_json::Value`.
    `JsonTreeDocument`, `JsonTreeExtracted` and `JsonTreeSubtree` open to
    it. A typed JSON query is a document field's reference query (above).
  - `JsonTree` no longer implements `stack_encrypt::target::Layout`, which
    is removed. `JsonTree::encryption()`, `index()` and `specs()` are its
    own methods, and `index()` returns the index by value.

- **`v4::text::TextSearchQuery` and `TextSearchOreQuery` hold each term as
  an `Option`**, left out of the JSON when `None`, to match EQL v4's
  `query_text_search` and `query_text_search_ore`, which now take any one
  of their terms (ADR-0002, amended 2026-10-19). `pub hm: Hmac256` is now
  `pub hm: Option<Hmac256>`, and likewise `op`/`ob` and `bf`: code that
  builds one of these structs wraps each term in `Some`, code that reads
  one handles `None`, and a JSON operand missing a term now deserializes
  where it was refused.
  No published release of this crate has the `v4` module (3.0.6 does not),
  so this breaks only code built against unreleased sources; the v3 twins
  are unchanged, as cipherstash-client's query carries every term.

### Changed

- **`TextEq` and `TextEqQuery` compare text in Unicode 16 NFC**
  (`stack-encrypt` feature). Their `hm` is Stack Encrypt's equality term,
  which now derives through `recipher-normalize`: `café` written with a
  precomposed `é` and with `e` and a combining accent is one value, and
  text holding a code point unassigned in Unicode 16 is refused, when it is
  stored as well as when it is queried. Case and
  whitespace are kept. Every `hm` changes bytes; no stored value existed to
  keep. `Hmac256` encrypts from any vitaminc `Encrypt` where it took a
  `PrfValue`, and the feature no longer depends on `vitaminc-prf`.

- **The `stack-encrypt` feature builds on vitaminc ADR 0001.**
  `encryption::targets` takes `OwnedFrame` and `ValueKind` from
  `stack_encrypt::dynamic` (the `targets` feature turns on stack-encrypt's
  `dynamic` feature) in place of `vitaminc-aead-value`, which is gone, and the
  `Ciphertext` target takes any vitaminc `Encrypt` plaintext and opens into any
  `Decrypt + Send` type, as stack-encrypt's own targets do.

- **Query-operand domain names switched to the `query_<name>` prefix, homed
  in the `eql_v3` schema.** The SQL domain names carried by the
  query twins — in `DomainType::sql_domain`, the names `QueryPayload::parse`
  accepts, and the exported JSON Schema file names — are now `query_<name>` /
  `eql_v3.query_<name>` (e.g. `query_integer_eq`), and the SteVec containment
  needle is `eql_v3.query_jsonb` (was `public.jsonb_query`).
  `DomainType::domain` now strips whichever schema qualifies `sql_domain`
  (`public.` for column domains, `eql_v3.` for query operands) instead of
  assuming `public.`. Matches the renamed/relocated SQL surface — query
  operands are never column types, so they leave the `public` column-type
  namespace; supersedes the `public.<name>_query` naming shipped only in
  3.0.0 pre-releases.
- **`from_v2_query` / `from_v2_query_typed` now convert scalar query targets.**
  A term-bearing scalar target hoists the v2 payload's required terms into the
  `{v: 3, i, <terms>}` operand for its `query_<name>` domain (dropping the
  stored `c`/`k`; `bf` reinterpreted to signed `smallint[]`), validated through
  the generated `QueryPayload`. Storage-only scalar targets still return
  `UnsupportedQueryTarget`. Previously every scalar query target failed closed.

## [0.4.2] - 2026-07-03

### Fixed

- Compiling the crate no longer emits ts-rs's "failed to parse serde
  attribute" warning for `skip_serializing_if` on `SteVecEntry.a` (the
  `no-serde-warnings` feature is enabled). The attribute was always ignored
  by design — TS optionality is declared explicitly with
  `#[ts(optional = nullable)]` — and the emitted TS/JSON is byte-identical.

## [0.4.1] - 2026-07-03

### Fixed

- The `from_v2_query_typed` rustdoc links only public items, fixing the
  `private_intra_doc_links` lint on docs.rs builds. No API changes.

## [0.4.0] - 2026-07-03

### Added

- `QueryPayload` — a hand-written enum spanning every v3 QUERY payload shape.
  Today that is exactly one variant: `SteVec(SteVecQuery)`, the jsonb
  containment needle. The single-term scalar query variants (an Ore / Ope /
  Bloom / Hm term value) are deliberately absent until the eql-mapper
  redesign defines a v3 scalar-query wire shape — fail-closed, no invented
  shapes. Serialize-only (`#[serde(untagged)]` — the wire form is exactly the
  inner type's) and constructed only from a known domain
  (`QueryPayload::parse`), never inferred from bytes. No ts-rs/schemars
  derives: the enum adds no wire shape of its own, so the exported TS /
  JSON-Schema artifacts are unchanged.
- `from_v2_query_typed(&Value, TargetDomain) -> Result<QueryPayload,
  FromV2Error>` — the typed counterpart to `from_v2_query`, sharing its
  conversion core and performing the single strict parse as parse-and-keep
  instead of validate-and-discard. `from_v2_query -> Value` is unchanged, and
  scalar targets still fail with `UnsupportedQueryTarget` on both entry
  points.

## [0.3.0] - 2026-07-03

### Added

- `DomainPayload` — a catalog-generated enum spanning every stored-payload
  domain type (all scalar binding structs plus `SteVecDocument`), emitted by
  eql-codegen so it cannot drift when the catalog grows a domain.
  Serialize-only (`#[serde(untagged)]` — the wire form is exactly the inner
  struct's) and constructed only from a known `TargetDomain`, never inferred
  from bytes (cross-token payloads are byte-identical on the wire).
- `from_v2_typed(&Value, TargetDomain) -> Result<DomainPayload, FromV2Error>`
  — the typed counterpart to `from_v2`, sharing its conversion core and
  performing the single strict parse as parse-and-keep instead of
  validate-and-discard. `from_v2 -> Value` is unchanged.

## [0.2.0] - 2026-07-03

### Changed

- **BREAKING**: the EQL envelope version is now `v: 3` (was `v: 2`) —
  `EQL_SCHEMA_VERSION`, the `SchemaVersion` newtype, the emitted TypeScript
  alias, and the JSON Schema `const` accept exactly `3`, matching the
  `eql_v3` domain CHECKs.

### Added

- `from_v2` — EQL v2.3 → v3 wire payload conversion: `from_v2(&Value,
  TargetDomain)` for storage payloads (fail-closed on missing terms, drops
  the v2 `k` discriminator, strict-parses through the target binding type),
  `from_v2_query` for jsonb containment needles, and `is_v3_payload` for
  envelope sniffing. Zero cipherstash-client dependency.
- SteVec (encrypted JSONB) document surface: `SteVecDocument` (carrying the
  `k: "sv"` form discriminator), entry/query types, and the `OreCllw` /
  `Selector` term newtypes, with generated inventory, TypeScript bindings,
  and JSON Schemas.
- CLLW-OPE ordering term: the `OpeCllw` newtype (`op` wire key) and the
  `<T>OrdOpe` binding types for every ordered scalar family.
- `TargetDomain::parse` resolving domain names via the catalog-generated
  inventory; `term_json_keys` / `parse_value` threaded through `DomainType`.
