# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0]

### Breaking

- **Every leaf records its type, so a Rust field and a data-plan field
  share leaves.** A Rust `u32` and a data plan's `uint32` field seal the
  same leaf under the same context, and each opens the other's; a reader of
  another kind (text for an integer, an integer for bytes) is refused rather
  than handed changed plaintext, as a bare `String` reader used to read a
  binding's leaf as `"\nalice"` (#1118). An integer reader accepts an integer
  leaf of any width whose value fits, and an `f64` reader an `f32` leaf,
  which change no value.
  Leaves are vitaminc's wire version 2, so a ciphertext sealed by an
  earlier build does not open.

- **An absent value is a sealed null leaf**, a `Single` like any other
  value: the absent marker (`CipherText::None`) and
  `transcode::Visitor::absent` are gone.

- **A passthrough travels as its frame.** `StackCipherText` is vitaminc's
  `Node<SealedValue>`: a passthrough subtree is a `PassthroughFrame`, the
  transport frame of its value, in place of a boxed value, and
  `transcode::Visitor::passthrough` takes one.
  A dynamic passthrough value the frame cannot carry is refused when the
  source is read, before any key is requested, as `Error::Source` naming
  the field: a repeated key as `Reason::RepeatedKey`, and a value nested
  deeper, or holding text, bytes or a key longer, than a frame carries as
  the new `Reason::Unframeable` (`"unframeable"`).

- **Equality terms derive through `vitaminc-normalize`, so `TextEq` compares
  text in Unicode 16 NFC.** An equality term is the PRF over the value's
  normalized bytes under vitaminc's domain for its kind: `café` written with
  a precomposed `é` and with `e` and a combining accent is one term, every
  integer width of one number is one term (`34u32` and `34i64` match), both
  float widths of one number are one term, and a date, timestamp, decimal
  or uuid derives in a domain of its own. `target::equality` takes an
  `Encrypt` that is one scalar where it took a `PrfValue`. A boolean or a
  container has no equality term (`TermError::NoEqualityTerm`), and a null
  has one (see "A null has an equality term", below); a `bool`
  satisfies the new bound, so equality on one now fails when the term is
  derived where it used to fail to compile. Text holding a code point
  unassigned in Unicode 16 (an emoji newer than it, say) is refused
  (`TermError::Normalize`), when it is written to an equality or match
  column as well as when it is queried: the whole record's encrypt fails.
  Match text is tokenized in the same normal form, and refused the same
  way. Every equality and match term changes
  bytes (the domains move to `/v2`). Normalization does not change ORE and
  OPE terms, which change for other reasons. Text order
  terms are encoded in the same normal form, folded further (see "Every
  order term changes", below), so equality
  and ordering agree on two forms of `café`.

- **Every order term changes, and text and floats are ordered.** An ORE
  or OPE term is now clww-ore 0.8's encryption of the value's
  `vitaminc-ore` order encoding. clww-ore is cllw-ore renamed. Its
  keystream was fixed. Its schemes' names (`clww-ore` and `clww-ope`)
  changed, and every term's salt binds them. The key labels move to `/v2`,
  and the column salt binds the scheme and the target.

  So an order term that 0.1.0 or 0.2.0 wrote does not compare with one that
  this release derives. The same is true of the Go module's
  v0.1.0-alpha.1.

  Nothing refuses the old terms. A `<`, `BETWEEN`, or
  `ORDER BY` over a column of old terms misses rows or puts them in the
  wrong place, with no error. Encrypt the column's rows again before you
  query it with this release. Sealed ciphertexts break too, for another
  reason (see "Every leaf records its type", above).
  - **Text is ordered** by the fold of ADR-0002: Unicode 16 NFC, with case
    and accents folded. So `Café`, `cafe`, `CAFÉ`, and `cafe` with a
    combining accent are one term, and they tie. `alice` orders before
    `Zoe`. `é` orders with `e`, not after `z`. Text with a code point that
    Unicode 16 does not assign has no order term (`TermError::Normalize`).
    This is so on write and on query.
  - **Floats are ordered.** An `f32` or `f64` is encoded at the `F64`
    target. That encoding folds `-0.0` into `0.0`, and every NaN into one
    value above `+Infinity`. This is the order of PostgreSQL's `float8`.
    An `f32` is ordered as the `f64` it widens to. vitaminc widens it
    exactly. So an `f32` and its `f64` are one term.
  - **Some types have no order term.** An order term over a `bool` would
    show anyone with the column which rows are `true`. An order term over
    a `u8` or an `i8` ranks every row among 256 values, and a few known
    rows then give away the rest. Bytes and a UUID have no order term
    either:
    - On the typed path, `OreTerm<T>`, `OpeTerm<T>`, an order index, and an
      ordering query over `bool`, `u8`, `i8`, bytes, or a UUID do not
      compile.
    - On the data-plan path, `dynamic::admits` refuses `ore`, `ope`, and
      `ore_block` on `bool`, `int8`, `uint8`, `bytes`, and `uuid`
      (`index_not_admitted`).
    - `u8`, `i8`, bytes, and a UUID keep their equality term. A `bool` has
      none (see above).
    - stack-encrypt leaves vitaminc-ore's `uuid` feature off. That is what
      gives a UUID no order term.
  - **An order term's bound is vitaminc-ore's `Orderable`.**
    `stack_encrypt::Orderable` re-exports it. It covers these types, and a
    reference to each:
    - the integers of 16 bits and wider, `f32`, and `f64`;
    - `String` and `&str`;
    - `value::Date`, `value::Timestamp`, and `value::Decimal`;
    - jiff's `civil::Date` and `Timestamp`, and rust_decimal's `Decimal`.
      Only a borrowed index or operation takes these three.

    `sem::CllwOreEncrypt` and `sem::CllwOpeEncrypt` are no longer
    re-exported. An order index reads its value in place. So it is bounded
    by `Orderable + EncryptRef`.
  - **Every source type's term is one ciphertext type.** The type is
    `sem::OreClww8VariableV1` for ORE and `sem::OpeClww8VariableV1` for
    OPE. `OreTerm<T>` and `OpeTerm<T>` keep `T` to name the source. Their
    `new`, `inner`, and `into_inner` take or return the ciphertext type.
  - **`from_bytes` takes the buffer.** `OreTerm::from_bytes` and
    `OpeTerm::from_bytes` take a `Vec<u8>` and keep it, with no copy. In
    0.2.0 they took a `&[u8]`. Each type also implements
    `TryFrom<Vec<u8>>`. `TryFrom<&[u8]>` remains, and makes one copy.
    `OpeTerm` refuses a term whose first byte is not 0 or 1
    (`TermBytesError::MalformedCllwCiphertext`), as clww-ore's comparator
    does.
  - **To upgrade a record with an order index on bytes**, remove the index.
    Rows stored before stay readable. Opening reads only the ciphertext,
    and it ignores the stored order term.

- **A sealed `None` of a fixed-width type is as long as a `Some`.**
  vitaminc seals it as a typed null. The null is padded to the length of
  the type's leaf. So the length of a ciphertext no longer shows that a value is
  absent. A reader on vitaminc 0.7 or older refuses a typed null. On the
  `dynamic` path, a typed null passes through the value model, and a
  binding receives the plain null in its frame.

- **A null has an equality term** (vitaminc-normalize, #1298). Every null
  of a context shares that one term. This is so on the typed path, as
  the `EqualityTerm` of a `None`. It is so on the dynamic path too, where
  `IndexSpec::Equality` defines a null. No other index has a term for a
  null.

- **Text with no match token is stored as the empty filter.** Text has no
  token when it is empty, holds only separators, or is shorter than the
  n-gram length. In 0.2.0, `KeysetCipher::match_terms` refused such text
  with `TermError::EmptyTermText`. Now a match index stores it as the empty
  filter (`bf: []`), with no error. This is so on the typed path and the
  `dynamic` record path. So one two-letter name no longer fails a whole
  row.
  - A match query still refuses such text with `TermError::EmptyTermText`.
    It refuses before a term exists and before any keyset is loaded. EQL
    treats an empty filter as contained by every stored filter, so such a
    query would return every row.
  - The empty filter tells a reader of the database that the value is
    empty, holds only separators, or is shorter than the n-gram length.

- **An 8- or 16-bit integer in a dynamic value keeps its width** (`dynamic`
  feature; #1144). The value model used to widen it to 32 bits before it
  was sealed; now it is sealed as itself, so a field declared `int16` seals
  an int16 leaf. A record sealed before under a 32-bit `type` does not open
  under a plan that declares the narrower kind (`Plan(FieldType)`): the
  typed decrypt checks the leaf's kind against the plan's. The seal side
  breaks the same way: a host that sends an 8- or 16-bit leaf for a field
  whose plan declares a 32-bit `type` is refused (`Reason::FieldType`, naming
  the field), where the leaf used to be widened. Send the declared width, or
  declare the narrower kind. The Go SDK converts to the declared width itself,
  so Go code generated before this change still seals.

- **`stack-encrypt-derive`: a field-level `#[stash(context = "..")]` is
  removed on every derive form** (0.2.0 accepted it). On a `plaintext = T`
  record, remove it: all outputs of the record share the caller's context. On
  a field of a `struct = ..` derive, write `#[stash(identity = "..")]`, which
  keys the field under `("<context>", "<identity>")` (`users/nickname`), not
  under the bare literal (`nickname`). Either way the field moves to a
  different context from the one 0.2.0 used: data written by 0.2.0 does not
  decrypt under it (ZeroKMS refuses the key, `Error::Kms`) and its equality,
  match and order terms do not match new query terms, so re-encrypt that
  data. Before the literal went, a non-plain literal such as
  `"readings/unit"` was already refused, for the same reason.

- **`stack-encrypt-derive`: `#[stash(nested)]` is removed** (0.2.0 accepted
  it). Remove it: a record-typed field of a `struct = ..` derive is an
  ordinary field, keyed under `("<context>", "<field>")`, and its inner
  fields sit under that (`("user/age", "accounts/user")` where `nested` gave
  `user/age`). That is a different context from the one 0.2.0 used: data
  written by 0.2.0 does not decrypt under it and its terms do not match, so
  re-encrypt that data.

- **`stack-encrypt-derive`: a plaintext field of a `struct = ..` derive has
  one output.** 0.2.0 accepted several fields `from` one plaintext field
  (`email: StackCipherText` beside `#[stash(from = email)] email_hm:
  EqualityTerm`). Write one field of type `Encrypted<Terms>` instead
  (`email: Encrypted<EqualityTerm>`). Its ciphertext and terms are derived
  under the same context as before; what changes is the record's shape, one
  field where it held two. Data written by 0.2.0 still needs encrypting
  again, for the reasons above.

- **`stack-encrypt-derive`: a record that declares one index twice compiles
  and fails when encrypted**, with `Error::Plan(PlanError::DuplicateIndex)`
  before any key request: two outputs of one index on a `plaintext` record
  (two `EqualityTerm`s), or a field type that declares one twice. 0.2.0 wrote
  the same term twice.

- **The record attribute `context = ".."` is now `scope = ".."`**. The
  value is
  the record's name, the first scope of each field's context, and the
  stored data does not change. Write `#[stash(struct = User, scope =
  "users")]`. The old spelling is a compile error that names the new one.
  The Go `context=` tag is not renamed yet.

- **Stack Encrypt now uses vitaminc 0.10, clww-ore 0.8, and ore-rs 0.12.**
  0.2.0 used vitaminc 0.5 and cllw-ore 0.5. Your crate may name a vitaminc
  type that stack-encrypt takes or returns, such as `Encrypt`, `Decrypt`,
  `Protected`, or `Buffer`. If it does, move it to vitaminc 0.10 too. You
  can take some of these types from stack-encrypt, which re-exports them:
  `Buffer`, `Protected`, `ProtectedRef`, `AsProtectedRef`, `Controlled`,
  `DecodeError`, and `EncryptRef`. `vitaminc-aead-value` is no longer a
  dependency.

- **stack-encrypt requires stack-kms 0.2 and stack-auth 0.44.** It
  re-exports `stack_kms::{diagnostic, ErrorPayload}` and stack-kms as
  `stack_encrypt::kms`, so a crate that names a stack-kms or stack-auth type
  stack-encrypt takes or returns moves to those versions with it.

- **`kms` takes its keyset types from `zerokms-keyset`** (#1779). stack-kms
  now depends on `zerokms-keyset` 0.3.4, the `recipher` crate renamed. So
  the field of `kms::InvalidKeyMaterialError` is now `zerokms_keyset::Error`
  (was `recipher::errors::RecipherError`), and `kms::GenRandom` and
  `kms::Iv` come from `zerokms_keyset::key`. Code that reaches these
  through `kms::` and never names `recipher` needs no change, except a
  `match` on the error: `zerokms_keyset::Error` is `#[non_exhaustive]`, so
  it needs a `_` arm. To migrate code that names `recipher`, see the
  stack-kms CHANGELOG.

- **Values describe themselves with vitaminc's new `Encrypt` and read back
  with `Decrypt` (vitaminc ADR 0001).** `KeysetCipher::encrypt_tree`,
  `StackCipher::decrypt` and every target take the new `Encrypt`, a source
  that describes its value to a sink, where they took the old
  visitor-driven `Encrypt`, and `Decrypt` where they took
  `Decrypt<'static>`; derive both with `vitaminc_aead::{Encrypt, Decrypt}`
  (`stack_encrypt::{Encrypt, Decrypt}` re-exports them). The name is the
  same and the trait is not: a hand-written impl of the old one does not
  compile against the new one. `Decipher`, `Element` and `Cipher` are no
  longer re-exported, and `StackDecipher` and `BoxedPassthrough` are gone.
  A pending tree is planned rather than driven:
  `PendingStackCipherText::plan(value, context)`, then
  `into_pending(cipher, context)`. `PendingStackCipherText::seal` is
  removed: call `into_pending` with the same arguments, and await the
  result. The key fetch is unchanged: one batched
  `generate_keys` per assembly to seal, one `retrieve_keys` per keyset to
  open.

- **A cipher no longer reads credentials you did not name** (#1722).
  `StackCipher::new()` and `init()` on the bare builder read
  `CS_CLIENT_ID`, `CS_CLIENT_KEY`, `CS_CLIENT_ACCESS_KEY`,
  `CS_WORKSPACE_CRN` and the CLI's profile directory, and nothing in the
  call said so. Both are removed.
  - `StackCipher::with_detected_credentials()` replaces `new()`. It reads
    the same places in the same order, and its name says so. To upgrade,
    rename the call.
  - `StackCipher::builder()` has no `init()` until you name a data-key
    source, with `kms(..)` or with `auth_strategy(..)` and then
    `key_provider(..)`. For `StackCipher::builder().init()` with builder
    options such as `keyset_cache_size`, write
    `.auth_strategy(AutoStrategy::detect()?)` and
    `.key_provider(FallbackKeyProvider::new(EnvKeyProvider,
    ProfileKeyProvider::for_detected_workspace()))` before `init()`. That
    builds the same cipher on a native target. `ProfileKeyProvider` exists
    on native targets only, so on wasm32 write
    `.key_provider(EnvKeyProvider)`.
  - The builder state `FromEnv` is renamed `NoKms`, since the builder no
    longer reads the environment in it.
  - `Error::Config` reads "could not build a ZeroKMS client", without
    "from the environment": a builder given an auth strategy and a key
    provider reports its errors there too.

- **A key source of your own states its kind.** `kms::DataKeySource`,
  `kms::IndexKeySource` and `kms::CredentialKeySource` each require
  `kms::KeySourceKind`, so that a type cannot be both kinds of key source.
  To migrate, add one impl to each key source you wrote, such as a test
  double. A cipher built with `auth_strategy(..)` or over
  `kms::StackKms`, `kms::FakeDataKeySource` or
  `kms::FakeCredentialKeySource` needs no change.

  ```rust
  impl stack_encrypt::kms::KeySourceKind for MyKeySource {
      // `kms::CredentialPerCall` for a `CredentialKeySource`.
      type Kind = stack_encrypt::kms::OwnIdentity;
  }
  ```

- **`.kms(source)` returns a builder in its own state** (#1708). This
  follows from telling the two kinds of key source apart in the types
  (`KeySource`). `StackCipher::builder().kms(source)` returns a
  `StackCipherBuilder<WithKeySource<K>>`. It returned a
  `StackCipherBuilder<K>`. To migrate, change code that names the
  builder's type. Code that chains `.kms(..).init()` is unchanged.

- **`StackCipher::keyset` makes no request and returns the handle**
  (#1708). It was `async` and returned a `Result`. Selecting a keyset now
  loads nothing, as `default_keyset` loads nothing: the first call on the
  handle that is awaited loads the keyset. So that load can be made with
  the credential of the call. To migrate:
  - Change `cipher.keyset(by).await?` to `cipher.keyset(by)`.
  - A keyset that ZeroKMS does not know, or has disabled, now fails the
    first call on the handle, with the same `Error::Kms`. To fail where the
    keyset is selected, await `keyset.keyset_id()` there.
  - A handle is still one keyset. Calls built through a handle before its
    keyset is loaded all run under the keyset the first of them loads. A
    name is resolved once for the handle.

- **`KeysetCipher::keyset_id` and `keyset_name` return a `Pending`, and
  `with_prf` replaces `prf`** (#1708). They read the loaded keyset. A
  handle on a keyset that is not loaded yet loads it when the call is
  awaited, so each can make a request, and can take a credential. To
  migrate:
  - Change `keyset.keyset_id()` to `keyset.keyset_id().await?`, and
    `keyset_name()` in the same way. `keyset_name` now returns an owned
    `Option<String>`.
  - Change `keyset.prf()` to `keyset.with_prf(|prf| ..)`. The closure
    returns a `Result`, and the method returns a `Pending` of its value.
  - With the keyset loaded, each call makes no request and does not fail.
    The default keyset is loaded by `init` with an access key or a saved
    login.

- **`CipherRef` replaces `target::CipherScope` and `dynamic::Scope`**
  (#1488). A `CipherRef` is one borrowed value: a connection, and the
  keyset it is confined to, if any. It is built from `&StackCipher`,
  `&KeysetCipher`, or an owned `KeysetCipher`, and in no other way.
  - Every entry point that took `impl CipherScope` takes
    `impl Into<CipherRef>`. A call that passes `&cipher` or `&keyset`
    compiles unchanged. These are `DecryptFrom::decrypt_from` and
    `decrypt_from_with_context`, and `Pending::ready`, `failed`,
    `request` and `all`.
  - A function of your own that took `impl CipherScope<'a, K>` takes
    `impl Into<CipherRef<'a, K>>` instead.
  - These entry points now also take an owned `KeysetCipher`.
  - A pending built through `&keyset` now lives as long as the
    connection, not as long as the borrow of the keyset handle. So
    `i32::decrypt_from(ciphertext, &cipher.default_keyset())` compiles
    when the pending is stored and awaited later.
  - `dynamic::record::decrypt` and `decrypt_with` take
    `impl Into<CipherRef>` too. Write `&cipher` in place of
    `Scope::Client(&cipher)`, and `&keyset` or `keyset` in place of
    `Scope::Keyset(keyset)`.
  - The rules do not change. A reference to a `StackCipher` opens a leaf
    from any keyset the client can use. A reference to a `KeysetCipher`
    refuses a leaf from another keyset with `ForeignKeyset`, before any key
    is retrieved.
  - `CipherRef::keyset_id()` returns the keyset the reference is confined
    to. `CipherRef` is re-exported from the crate root.
  - `CipherRef` is `Clone` and not `Copy` (#1708). A reference to a keyset
    selected by name, and not loaded yet, keeps the name. Code that passes
    `&cipher` or `&keyset` to an entry point does not change.
    `CipherRef::keyset_id()` returns `None` for a keyset that is not loaded
    yet, unless it was selected by its id.

- **Key-management errors pass through directly.** `Error::Kms` now uses
  the underlying `stack_kms::Error` message, code, and help. The
  `ZeroKMS data-key operation failed:` prefix is removed, and `source()`
  returns the underlying error's own cause. ZeroKMS is CipherStash's
  key-management service.

- **Awaiting a `Pending` needs an `IndexKeySource` as well as a
  `DataKeySource`.** A root-open JSON document's keyset is loaded through
  the cipher's own keyset path when the pending settles, so `IntoFuture for
  Pending`, `StackCipher::decrypt`, `KeysetCipher::encrypt` and the other
  settling entry points bound `K: DataKeySource + IndexKeySource`. Every key
  source with an identity of its own that this crate ships implements both,
  so a concrete call site is unchanged; generic code written over `K:
  DataKeySource` alone adds the second bound. A cipher over a
  `CredentialKeySource` is awaited through `with_credential(..)`.

- **`KeysetCipher::encrypt` and `decrypt` are the owned scalar API.**
  `keyset.encrypt(value)` consumes an `OpaqueEncode` value (such as `bool`,
  the fixed-width integers except `u8`, `f32`, `f64`, `String`, `Vec<u8>`,
  `[u8; N]`, `json::JsonPlaintext` and `OpaqueBlob<T>`), wipes it, and
  returns one opaque `Ciphertext`; `keyset.decrypt::<T>(ciphertext)` opens
  it to an `OpaqueDecode` type. `encrypt_with_context` and
  `decrypt_with_context` bind a context. The previous structural forms,
  which take any `Encrypt` value and a context and return a
  `StackCipherText`, are renamed `encrypt_tree` and `decrypt_tree`.
  `Ciphertext`'s bytes are the unchanged `SealedValue` v1 envelope, so
  stored values open through either API. A nullable `Option<T>` goes through
  `encrypt_tree` and `decrypt_tree`, which seal vitaminc's padded null for a
  fixed-width type.

- **The tree entry points return a `Pending`** (#1705), so they can take
  audit metadata like every other call. `KeysetCipher::encrypt_tree`,
  `KeysetCipher::decrypt_tree`, and `StackCipher::decrypt` were
  `async fn`s. `.await` on them works as before. To migrate:
  - Code that used the result as a `Future` (`tokio::spawn`,
    `futures::join!`) calls `.into_future()` on it first.
  - Awaiting a `Pending` on a native target needs the key source to be
    `Sync`, as awaiting a `Pending` already did in 0.2.0. Generic code
    over the key source adds `K: Sync`.
  - The context parameter of `KeysetCipher::encrypt_tree`,
    `KeysetCipher::decrypt_tree`, `StackCipher::decrypt`,
    and `PendingStackCipherText::into_pending` is named `context`,
    not `aad` (#1568). A positional call does not change.

- **`KeysetCipher::equality_term`, `match_terms`, `ore_term`,
  and `ope_term` are no longer public** (#1760). Each
  method built one term on its own, outside the target path and the
  query path, and copied its target's code. A query built with one of
  them was not tied to the field it searched. Not all query terms are
  the same as the stored terms: with the new `MatchOptions::short_words`
  option, a stored filter is not a query.

  A query must be built in the same domain as the stored term it
  searches. A field reference does this: it builds the query under the
  field's own context and options. A term does not have to share its
  ciphertext's context. A type that needs that ties the two together, as
  an EQL type does with its one context field.

  To upgrade, build each term one of two ways:
  - **To store a value**, encrypt it into a derived record with a field
    of the term type, or run `target::indexed` over it. Use
    `EqualityTerm` for `equality_term`, `MatchTerms<O>` for
    `match_terms`, `OreTerm<T>` for `ore_term`, and `OpeTerm<T>` for
    `ope_term`. Encrypting
    the value into the bare term type gives the same term, with no
    ciphertext beside it. `OreTerm::inner()` and `OpeTerm::inner()`
    return the raw CLWW ciphertext, in the place of what the old methods
    returned. A target takes text
    as a `String`, not a `&str`.
  - **To query**, use the field reference's operator method, such as
    `EncryptedUser::EMAIL.eq(&email)` or
    `EncryptedUser::NAME.matches("Mike Ng")`. A query target run on its
    own, such as `target::matching_query`, also works. A bare
    `MatchTerms<O>` with `short_words` on is a stored filter, not a
    query.

  ```rust
  // Before
  let term = keyset.equality_term("alice@example.com", nonempty!("users/email")).await?;

  // After: the term to store
  let term: EqualityTerm = String::from("alice@example.com")
      .encrypt_into_with_context(&keyset, nonempty!("users/email"))
      .await?;
  // After: the query
  let query = EncryptedUser::EMAIL.eq(&email).encrypt(&keyset).await?;
  ```

  Encrypting into `OreTerm<T>` or `OpeTerm<T>` (their `EncryptTarget`
  impl, and so `encrypt_into`) needs `T: Zeroize`.
  For a jiff `civil::Date` or `Timestamp`, or a rust_decimal
  `Decimal`, which are not `Zeroize`, convert the value to `value::Date`,
  `value::Timestamp`, or `value::Decimal` first. Or run the borrowed
  operation, as below, to read the value in place:

  ```rust
  let term: OpeTerm<value::Date> = value::Date::new(dob)
      .encrypt_into_with_context(&keyset, nonempty!("users/dob"))
      .await?;
  // Or, with the jiff date as it is
  let context = CallerContext::from(nonempty!("users/dob"));
  let term: OpeTerm<jiff::civil::Date> = keyset
      .run(target::ope::<_, _, Borrowed>(), &dob, context)
      .await?;
  ```

  `target::ore` gives the order-revealing encryption (ORE) term the same
  way. The two routes give the same bytes. Moving from the removed
  methods to these routes changes no bytes by itself; the term changes
  this release makes are described above.

- **The structural API is removed** (#1488, #1661, #1662). 0.2.0 had one
  encryption API, the structural traits. The owned API replaces it. Its
  parts are `EncryptTarget`, `DecryptSource`, `EncryptInto`,
  `DecryptFrom`, field references, and `dynamic::Planned` for a plan that
  is data. Here is what changes.
  - These are removed: the traits `EncryptFrom` and `DecryptInto`; the
    derives `#[derive(EncryptFrom)]` and `#[derive(DecryptInto)]`; and the
    calls `encrypt_as` and `decrypt_as`.
  - `EncryptInto` and `DecryptFrom` keep their names, but they are now the
    owned traits over `EncryptTarget` and `DecryptSource`. `EncryptInto`
    takes the plaintext by value, where 0.2.0's borrowed it.

  To upgrade:

  | Removed | Replacement |
  | --- | --- |
  | `keyset.encrypt_as(&value, context)` | `value.encrypt_into_with_context(&keyset, context)`. The plaintext is passed by value and must be `Zeroize`, so a `&str` becomes a `String`. |
  | `cipher.decrypt_as(stored, context)` | `P::decrypt_from_with_context(stored, &cipher, context)` |
  | `#[derive(EncryptFrom, DecryptInto)]` | `#[derive(EncryptTarget, DecryptSource)]`, with the `#[stash(..)]` attributes described in the entries on the derive. The plaintext type derives `Zeroize`. A `struct = ..` record seals every plaintext field or marks it `#[stash(passthrough)]`. |
  | A hand-written `impl EncryptFrom<S> for T` | `impl EncryptTarget<S> for T` with `type ContextInput = RequiredContext<CallerContext>`, and `DecryptSource` in place of `DecryptInto` |

  Notes for a hand-written target and for two kinds of record:
  - `DecryptField` and `Decryptable` stay. A hand-written target that is a
    record field implements `DecryptField` through `DecryptSource`.
  - A record that is generic over a lifetime needs `'a: 'static`, because
    `EncryptTarget` requires `Self: 'static`.
  - A field whose type is a derived `plaintext = T` record has no field
    reference method, because the derive writes no `op::Answers` for the
    record. Implement `op::Answers` and `op::LabelledTarget` for the record
    by hand to query it.

- **`target::open` requires its plaintext to be `Zeroize` and `Send`**
  (#1666), and takes vitaminc's new `Decrypt` where it took
  `Decrypt<'static>`. Its
  output is recovered plaintext, and a `Decryption::zip` or
  `Decryption::all` that holds it now wipes it when a later leaf fails. A
  `DecryptSource<P>` already requires `P: Zeroize`, so a hand-written
  target that calls `open` for its own plaintext type is unaffected. A
  caller that opens a type that is not `Zeroize` wraps it in one that is,
  or implements `Zeroize` for it.

- **A plaintext is read in place, and no longer needs `Clone`** (#1734).
  One value that feeds a ciphertext and several terms is not copied.
  - A sealed or indexed plaintext is bounded by `EncryptRef` (with
    `Encrypt`, or with `Orderable` for an order term), where it was bounded
    by `Clone`. `EncryptRef` means `&T: Encrypt`.
    vitaminc's types and its derive provide it. A type with only a
    by-value `Encrypt` impl must add `impl Encrypt for &T`.
    `stack_encrypt::EncryptRef` is a new re-export.
  - `Encryption::zip` takes a borrowed description as its second
    argument, and runs it first. The outputs keep their written order.
  - A call on a keyset that is not loaded yet keeps no borrow of the
    plaintext. The call keeps what it derived without the keyset: a
    term's normalized form or order encoding, wiped on drop. A borrowed
    JSON document is the one plaintext that is copied. That copy is made
    once, and wiped.

- **A target description carries a source mode.** `Encryption` gains a
  last type parameter, `M: SourceMode = Borrowed`, saying how it is handed
  its plaintext. Code that names `Encryption<'s, S, T, K, Ctx>` still
  compiles and means the borrowed mode it always ran in.

- `ciphertext`, `equality`, `matching`, `ore` and `ope` gain a source-mode
  type parameter, `M`. A turbofish must name it: `ciphertext::<S, K, M>()`,
  and in `matching` it comes before `O` (`matching::<S, K, M, O>()`). A call
  whose result type does not fix the mode must name it; `Borrowed` is the
  old behaviour. In return `ciphertext`, `equality`, `ore` and `ope` no
  longer ask `S: Clone`. `Owned` mode asks `S: Zeroize`.

- `sem::MatchTerm` is renamed `MatchTerms`: a match index produces a set of
  terms, not one. `MatchTerm` remains as a deprecated alias.

- `TermBytesError::OddMatchTermLength` is renamed `OddMatchTermsLength`. An
  enum variant cannot be aliased, so a `match` that names it must change.

- **Every part of a context is a scope or a binding** (#1487). Search terms
  derive under the query context, the scopes. The data key and the AAD
  derive under the stored context, the scopes then the bindings. A record
  with no binding stores exactly the bytes it stored before: the frozen
  vectors do not change.
  - A derived record lists the parts its caller supplies: `#[stash(struct =
    User, scope = "users", scope(tenant: u64), bind(row: u128))]`. The
    caller passes `Scope::new(tenant)`, `Bind::new(row)`, or
    `Scope::new(tenant).bind(row)`. A part the record does not list does not
    compile. The record's `ContextInput` is `RequiredContext<Parts<..>>`.
  - A part stored in the row is listed as `scope(field = "tenant")` or
    `bind(field = "id")`, in a `passthrough` field. The engine reads it from
    the plaintext on encrypt and from the row on decrypt. A reader may pass
    it to check it, and a mismatch is `ContextMismatch` before any key is
    requested.
  - `CallerContext` holds the scopes and the bindings apart, with `query()`
    and `stored()`. `AeadContext` is the stored context. An empty `Scope`
    or `Bind` is refused before any key is requested
    (`PlanError::EmptyPart`).
  - The dynamic record grammar has a plan-level `"bind"` key, a list of
    parts. A query on a plan with a binding is refused, `bind_in_query`,
    before any key is requested. `dynamic::record::Plan::with_bindings` and
    `bindings` carry it. The key is reserved, so a field named `bind` is
    refused (`bind`), and so is a grouped part, since a binding part is a
    scalar. An empty binding is refused (`empty_binding`), and so is an
    explicit empty list.
  - A typed query carries no binding either: a field reference's query has
    no `bind` method, and a binding inside a `CallerContext` or
    `DeclaredContext` is `PlanError::BindInQuery` when the query is
    awaited, before any key.
  - `CallerContext` is no longer an `IntoContext`: a context with a binding
    is two contexts, so a leaf takes `query()` or `stored()` by name, and a
    PRF or AEAD API is never handed one whole. `AeadContext` nests a binding
    as `CallerContext::extend` does. A JSON document seals under the stored
    context and derives its selectors under the query context, so a bound
    document is found by a query under the scopes.

- **`target::ExpectedContext` is no longer part of the API** (#1488). It
  is the check that a `#[stash(context_field)]` record runs on decrypt:
  the stored context must equal the one the caller expects, if the caller
  names one. It is now hidden from the documentation and from the lists
  of implementors in compile errors. It stays public only so that code
  the derives emit, and the EQL types in `eql-bindings`, can name it.
  Code that names it still compiles, but the type is outside semver and
  may change in any release.
  - To upgrade, do not name the type. For a record whose context field
    has type `C` and whose plaintext has type `P`, pass the
    `NonEmpty<C>` you expect:
    `P::decrypt_from_with_context(record, &cipher, expected)`. For no
    check, use `P::decrypt_from(record, &cipher)`.

- `target::DeclaredContext` holds several extension parts: `with(part)`
  appends one, and `under` nests them to the left as `NonEmpty::with` does.
  One part behaves exactly as before.

- **A field declares at most one index per operator** (#1233). `(Ore, Ope)`
  and `(Ore, OreBlock)` are refused when the plan is built, as
  `PlanError::IndexOverlap` on the typed path and `overlapping_outputs` on
  the dynamic one, before any key is requested. 0.2.0's data plan accepted a
  field with the outputs `["ore", "ope"]`. `(Equality, Ore)` answer
  different operators and are allowed. The rule is a declaration's.
  `Encrypted<(OreTerm, OpeTerm)>` as a target, and a derived `plaintext = T`
  record with those two fields, are refused the same way. The combinator
  `indexed(..)` composed by hand with two order indexes still runs, since no
  query reads the second term. Each index declares the operators it answers
  once (`Equality::OPERATORS`, `Ore::OPERATORS`, …; `IndexSpec::operators`
  and `IndexSpec::answers` read them). A field that stored both order terms
  wrote the OPE one for nothing, and it told anyone who read the column how
  its values order.

- **Error messages omit potentially sensitive values.**
  `Error::ContextMismatch` reports the stored context's length and number
  of parts instead of its contents. `sem::TermError::Prf` omits the
  underlying pseudorandom-function implementation's message, and
  `sem::TermBytesError::MatchPositionOutOfRange` omits the position read
  from search-index bytes, and `LabelError::Reserved` names the segment
  but not the reserved character, since a `context_field` label is record
  data. These details remain available on the Rust
  error values for callers in the same process, including the `stored`
  field on `ContextMismatch`.

- **A ciphertext that opens as the wrong type is `Error::OpenedType`, not
  `Error::Aead`** (#1118). A typed decrypt of a leaf that authenticates but
  holds another type (an integer opened as `String`, a value too wide for
  the target) was reported as `Aead`, the error for a wrong key or a
  tampered ciphertext, and the Go guest reported it as `STATUS_AUTH`. The new
  variant names only the type the target reads (`expected`). The Go guest
  maps it to `STATUS_ENCODING`, as it does a typed record field that opens to
  another kind. A wrong key, a wrong context and a tampered ciphertext are
  still `Aead`. A container whose shape the target refuses (a map missing a
  field) is `OpenedType` too: a container's membership and order are not
  authenticated, by design, since stored values map to rows and columns a
  database returns in any order and a query selects in part.

- **A dynamic plaintext is a transport frame, not an `FfiValue`**
  (`dynamic` feature; #1232, #1252, #1955). In 0.2.0 the `dynamic` module
  took and returned the `FfiValue` tree of `vitaminc-aead-value`. That
  crate is no longer a dependency. `dynamic::FfiValue`, `dynamic::Scalar`,
  and `dynamic::TermKind` are removed. Here is what a binding writes now.
  - **A plaintext is the transport frame of one value.** The engine reads
    one as a borrowed `dynamic::frame::Frame`. `Frame::parse(&bytes)`
    checks the bytes, with no copy. The engine keeps a plaintext as
    `dynamic::frame::OwnedFrame`, a buffer that is wiped when it drops.
    - `OwnedFrame::of` writes any `Encrypt` source into a frame.
      `frame()` lends the frame, and `into_buffer()` hands back the
      `Buffer`.
    - An `OwnedFrame` has no `==`. Compare `a.frame() == b.frame()`
      instead. The comparison runs in constant time.
    - `dynamic::frame` is the `recipher-frame` crate, re-exported.
  - **Records.** `record::encrypt`, `encrypt_with`, and `check_source` take
    the source as any `Encrypt`: a `Frame`, an `OwnedFrame`, or a Rust
    value. The engine walks the source once and writes each field's value
    into a frame of its own. `record::decrypt` and `decrypt_with` resolve
    to one `OwnedFrame`.
  - **`record::encrypt` and `record::decrypt` are no longer `async`.** Each
    checks and converts its input with no cipher. Each returns
    `Result<Pending<..>, dynamic::Error>`. A refusal of the input comes
    back before the pending exists. The pending's failure is the crate's
    `Error`.
  - **Control data is read from its frame with serde.** So every message
    refuses an unknown key, a repeated key, or a wrong type in the same
    way.
    - `dynamic::context`, `record::plan`, and `record::plan_with` take the
      frame as a `ProtectedRef<'_, [u8]>`. Pass a `Buffer` with
      `.as_protected_ref()`. Put bytes that arrive as a `Vec<u8>` into a
      `Protected` first.
    - An integer context is read at the width the frame carries. Only
      `i32`, `i64`, `u32`, and `u64` are contexts.
  - **`target::IndexSpec` is the one data form of an index**, in place of
    `TermKind`. `Output::Term` and `dynamic::term` take an `IndexSpec`.
    `Output` is no longer `Copy`. A plan's wire form is unchanged: a bare
    `"match"` still means the default options.
  - The stored record shape is unchanged: `"c"` and the term keys per
    field.

- **The variants of `dynamic::Error` name the field, the reason, and
  more** (#1985). In 0.2.0, `Context`, `Plan`, `Source`, and `Record` had
  no fields. `Term` was `{ kind: TermKind }`. Now the variants are:
  - `Context { field, reason }`;
  - `Plan { field, reason, found }`;
  - `Source { field, row, reason, found }` and
    `Record { field, row, reason, found }`;
  - `Term { field, kind }`, where `kind` is an `IndexSpec`.

  To upgrade, match each variant with `{ .. }`. `dynamic::Reason` names
  the reason (see Added). A message includes the reason, and the field
  when it is known. Extra input fields are reported as `UnknownField`,
  after the plan's declared fields are checked.

  An error about input that is not an object names the kind of value and
  the row. The input is a plan, a field spec, a record to encrypt, or a
  stored record. A field spec is the entry in a plan that describes one
  field.

  The changes are:
  - The error names the kind of value that the engine got, and never
    includes the value. The kind is in `Error::found()`, in the payload
    field `found`, and in the message. The message is one sentence, such
    as `row 2 of the records to encrypt is null, not an object of fields`.
    The new `dynamic::Found` lists the kinds, such as `"null"`, `"array"`,
    `"string"`, `"uint32"`, `"passthrough"`, and `"sealed"`. The message
    says `an encrypted value` for the kind `"sealed"`.
  - An error names a kind only when the engine can read the kind without
    decrypting anything. That is the kind of a value the caller sent, or
    the kind of a node in the unencrypted structure of a stored record.
    An example of the second is a row that is a passthrough or an
    encrypted value, and not a map. An error about a decrypted value never
    names the kind that the value decrypted to.
  - An error about a row of a batch names the row by its position, counted
    from 0. The position is in `Error::row()`, in the payload field `row`,
    and in the message. The message also says whether the record was to
    encrypt or to decrypt. An error names the row in any of these cases:
    - The row is not an object.
    - A value in the row returns an error of its own while the engine
      reads it.
    - The engine cannot copy a value in the row. The cause is a value
      that repeats a map key, does not fit its logical type, is nested too
      deep, or is too long.
  - An error from comparing a field with the plan names the field and not
    the row. Examples are a missing field, a field that the plan does not
    name, and a value of another type.
  - A source can start a row of a batch and never write it. The engine
    refuses that batch with the reason `unframeable`, and the error names
    the row. The engine does not move the later rows up one position.
  - Bytes given as a plan that are not one transport frame get the new
    reason `not_a_frame`. A transport frame is the binary encoding of one
    value. The bytes are empty, are cut short, are JSON text, repeat a
    key, or continue after the value ends. A frame that is not an object
    of field specs keeps the reason `not_an_object`, and the error names
    the kind of value in the frame.
  - An error about a field spec that is a typed null names the field.
    A typed null is a null that records a type.
  - A value that returns an error of its own while the engine reads it
    gets the new `Error::SourceFailed`. An example is a JSON document that
    is nested too deep. The code is `stack_encrypt::dynamic_source_failed`.
    The reason is `source_failed`.
    - The error names the row that the engine was reading, and the field
      whose value the engine was writing. An error between two fields
      names no field. An error between two rows names no field and no row.
    - The value's error is the cause, and `source()` returns it. The
      message leaves the cause out, and `Debug` prints the cause as
      `SourceError(..)`, because the text of the caller's error can
      include the value.
  - The message of an `Error::Source` names the input that the reason is
    about. Unless it names a kind (`found`), when it is the one sentence
    above, the message starts with one of these:
    - `the query input does not match the field`, when only the input of a
      query can cause the reason. Those reasons are about an operator, a
      range, a term, statistics, a null query, or the input of a JSON
      operator.
    - `the record to encrypt or the query input does not match the plan`,
      for a value of another type and for an `undefined` value, when the
      error names no row. A record and a query can both cause those
      reasons.
    - `the record to encrypt does not match the plan`, for every other
      reason.
  - The message of an `Error::Record` starts with `the record to decrypt
    does not match the plan`.
  - The message of an `Error::SourceFailed` starts with `a value in the
    record to encrypt returned an error while it was read`. The row and
    the field follow. For an error that names no field, the message starts
    with `the record to encrypt`.

- **A data plan field with a term output must declare its `"type"`.** A
  plan whose indexed field (`"eq"`, `"match"`, `"ore"`, `"ope"`) has no
  `"type"` is refused when it is built (`Error::UntypedIndex`, naming the
  field), by `record::plan`,
  `record::plan_with`, `Plan::new` / `Plan::new_with` and
  `Plan::with_context_field` alike: the field's
  terms derive from the one declared kind, with every value checked against
  it, never from whatever tag each value arrived with. The type stays
  optional on a field whose only output is `"c"` or `"passthrough"`, and on
  a target field, whose kind is the EQL type's own. The Go SDK already
  fills `"type"` on every field from the Go type, and `record.Plan.Validate`
  refuses an indexed `Untyped` field naming it, so generated code is
  unaffected; a plan written by hand without types must add them. Declaring
  a type changes no stored byte, so a row stored as the declared kind opens
  as before. A row stored as another kind fails to open with
  `PlanError::FieldType`, and fails any batch that holds it; its terms do
  not match a query of the declared kind either. Re-encrypt such rows as
  the declared kind: they are still readable, because a plan that gives the
  field only `"c"` and no `"type"` remains valid and opens a row of any
  kind, whatever indexes it was sealed with. Open the rows under that plan,
  convert each value to the declared kind, and encrypt it again under the
  typed plan.

- **A data plan field's `"context"` must be the field's label** — a list of
  at least two plain segments (`["users", "age"]`), optionally extended by
  scalar parts nested to the left (`[["users", "age"], 7]`) — and every
  field of one plan must share the label's prefix and the extension, which
  become the plan's one context and its extension. A bare text part
  (`"users/age"`), an integer, bytes or a one-segment label is refused
  (`Error::Plan`): a fields plan cannot seal a field outside the record
  context. Two sealed or indexed fields under one label are refused
  (`shared_identity`). A record a Go program wrote with a `label=` tag is
  unaffected; one written with a `context=` tag is not readable through a
  plan.

- `dynamic::Output` gains `Passthrough` (the wire key `"passthrough"`). The
  enum is exhaustive on purpose, so a match over it must name the variant.

- **A data plan derives no order term for bytes** (#1577). In 0.2.0 an
  `"ore"` or `"ope"` field derived an order term for a bytes value. Anyone
  who held two rows could compare them. Now an indexed field declares its
  type. `dynamic::admits` admits no `ore`, `ope`, or `ore_block` on a
  `bytes` field. So `record::plan` refuses that declaration with
  `index_not_admitted`. Go reaches the same check through the guest.
  - To upgrade, remove the index from the plan. A row stored with the
    term still opens under the new plan. Opening ignores a stored term
    that the plan does not declare, and so ignores an index-only field.
    The stored terms stay in the database until the row is written again.
  - The dynamic path no longer derives an order term of bytes, just as
    the typed path does not. `IndexSpec::defines` reports no order term
    for bytes, and `dynamic::term` refuses one.

### Added

- **Encrypt and decrypt one value whose type is known only at run time**
  (#2009). `dynamic::value` has two functions for a value in a frame. The
  two functions are the run-time counterparts of the typed `keyset.encrypt`
  and `keyset.decrypt`. A frame is one value written as bytes. A language
  SDK has each value as a frame. The kind of the value is only known when
  the code runs.
  - `dynamic::value::encrypt(&keyset, frame, kind)` takes a borrowed
    `Frame` and an optional declared `ValueKind`. The call returns a
    `Ciphertext` that `keyset.decrypt::<T>` decrypts. So each language can
    decrypt what another language encrypted.
  - `dynamic::value::decrypt(cipher, ciphertext, kind)` decrypts a
    ciphertext into an `OwnedFrame` of one scalar. Pass `&keyset` to
    decrypt only the ciphertexts of that keyset. Pass `&cipher` to decrypt
    a ciphertext of any keyset.
  - Each function has a form with a context: `encrypt_with_context` and
    `decrypt_with_context`.
  - There is no batch call. Each call returns a `Pending`. A `Pending` does
    not send its key request until it is awaited. To encrypt or decrypt
    many values, make one call for each value. Then merge the calls with
    `Pending::all`. Awaiting the merged call makes one key request, and
    returns the results in order.
  - Each value keeps its own declared kind, so one merged call can contain
    values of different kinds.
  - On encrypt, a declared kind converts a number of another width or kind
    when the conversion is exact. The rules are those of a typed field of a
    record. With no declared kind, the scalar is stored as it arrived.
  - On decrypt, a declared kind is the kind that the value must have been
    stored as. Nothing is converted. A value of another kind is
    `Error::OpenedType`. That error names the kind that was expected, and
    never says what kind the value had.
  - The kind `json` takes a document as its JSON text, as a text value or a
    bytes value. The engine checks the text, and stores the document as it
    stores a `JsonPlaintext`. On decrypt, `json` returns the text of the
    document as a bytes value. A `json` field of a record decrypts to the
    same form.
  - `json` is a declared kind and not a stored kind. The engine stores a
    document as text, as it stores a string. So a check of the stored kind
    cannot distinguish them. An encrypted document decrypts as `string`. An
    encrypted string whose text is a JSON document decrypts as `json`.
  - Decrypt as `json` checks that the text parses, and returns the document
    as the engine writes it.
  - A ciphertext contains one scalar. `encrypt` refuses an array, an
    object, a passthrough, and a null before it requests any key. The null
    can be plain or typed. `encrypt` also refuses JavaScript's `undefined`,
    with a declared kind and with none. An `undefined` value is most often
    a misspelt property name. No typed call could read it back.
  - The refusal is a new variant, `dynamic::Error::Value`, with the code
    `stack_encrypt::dynamic_value`. The error names no field, and its
    message is about one value.
  - The reason of each of those refusals is the new `Reason::NotAScalar`
    (`not_a_scalar`). A value of another kind is `Reason::FieldType`.
  - Every `Error::Value` names the kind of the value to encrypt as a
    `dynamic::Found`. The kind is in `Error::found()`, in the payload field
    `found`, and in the message, such as
    `the value to encrypt is an array, not a scalar`. The error never
    contains the value, and a refused decrypt never names the kind of the
    decrypted value.
  - Two ciphertexts of one value never have the same bytes, because each
    encrypted scalar has a random nonce. The two interfaces agree on every
    other part: the keyset, the data key, the length, and the plaintext of
    the encrypted scalar. `tests/single_value.rs` tests that for every
    kind.
  - The conformance profile `single-value-v1` has the shared cases. The
    contract of the profile is
    `conformance/stack-encrypt/single-value-contract.md`.
  - `ScalarTarget` is re-exported from Vitamin C at the crate root.

- **Encrypt a UUID as a UUID** (#1833). `value::Uuid` is vitaminc's
  wipeable UUID, built from the uuid crate's `Uuid` with `Uuid::new`. It
  seals as one leaf, and an `Option<Uuid>`'s `None` seals as a null as long
  as a value. It takes an equality index, whose term never matches the same
  sixteen bytes stored as a byte string. It takes no order index: one does
  not compile. The type is behind the new `uuid` feature, on by default
  beside `jiff` and `rust_decimal`. A data plan declares a UUID field as
  `"uuid"` (#1918).

- **Dates, timestamps, and decimals: the `value` module** (#1236, #1734).
  `value::Date`, `value::Timestamp`, and `value::Decimal` are vitaminc's
  wipeable types, re-exported. 0.2.0 had no date, timestamp, or decimal.
  - **Build and read.** Build a `Date` from a jiff `civil::Date` with
    `new` or `From`, and a `Decimal` from a rust_decimal `Decimal` in the
    same way. Build a `Timestamp` from a jiff `Timestamp` with `new` or
    `TryFrom`. Read a value back with `to_jiff` or `to_decimal`.
    - `Timestamp::new` returns `value::OutOfRange` for one kind of
      instant: jiff 1.0.0 can make an instant before its own minimum.
    - `Date::new` and `Decimal::new` cannot fail.
    - None of the three is `Clone`.
  - **Features.** The `jiff` and `rust_decimal` features are on by default,
    and the `dynamic` feature turns both on. With a feature off, its types
    do not exist. A build with `default-features = false` must turn them
    on by name.
  - **Range.** Dates and timestamps are in years -9999 to 9999. That is
    jiff's range, and every language's binding uses it. Dates run from
    `-009999-01-01` to `9999-12-31`. Timestamps run from
    `-009999-01-02T01:59:59Z` to `9999-12-30T22:00:00.999999999Z`.
    Encrypting a value outside the range is refused. PostgreSQL's `date`
    and `timestamptz` allow years after 9999.
  - **Order.** Each type is `Orderable`, so ORE, OPE, and block ORE terms
    derive over it. They use vitaminc-ore's `Date`, `Timestamp`, and
    `Decimal` targets:
    - a date orders by its day;
    - a timestamp orders by the microsecond, floored, as its equality term
      is;
    - a decimal orders by value, whatever its scale, so `1.5` ties `1.50`.

    On the data-plan path, a `decimal`, `date`, or `timestamp` field
    admits `ore`, `ope`, and `ore_block`, and its order terms are the
    typed path's. Block ORE puts a date through its 6-bit fixed-width
    engine, and a timestamp or a decimal through its chained engine.

- **Read one child of a JSON node, checked against its parent** (#1677).
  Your app can now read one level of a document without fetching the
  parent's whole subtree. The read takes three steps.
  1. Your app derives the parent's token and key, for example with
     `children(path).encrypt_keyed(&keyset)`. Deriving asks ZeroKMS for
     nothing.
  2. The database (EQL) runs `eql_v4.json_tree_children(doc, $1)` with the
     token. The database returns the parent's direct children as encrypted
     entries.
  3. Your app passes each entry to `JsonSubtreeKey::open_child(node)`, and
     decrypts the `JsonChild` it gets back.

  More detail:

  - A `JsonChild` decrypts into a `JsonPlaintext` for the child's value
    alone. A `JsonChild` also decrypts into a `JsonChildPlaintext` for the
    value with the member's `key()` or the element's `index()`.
  - The database returns an object's members in a random order. So use
    `JsonChildPlaintext` when your app needs to know which member a value
    is.
  - The key or index is encrypted with the value, and authenticated. The
    key, the index, and the value are wiped on drop. `Debug` hides all
    three.
  - Decrypting checks the entry's link to its parent, as a subtree read
    does. The entry must have a parent tag and, if the database reports a
    depth, sit one level down. The
    entry's selector must be the parent's path extended by its key or
    index. The entry's self tag must be the one that key or index gives
    under the parent's token.
  - An entry that fails a check is `Error::JsonWrongEntry`. A child with
    children of its own does not decrypt alone (`Error::JsonNotALeaf`).
  - Two refusals come before any key is fetched. A key for a path with a
    wildcard is `Error::Input`, with reason `JsonPathWildcard`. An entry
    with no parent tag is `JsonWrongEntry`.
  - For a `JsonDocument` field, the field reference's `children(path)`
    returns the key, so the token sent and the key are one value. For a
    field of another type, `children(path).encrypt_keyed` returns the
    token and the key from one derivation.
  - `dynamic::json_open` takes the operation `"children"`, with the
    parent's path and one entry or none per group. Each child opens to a
    map: `{"key", "json"}` for a member, or `{"index", "json"}` for an
    element. `dynamic::check_json_open` checks the request.
  - The stored format is unchanged.

- **A guide to building a language integration**, `dynamic::guide`
  (`docs/language-integration.md`, in the crate docs under the `dynamic`
  feature). It covers the binding versus the language SDK; linking the
  engine natively (PyO3, Rustler, napi-rs), with a WebAssembly guest only
  for a language that cannot, such as Go; the operations through
  `dynamic::Planned`; scopes and bindings; JSON documents; the plan
  grammar; control messages versus plaintext; plaintext hygiene and the
  tests that prove it; credentials and audit metadata; errors; and
  versioning. The Go guest's exports, step loop and status table are
  described as the guest path. It traces one `int32` stored as EQL v4
  `IntegerEq` through encrypt, query and decrypt, with the bytes from the
  committed fixtures, and ends with a checklist built on
  `conformance/stack-encrypt`. The frame format stays in
  `recipher-frame`'s documentation and is linked, not restated.

- **A credential with each call** (#1708). A server that decrypts as the end
  user who signed in had to build its cipher inside the first request,
  because `init` needs a token and a server starting up has no user. It also
  had to tell the auth strategy which user each call was for through a
  task-local variable. Both are gone.
  - Call `.with_credential(credential)` on a call before you await it:
    `keyset.decrypt(stored).with_credential(jwt).await?`. Every request the
    call makes is then made with that credential, so ZeroKMS serves and
    logs it as that caller. The credential is a `kms::SecretToken`. For a
    `stack_auth::OidcFederationStrategy` it is a JWT, most often the end
    user's.
  - Every `Pending` through a key source that takes a credential with
    each call has `.with_credential(..)`. So it works for scalars,
    trees, values and records sealed through the conversion traits, terms,
    queries and `dynamic`.
  - `.with_credential(..)` returns a `WithCredential` call. You can await
    it, or call `.audit(..)` on it and await that. So attach the credential
    last, to the whole call: `a.zip(b).with_credential(jwt)`, or
    `Pending::all(&keyset, calls).with_credential(jwt)`.
    `a.with_credential(jwt).zip(b)` does not compile. One call therefore
    has one credential.
    `.audit(..)` and `.with_credential(..)` go in either order.
  - A cipher and a keyset hold no credential.
  - A key source is one of two kinds (`KeySource`), and a call can neither
    forget a credential nor have one ignored:
    - A key source that takes a credential with each call
      (`kms::CredentialKeySource`) has no request without one. A call
      through its cipher is not a future until `.with_credential(..)`, so
      `keyset.decrypt(stored).await` does not compile. A ZeroKMS client
      over `OidcFederationStrategy::credential_per_call(crn)` is this
      kind.
    - A key source with an identity of its own makes every request as that
      identity. A call through its cipher is awaited as it is, and has no
      `.with_credential(..)`. An access key, a saved login, and an
      `OidcFederationStrategy` built with a provider callback are this
      kind.
  - `init` is the same call for every auth strategy. With an access key or a
    saved login it loads the default keyset, as before, so wrong credentials
    still fail at startup. With a key source that takes a credential with
    each call, `init` has no credential to load the keyset with. It then
    makes no request and returns the cipher. So a server builds its cipher
    at startup:
    `StackCipher::builder().auth_strategy(strategy).key_provider(provider).init().await?`.
    `init` has a type parameter that says which kind the key source is. You
    never write it: the compiler works it out.
  - `default_keyset()` still makes no request and cannot fail. On such a
    cipher it returns a handle on a keyset that is not loaded yet. Every
    call on the handle works as usual: the first call that is awaited loads
    the default keyset, with its own credential, beside its key request.
    Callers that arrive together make one load between them. A load that
    fails leaves the cipher as it was, and the next call tries again.
  - A keyset's index key is still loaded once and kept for every caller,
    with the credential of the call that needed it first. Data key requests
    are made as each caller; that one load is not. This changes what the
    ZeroKMS log shows, not what a caller can reach: a keyset is granted to
    a client, and a cipher has one client.
  - A call loads the keyset it works under, and no other. With such a key
    source, a call on a keyset selected by id or by name does not load the
    default keyset.
  - The JSON queries, typed and `dynamic`, and the `dynamic` reads work
    through a keyset that is not loaded yet too. A query operand is derived
    when it is awaited. A read (`json_open`) builds its key requests from a
    key derived under the keyset, so it is built when it is awaited. It
    still merges with other calls (`zip`, `all`).
  - This needs the `stack-kms` and `stack-auth` of this change:
    `kms::CredentialKeySource`, `StackKms::generate_keys_with_credential`,
    `retrieve_keys_with_credential` and `load_keyset_with_credential`, and
    in `stack-auth`, `CredentialAuthStrategy` and
    `OidcFederationStrategy::credential_per_call` (a strategy with no
    provider callback).
  - For tests, `kms::FakeCredentialKeySource` is a key source that takes a
    credential with each call and records it: `credentials_seen()` lists
    the credential of each request. A test of a request handler built on it
    does not compile if the handler forgets its caller's credential.

- **Audit metadata for ZeroKMS key requests** (#1705). ZeroKMS logs every
  key request with the identity that made it. An `AuditMetadata` adds
  facts about the call to that log, such as its purpose or a request id.
  To send it, call `.audit(metadata)` on a call before you await it. A
  call without it sends none, and its request is unchanged.
  - Build the metadata with `AuditMetadata::new().with(key, value)`. A
    value is text, a `bool`, a float, or an integer that fits an `i64`.
    A value can also be an `Option` or a `Vec` of these, or another
    `AuditMetadata`. There is no conversion from `u64`, because ZeroKMS
    cannot record a value above `i64::MAX` exactly. A float that is not
    finite is sent as `null`.
  - Every `Pending` has `.audit(..)`. So it works for scalars, trees,
    targets, records, and `dynamic::record`, and for a batch made with
    `zip` or `Pending::all`.
  - `.audit(..)` returns an `Audited` call. You can only await an
    `Audited` call. So attach the metadata last, to the whole call:
    `a.zip(b).audit(m)`, or `Pending::all(&keyset, vec![a, b]).audit(m)`.
    Neither `a.audit(m).zip(b)` nor
    `Pending::all(&keyset, vec![a.audit(m), b])` compiles. A call
    therefore sends one map, with every key request that it makes.
  - A call that requests no data key sends no metadata, and still
    succeeds. A query term is one such call. So is a call over an empty
    list.
  - ZeroKMS does not verify the metadata. A decrypt does not need it.
    ZeroKMS writes the metadata to its logs. Do not send plaintext,
    anything derived from plaintext, or secrets.
  - The scalar and tree decrypt methods document this with an example
    that runs.
  - `AuditMetadata` implements serde's `Deserialize` (#1067). It reads a
    map with text keys from any serde format, for a language binding that
    has the facts as data. A value follows the same rules as a value given
    to `with`. The reader refuses data that is not a map, bytes, an
    integer that does not fit an `i64`, a key that is not text, and a key
    that appears twice in one map. The reader's message does not show a
    key or a value. `serde_json` reads a JSON number above `u64::MAX` as a
    float, so that number is sent as a float.

- **`StackCipherBuilder::auth_strategy` and `key_provider`** (#1700).
  `StackCipher::builder().auth_strategy(strategy).key_provider(provider).init()`
  builds the ZeroKMS client from an auth strategy and a client key provider
  that you choose. Before, a caller who wanted another auth strategy had to
  build the `StackKms` by hand. `kms(..)` is unchanged.
  - `auth_strategy` takes any strategy `StackKmsBuilder::new` takes: an
    `OidcFederationStrategy`, an `AccessKeyStrategy`, or an `AuthStrategyFn`.
  - `key_provider` is required after `auth_strategy`. The builder then reads
    the client key only from that provider. For example, `EnvKeyProvider`
    reads `CS_CLIENT_ID` and `CS_CLIENT_KEY`, and `ProfileKeyProvider` reads
    the key the CLI saved.
  - With a strategy that has an identity of its own, `init` loads the
    default keyset's index key, so call `init` where the strategy can
    return a token. With `credential_per_call`, `init` makes no request
    (see "A credential with each call").
  - The builder state is `WithAuthStrategy<C, P>`, behind the `http`
    feature.
  - Needs stack-auth 0.44.0 and stack-kms 0.2.0.

- **`predicate!`** (#1459). `predicate!(EncryptedCustomer::PROFILE, "$.age
  >= $min && $.name == $name", min = 30, name)` checks a SQL/JSON path
  predicate when the program compiles and sends the same text when it runs:
  it expands to `predicate(text)` with a `var` for each variable, so its
  query, its `scope` and `encrypt`, and its operand are the text form's. The
  text is read with the engine's own parser, in `stack-encrypt-jsonpath`.
  Refused at compile time: text that does not parse; a construct the JSON
  index cannot answer whatever the variables hold; a variable used and not
  given, given and not used, or given twice; a path the field does not
  declare (under `ordered` or `paths`), an ordering of a path declared under
  `paths`, and a member of an array, in a filter of more than one condition,
  that the array does not order; and a value, variable or literal, of
  another type than the path's, which for a number literal means one the
  path's type does not hold (`1.5`, `-1` and `99999999999` for a `u32`). A
  variable's value is moved into the query. The macro finds a path's
  accessor by the path's text, through lookups the derive now generates
  (hidden, in `field_reference::json::predicate_checks`), so a `names`
  override changes nothing. It is a `macro_rules` wrapper that passes
  `$crate`, so it works however a program reaches this crate.

- **Typed JSON queries from a field reference** (#1459, #1687). A field
  whose type stores a JSON document (`JsonDocument`, or EQL's
  `JsonTreeDocument`) has one field reference method for each kind of JSON
  query, in place of the operator methods:

  | Field reference method | Returns, for `JsonDocument` |
  | --- | --- |
  | `contains(doc)`, `contained_by(doc)`, `at().age().eq(v)` | `JsonQuery` |
  | `at().age().lt(v)`, `.lte`, `.gt`, `.gte` | `JsonLeafQuery` |
  | `at().age().between(lo, hi)` | `(JsonLeafQuery, JsonLeafQuery)`, low then high |
  | `at().age().is_null()` | `JsonQuery` |
  | `at().age().selector()` | `JsonSelector` |
  | `elements().visits().place().eq(v).and().at().gt(v)` | `JsonElementsQuery` |
  | `predicate(text).var(name, v)` | `JsonPredicateQuery` |
  | `children(path)` | `JsonSubtreeKey`, which holds the node's one token |

  `EncryptedCustomer::PROFILE.at().age().gt(30).encrypt(&keyset)` derives
  under the field's column and options, as a scalar field's query does,
  and takes a scope with `.scope(..)`. Each query derives the operand the
  dynamic interface derives for the same declaration: the field reference
  and the data plan read one definition of each input, which does not
  need the `dynamic` feature.
  - **Typed paths.** `#[stash(json(ordered = { "$.age": u32,
    "$.visits[*].place": String }, sealed_root = false))]` on the field
    names the JSON index's options and the type of the values at each
    ordered path. The derive seals the field under them, and the field
    queries under them. It parses each path at compile time with the
    engine's grammar (`stack-encrypt-jsonpath`): a path that does not parse,
    has no `$`, names an array position or is given twice is a compile error
    at the path, and a type other than an integer type, `f64` or `String`
    (`JsonPathType`) is one at the type. Each path gets a method under
    `at()`, returning a `DeclaredPath` of its type, and each array whose
    elements have an ordered member gets one under `elements()`, whose
    methods are the members (`ElementMember`). A path, member or array the
    field does not declare has no method, a value of another type does not
    compile (`PathValue`), and `and()` after a condition gives the same
    array's members, so a member of another array cannot be given. A method
    is named after the path's keys (`$.visits[*].at` is `visits_at()`);
    `names = { "key": word }` names a key the rule cannot. `paths = {
    "$.name": String, "$.vip": bool }` declares a path for equality alone:
    its type is any `JsonScalarType` (a `JsonPathType` or `bool`), it adds
    nothing to the field's options, so no stored or derived byte changes,
    and its `DeclaredPath` (kind `EqualityPath`, where an `ordered` path's
    is `OrderedPath`) has `eq`, `is_null` and `selector`; an ordering of it
    does not compile (`OrderedPathKind`). A path under both keys is a
    compile error. An element-scoped condition compares ordering terms, so
    `elements()` has ordered members only. The field reference has a fifth
    type parameter, the field's paths (`DocumentPaths`); a field that
    declares none has `TextPaths`. A field reached through an outer record
    (`field`) keeps its paths.
  - **Paths as text.** `at_text_path(path)` and `elements_text_path(path)`
    take JSONPath text, for a filter built at run time, and check it when
    the query is encrypted, before any key is requested, by the dynamic
    interface's rules: an ordering at a path the field does not order is
    `TermError::JsonPathNotOrdered`. They derive the operand the typed
    method derives for the same path and value. A field with no declared
    paths has only these. A document type that seals under other options
    when its field names none says so with `JsonQueries::default_options`,
    which its field queries under.
  - **Typed values.** An ordering at a text path takes a number or a
    string (`field_reference::json::JsonOrdered`), equality there a scalar
    (`JsonScalar`), and containment a document. A boolean ordering, or
    equality with an object, does not compile. An element predicate with
    no condition has no `encrypt`. A NaN or an infinity, which no JSON
    number is, is refused with the new `TermError::JsonNumberNotFinite`
    (`stack_encrypt::json_number_not_finite`) before any key is requested,
    rather than becoming `null`. There is no `f32` value: serde_json widens
    an `f32` when it builds a document, so the query takes the `f64` the
    document holds (`f64::from(x)` for one built from `x`). A NaN or an
    infinity inside a `serde_json::Value` given to `contains` is already
    `null`, and is queried as `null`.
  - **Predicate variables.** `predicate(text).var("min", 30)` names one
    variable, which the predicate reads as `$min`; `var_null(name)` names
    a JSON `null`. A value is a `JsonScalar`. A NaN or an infinity is
    refused with `TermError::JsonNumberNotFinite`, and a name given twice
    with `Error::Input` and `Reason::JsonDuplicateKey`, each before any
    key is requested. The predicate text is checked when the query is
    encrypted.
  - **Refusals.** A refusal of the input's own shape (an
    `elements_text_path` path with no wildcard, a predicate the grammar
    does not read) is the new `Error::Input`, below.
  - **New public items.** `json::JsonTarget`, which seals a document under
    options; `json::JsonQueries`, which converts each operand into the
    field type's query type; `json::JsonElementsQuery` and
    `json::JsonPredicateQuery`, the typed element and predicate operands;
    and `field_reference::json`, the query types: `DeclaredPath`,
    `ArrayElements`, `ElementMember`, `DocumentPaths`, `ElementArray`,
    `TextPaths`, `JsonPathType` and `PathValue` among them.

- **`Error::Input`: a refusal of the caller's input** (#1459). A field field
  reference's JSON query whose input has the wrong shape, and a data plan
  run through `dynamic::Planned` whose source does not fit it, now fail with
  `Error::Input`, which holds the dynamic interface's error. Its message,
  code (`stack_encrypt::dynamic_source`, `stack_encrypt::dynamic_predicate`
  and the rest) and payload (`reason`, and `field`, `construct` and `at`
  where it has them) are that error's, so a refusal reports the same way on
  both paths. The error type is now public without the `dynamic` feature
  too, as `stack_encrypt::refusal::Error` and `refusal::Reason` (the same
  types as `dynamic::Error` and `dynamic::Reason`). This module's own bug
  (`Internal`) and a target resolver's own failure are `Error::Other`.

- **The JSON targets implement the owned traits** (#1660). The plaintext
  is `json::JsonPlaintext`, which holds a `serde_json::Value` and wipes it
  when it is dropped.
  - `JsonDocument` implements `EncryptTarget<JsonPlaintext>` and
    `DecryptSource<JsonPlaintext>`. So
    `profile.encrypt_into_with_context(&keyset, column)` seals a document
    under the default options, and
    `JsonPlaintext::decrypt_from_with_context(document, &cipher, column)`
    opens it.
  - `JsonExtracted`, the entry `->` returns, implements
    `DecryptSource<JsonPlaintext>`.
  - `JsonSubtree`, the rows of a read, implements `DecryptSource` for
    `JsonPlaintext`, `Option<JsonPlaintext>` and `Vec<JsonPlaintext>`.
  - The context is required in each case. The stored bytes do not
    change.

- **A field type that stores its context can be a record field** (#1658).
  A derived `struct = ..` record gives each field a context of its own:
  the record's scope, then the field's name. A type that stores its
  context in the row (`#[stash(context_field)]`), such as an EQL type that
  stores a table and a column, stores that own context. The stored type
  implements the new trait `target::ContextFromField`.
  - `ContextFromField::from_field` builds the stored context from the
    field's own context, or returns `None` when the type cannot store it.
  - The scopes and the bindings that the record lists, and the names of a
    record that holds this one, come after the own context, as they do
    for a field of any other type. The search terms derive under the own
    context and the scopes. The data key and the AAD derive under the
    bindings too. The field does not store them, so the reader supplies
    them again.
  - On decrypt, the stored context must equal the field's own, as a
    standalone decrypt with an expected context checks it.
  - An own context that the type cannot store is refused before any key
    is requested, on encrypt and on decrypt, with the new
    `PlanError::ContextNotStorable`
    (`stack_encrypt::plan_context_not_storable`), which names that
    context (`members/email`).
  - The encrypt input of a `context_field` record is the hidden type
    `target::StoredContext<T>`. A caller passes a `NonEmpty<T>`, as in
    0.2.0.
    Generic code names the input as
    `ContextInput: AcceptsContext<Value = NonEmpty<T>>`.

- **`json::JsonPlaintext`, a JSON document as one ciphertext** (#1636).
  `JsonPlaintext` holds a `serde_json::Value` and wipes it when it is
  dropped. Build one with `JsonPlaintext::from(value)` or
  `JsonPlaintext::parse(text)`, which applies the strict checks of
  `json::parse_text`, and read it with `value()`. It is a single value to
  the cipher, so `keyset.encrypt(document)` returns one `Ciphertext`, and
  `keyset.decrypt::<JsonPlaintext>(ct)` opens it. A target with a
  ciphertext field takes it as a plaintext too.
  - The stored plaintext is the document's JSON text, sealed as one text
    leaf. It is the text `serde_json` writes, with no whitespace. Key
    order, whitespace and the spelling of a number are not kept.
  - A document is sealed only if it will open. Its depth is checked and
    its text is parsed by the strict rules before it is sealed, so a
    `Value` nested deeper than 127 levels is refused as `Error::Aead` and
    no key is requested. The depth check does not recurse past the limit,
    so a document of any depth is refused and does not overflow the stack.
  - On decrypt the leaf is authenticated first, then the text is parsed by
    the same strict rules. A leaf that is not text, or text that is not a
    document, is `Error::OpenedType`. The ciphertext is authentic in that
    case: it was sealed as something else.
  - A target that derives an equality term from a single value derives
    the term of the document's JSON text. Equal documents have one term
    while `serde_json` keeps members in key order, its default.
  - `dynamic::JsonPlaintext` is this type, re-exported, so
    `dynamic::read_json` returns it. `JsonPlaintext` is `Zeroize`. It is
    not `Clone`.
  - `JsonPlaintext` derives vitaminc's `OpaqueDebug`. The `Debug` text
    masks the value with `"***"`:
    `stack_encrypt::json::plaintext::JsonPlaintext("***")`.
  - ADR-0013 records the decision.

- **Field references** (#1486, #1590, #1596, #1600).
  `#[derive(EncryptTarget)]` on a `struct = ..` record emits one
  `FieldReference` per derived field. It is an associated constant named
  after the field in upper case: `EncryptedUser::EMAIL`. A field reference
  is `FieldReference<W, T, C, P, D>`. `W` is where the field sits:
  `field_reference::Root<R>` for a field of the record `R`, or
  `field_reference::Nested<W>` for one reached through a record field. `T`
  is the field's target type. `C` is the type of the scopes a query takes:
  `NoScope`, one `Scope<U>`, or `target::Scopes` when two or more records in
  the chain list a scope. `P` is the type a query takes:
  `field_reference::TakesAny`, or `field_reference::Takes<V>` for a field
  marked `#[stash(query = V)]`. `D` is the paths a JSON field declares
  (`json::TextPaths` by default).
  - Its methods are one per operator the field's indexes answer, checked
    at compile time through `Answers`: `eq`, `lt`, `lte`, `gt`, `gte`,
    `between`, and `matches`. A field of several indexes,
    `Encrypted<(EqualityTerm, MatchTerms)>`, answers each operator through
    the one index that answers it. Each term states its answer with
    `op::OperatorAnswer`. An operator no index answers, or two answer, has
    no method. An `Option<..>` field has the methods a present value has.
  - `EncryptedAccount::ADDRESS.field(EncryptedAddress::STREET)` is the
    inner field's reference under the outer field's context. `field` accepts
    only a field reference of the inner record.
  - A nullable record field, `Option<EncryptedAddress>`, has the same
    `field` (`field_reference::Holds`). A row whose field is `None` stores
    nothing to match.
  - An inner record may list a scope of its own, such as
    `scope(field = "tenant")`. The query then takes one scope for each
    record that lists one, outermost first. The new `Scope::scope`
    chains them: `.scope(Scope::new(outer).scope(inner))`
    (`field_reference::JoinScope`). The chain returns the new `target::Scopes`,
    and any number of records can list a scope. Where one record lists a
    scope, `scope` takes that scope alone.
  - `#[stash(query = String)]` states the type a field's queries take. The
    derive checks it against the plaintext struct's field.
  - A record that lists a scope, `scope(tenant: u64)` or a stored
    `scope(field = "tenant")` over a `u64`, gives a query with no `encrypt`
    until `.scope(..)` is given once, with a `Scope<u64>`. A record with no
    scope gives a query that is ready at once. The query has no `bind`
    method, and ends with `.encrypt(&keyset)`. The output is the index's
    query term.
  - A query from a field reference derives under the declaration the derive
    wrote, so it is the stored term. No plan is written by hand beside the
    record. A method takes its value by value, and a string literal as it is
    (`QueryInput`). The query's value is wiped when it is derived, refused,
    or dropped. `assert_context!` takes a field reference, and
    `FieldReference::contexts()` is the record's contexts narrowed to the
    field. A tuple field has no field reference.
  - **Tuples of terms answer a query too** (#1596). The field reference of a
    field typed `Encrypted<(EqualityTerm, MatchTerms)>` answers `eq` and
    `matches`. The query uses the one term that answers the operator.
    `OreBlockTerm` implements `LabelledTarget`, so a block ORE field is
    queried under its label.

- **`dynamic::Planned`, a value under a plan that is data** (#1486). A
  record under a `Plan`, or a query value under a `QueryPlan`, each an
  `OwnedFrame` or a borrowed `Frame`, is a target in the owned API's
  sense: a record encrypts to its stored row, and a query value to its
  term. `Planned<Plan, StackCipherText>` decrypts to an `OwnedFrame`.
  `Planned` is `Zeroize` for those two values alone: an owned frame is
  wiped, and a borrowed one is its owner's to wipe.
  So `encrypt_into`, `decrypt_from`, and their `_with_context` forms run
  them. The caller's scope and bindings are the one context argument,
  after the plan's own. A query takes scopes alone, and refuses a binding
  before any key is requested, as `PlanError::BindInQuery`. A refused
  term keeps its kind (`Error::Term`); a refusal of the caller's input is
  `Error::Input`. `Planned::contexts()` shows every field's context with
  a placeholder for the caller's scope and one for the caller's binding,
  before any value is encrypted.

- **Query plans and the dynamic field handle** (#1486). `Plan::query(field,
  op)` and `Plan::query_with(.., &resolver)` narrow a record plan to one
  field and one operator. They are refused where they are made when none
  of the field's indexes answers the operator (`operator_not_answered`),
  or when the plan has no such field. `Plan::field(name)` and
  `Plan::field_with(name, &resolver)` are the handle a program whose plan
  is data queries through. It has one method per scalar operator and
  `op(..)` for any, each checked against the plan where it is called, then
  `.scope(..)` and `.encrypt(&keyset)`. Neither has a `bind` method.

- **A declaration and a call show the context they use, before any key is
  requested** (#1568). `Encryption::contexts()` lists the context of each
  field that is sealed or indexed, with a typed placeholder for each part
  the caller supplies, such as `{context: u64}`. The derives emit
  `contexts()` on every record, and `Plan::contexts()` shows a plan's. A
  data plan's field that names an EQL type is shown under its label alone,
  in plan order, since an EQL value takes no part from the caller.
  `Pending::context()` lists the exact contexts a prepared call will use,
  with the caller's values filled in. Both views show each part's type:
  `7u64`, `7i64`, the text `7`, and the bytes `0x37` are four different
  contexts. The views are built by the same combinators that build the key
  descriptor and the AAD, so what a developer sees is what the engine uses.
  The dynamic interface has the same view, `dynamic::record::Plan::contexts`.

- **The `testing` feature adds `assert_context!`**, which pins the context
  of a declaration or a call in a test. It names the first part that
  differs. `assert_contexts!` pins each context a call uses, in order.
  `stack_encrypt::testing` also has `required`, `optional`, `caller_scope`,
  `from_plaintext`, and `list`, which state the caller's parts and a
  one-part list.

- **A context can be passed by reference.** `CallerContext`, `AeadContext`,
  and `DeclaredContext` convert from `&NonEmpty<T>`, so
  `value.encrypt_into_with_context(&keyset, &column)` compiles for a target
  that takes a `CallerContext`, and the column is still usable afterwards.

- **A target can take its context from a field of the plaintext:
  `Encryption::context_from`** (#1586). Some values arrive together with the
  context they are stored under. For example, a value decrypted from an older
  format comes with its column. Such a value now encrypts with no context
  argument.
  - A type that wraps the target names the field once, in its
    `EncryptTarget` declaration. The type declares `NoCallerContext`.
  - The target must store its context in the row, so its context input must
    be a typed `NonEmpty<C>`. Records with a `context_field`, and EQL types,
    qualify. Opening a value never needs its plaintext.
  - The field is picked by reference, so a context cannot be computed from
    the sealed value.
  - An empty context fails the encryption. No key is requested.
  - The picked field is sent to ZeroKMS and stored in the clear. The field
    must not be secret.

- **Optional values through the owned API: `Option<T>`** (#1585). An
  `Option<S>` encrypts into an `Option<T>` for any owned target `T`, and
  decrypts back.
  - `None` stays `None`. Nothing is stored. No key is requested. The column
    is a database NULL.
  - `Some` is the target alone, under the same context.
  - The context input is the target's, so a call is the same whatever the
    data.

  A database NULL is not a sealed null. A sealed null is a stored value that
  means "null". An EQL type encrypted from an `Option<String>` writes one.

- **Owned records: `#[derive(EncryptTarget, DecryptSource)]`** (#1483).
  These derives replace 0.2.0's `#[derive(EncryptFrom, DecryptInto)]`. The
  record shapes are the ones 0.2.0 had: field by field (`struct = ..`),
  one value with its terms (`plaintext = T`), and a record that stores its
  context (`context_field`). What is new is that the record consumes the
  plaintext and wipes it, the rules below that keep a field from being
  dropped unwiped, and the attributes this section and Breaking list. The
  crate docs' "Records" section and the derive crate's
  "Owned records" section show each form. The `tests/ui` cases pin the
  forms that are refused, with the error at the field.
  - With `#[stash(struct = User, scope = "users")]`, each field's target
    is given the context `("users", "<field>")`: the record's name, then the
    field's name. `#[stash(from = ..)]`
    names another source field, and `identity = ".."` sets the second part
    of the context.
  - A `#[stash(passthrough)]` field is moved from the plaintext into the
    record, in the clear. It is never copied. A passthrough field is **not
    encrypted and not authenticated**. Use it only for values that are not
    secret, and treat the value read back as untrusted input.
  - `user.encrypt_into(&keyset)` consumes the plaintext, wipes every field
    it seals, and moves the passthrough fields. `User::decrypt_from(record,
    &cipher)` decrypts each field under its context, and moves the
    passthrough fields back.
  - A `struct` record takes no context from the caller. Its input is
    `DeclaredScopes`, so `encrypt_into_with_context` does not compile for
    it. A caller's scope or row binding is declared on the record (see
    "Every part of a context is a scope or a binding").
  - Records nest. The outer field's context extends the contexts of the
    inner record's fields.
  - A `#[stash(plaintext = String)]` record can be searched, for example a
    `Ciphertext` beside an `EqualityTerm`. It can be a field of a `struct`
    record, and it can have a `struct = ..` record as a field: the
    caller's context extends each of the inner record's fields.
  - A record with `context_type = NonEmpty<T>` can have a ciphertext or a
    term as a field.
  - A `context_field` record stores its context, and checks it on
    decrypt against the context the caller expects, if the caller names
    one.
  - A `Vec<User>` encrypts into a `Vec<Record>` with one batched key
    request.
  - The plaintext type must implement `Zeroize`. A `struct` record must name
    every field of its plaintext, as a sealed field or a passthrough field.
    A field it leaves out is a compile error, so no field is dropped without
    being wiped. For the same reason, the plaintext type cannot implement
    `Drop`, so it cannot derive `ZeroizeOnDrop`.
  - The decrypt derive also implements `DecryptSource<Protected<P>>` for
    each plaintext type the record names. `Protected::<User>::decrypt_from(
    record, &cipher)` returns the plaintext inside a `Protected`, which
    wipes it when it is dropped. A `Vec` of records decrypts into a
    `Vec<Protected<User>>`. `User::decrypt_from` still returns a bare
    `User`, which the caller must wipe.
  - If a later field is refused during decryption, the fields already
    decrypted are wiped.
  - `#[derive(DecryptSource)]` also implements `DecryptField`, so a
    record can be a field of another record.

- **A `Ciphertext` decrypts only into a type that is built from one
  scalar** (#2009). A ciphertext contains one scalar. So `OpaqueDecode` is
  bounded on Vitamin C's `ScalarTarget`, and a call such as
  `keyset.decrypt::<Vec<String>>(ciphertext)` does not compile.
  - The bound applies to `keyset.decrypt`, `keyset.decrypt_with_context`,
    `T::decrypt_from(ciphertext, ..)`, and a `Ciphertext` field of a derived
    record.
  - Accepted:
    - every scalar: `bool`, the fixed-width integers other than `u8`, the
      floats, `String`, `Vec<u8>`, `[u8; N]`, `value::Date`,
      `value::Timestamp`, `value::Decimal`, and `value::Uuid`
    - `JsonPlaintext`
    - a `Protected` or an `Option` of a scalar
    - `OwnedFrame`
    - a newtype that derives `Decrypt` over a scalar, such as
      `struct Email(String)`
    - any type of your own that implements `FromScalar`
    - `OpaqueBlob<T>`, through its own impl
  - Not accepted:
    - a `Vec` of anything but bytes
    - a `HashMap` or a `BTreeMap`
    - a struct that derives `Decrypt` with named fields
    - a newtype, a `Protected`, or an `Option` of one of those
  - A `Protected` wipes the plaintext when it is dropped. So
    `keyset.decrypt::<Protected<String>>(ct)` and
    `Protected::<i32>::decrypt_from_with_context(ct, &keyset, ctx)` return
    a plaintext that is wiped.
  - A type of your own is accepted when it is built from one scalar. The
    type must also implement `Zeroize` and `Send`, and be `'static`. A
    `'static` type borrows no data.
  - You cannot implement `ScalarTarget` directly. A type is a
    `ScalarTarget` when it is built from one scalar. The compiler derives
    that from how the type decrypts.
  - The compile error names the type that you wrote, such as
    `Vec<String>`. The error says what one `Ciphertext` decrypts into, and
    what to use for the other types.
  - A sequence, a map, or a struct is stored as a tree of encrypted
    scalars: a `StackCipherText`. Decrypt one with `keyset.decrypt_tree`.
  - A column of ciphertexts is a `Vec<Ciphertext>`. A `Vec<Ciphertext>`
    decrypts into a `Vec` with `Vec::<T>::decrypt_from`.

- **`Decryption::zip_wiping`**, a `zip` for recovered plaintext. The right
  side can fail after its key arrives, or panic in its conversion. The
  plaintext that the left side recovered is then wiped, not dropped as it
  is. The owned record derive decrypts its fields through this method.

- **`EncryptTarget::owned_encryption` and `EncryptTarget::indexes`.**
  - `owned_encryption` describes the encryption over the plaintext by
    value, in `Owned` source mode. By default, it guards the value with
    `Protected`, runs `encryption` over a borrow of it, and wipes it before
    the pending request is returned. `EncryptInto` and the owned column run
    this method.
  - A record overrides `owned_encryption`. It divides the struct between its
    fields with the new `Encryption::split`. `split` runs two descriptions
    over two parts of one value, under one context. `split` also takes a
    `wipe` function for the part that waits while the first description
    runs. If that description panics, `wipe` wipes the waiting part.
  - `Encryption::project_owned` is also new, for generated code. The method is
    hidden from the docs. It drops the other fields of the struct without
    wiping them. The derive calls it only when the plaintext has one field.
  - `EncryptInto` guards the plaintext until the declaration and its context
    have been built. So a declaration that panics while it is being built
    wipes the plaintext.
  - `indexes` returns the indexes that a plan field typed with the target
    supports. The terms, `Encrypted<Terms>`, and `plaintext` records report
    their indexes.

- **The core leaves implement the owned declarations.**
  - `StackCipherText` takes a `RequiredContext<AeadContext>`, to encrypt
    and to decrypt. The owned form seals the value without a copy. When the
    context is refused, the value is wiped.
  - `Encrypted<Terms>` takes a `RequiredContext<CallerContext>` to encrypt,
    and a `RequiredContext<AeadContext>` to decrypt. The owned form wipes
    the ciphertext's copy of the value when the context is refused.
  - `EqualityTerm`, `MatchTerms`, `OreTerm`, `OpeTerm`, and `OreBlockTerm`
    implement `EncryptTarget` alone.
  - `Ciphertext` implements `Decryptable` and `DecryptField`, so it can be a
    record field.

- **`DeclaredScopes`** is the input of a `struct` record, whose fields have
  their own contexts. The caller passes no context. A record that contains
  the record, or a plan, passes the field's context, which extends each of
  the inner record's contexts.

- **Owned collections: `EncryptInto` encrypts a `Vec<S>` into a `Vec<T>`,
  and `DecryptFrom` decrypts it back** (#1482). `Vec<T>` implements
  `EncryptTarget<Vec<S>>` and `DecryptSource<Vec<P>>` for any owned element
  target. For example, `vec![29i32, 34].encrypt_into::<Vec<Ciphertext>,
  _>(&keyset)` needs no caller context, and
  `Vec::<i32>::decrypt_from(ciphertexts, &keyset)` decrypts the result.
  - A collection uses its element target's `ContextInput`. A collection of a
    `RequiredContext` target must be given a context, and a collection of a
    `NoCallerContext` target cannot be given one. `Default` does not change
    either rule.
  - Each element is encrypted under its own data key and authenticated on
    its own. An element's position and the number of elements are not
    authenticated. That suits the common case of storing each element in its
    own database row. A query can return rows in any order, or only some of
    them.
  - A collection makes one logical batch of key requests, in element order.
    That is one `generate_keys` call to encrypt it, and one `retrieve_keys`
    call for each keyset to decrypt it. An empty collection makes no call.
    The key source can still split a logical batch into several requests to
    its provider.
  - Each element is wiped by its own declaration before the pending request
    is returned, even when the context is refused. If a declaration panics,
    the elements not yet handed over are wiped too. The elements do not need
    to implement `Clone`.
  - If an element fails after earlier elements were decrypted, the earlier
    plaintexts are wiped before the error is returned. If an element's
    conversion panics, they are wiped before the panic unwinds.
  - A `Vec<u8>` is not a collection of bytes. A `Vec<u8>` is one byte
    string, as the next entry describes.
  - `keyset.encrypt` still takes a single value, and `encrypt_tree` is still
    the structural path.

- **Byte strings encrypt as one value: `Vec<u8>` and `[u8; N]` encrypt into
  one `Ciphertext`, and a `Vec<Vec<u8>>` encrypts into a `Vec<Ciphertext>`.** So
  `keyset.encrypt(vec![1u8, 2, 3])` and
  `Vec::<u8>::decrypt_from(ciphertext, &keyset)` compile. The structural
  tree path and the Go SDK encrypt byte strings this way too.
  - `OpaqueEncode` is implemented for every owned `Zeroize` type whose
    borrow is a Vitamin C `plaintext::Scalar`. A `Scalar` is a type that
    Vitamin C encrypts as a single value. `OpaqueDecode` is implemented for
    `Vec<u8>` and `[u8; N]`, as for every other type that is built from one
    scalar.
  - Your own type becomes an `OpaqueEncode` type if its borrow implements
    `Scalar` and the type implements `Zeroize`.
  - `u8` alone, and a `Vec` of any type other than `u8`, do not encrypt
    into one `Ciphertext`.

- **`OpaqueBlob<T>` encrypts a whole value as one `Ciphertext`** (#1484).
  Use it to store a struct, map, or `Vec` as one ciphertext under one data
  key. Encrypt with `keyset.encrypt(OpaqueBlob::new(value))`, for any
  `Serialize + Zeroize` value. Decrypt with
  `keyset.decrypt::<OpaqueBlob<T>>(ct)`, for any
  `DeserializeOwned + Default + Zeroize` type, then call `into_inner()`.
  - The value is encoded with version 1 of Vitamin C's storage profile
    (`recipher_frame::storage`). The encoded bytes start with a `VCS`
    header and a version byte, inside the plaintext. The profile has a
    frozen specification and a golden corpus of test vectors.
  - The encoded bytes are sealed as one bytes leaf of the `SealedValue` v1
    envelope. The envelope does not change. Encrypting a blob makes the same key
    request as encrypting a scalar.
  - The format is the Go SDK's opaque-struct format
    (`vcffi.MarshalStorage`). A Go-written opaque column opens in Rust, and
    a Rust-written one opens in Go, when the field types correspond. The
    `blob` module docs give the rules. Both test suites pin the same bytes.
  - A `Vec<OpaqueBlob<T>>` encrypts into a `Vec<Ciphertext>`, one ciphertext
    per element, with every key requested together. An
    `OpaqueBlob<Vec<T>>` is one ciphertext.
  - There is still no `Serialize` fallback. A struct passed to `encrypt`
    without the wrapper does not compile. An `OpaqueBlob` of a type that
    does not implement `Zeroize` does not compile either.
  - `OpaqueBlob::encode` and `OpaqueBlob::decode` give access to the
    encoding. `blob::HEADER` and `blob::VERSION` are the header bytes.
  - `OpaqueBlob<T>` derives vitaminc's `OpaqueDebug`. The `Debug` text is
    the full path of the type, then `("***")`. The text never shows the
    value, and `T` does not need to implement `Debug`.
  - The `blob` module docs cover the supported types and schema changes.
    The docs also say what the ciphertext's length reveals: the encoded
    length plus a constant, because nothing is padded. Architecture
    decision record ADR-0011 records the decision.

- **A decrypted `OpaqueBlob<T>` is wiped when it is dropped.** The blob
  stores its value in a `Zeroizing<T>`. `into_inner` returns that
  `Zeroizing<T>`, so the value is still wiped on drop after it leaves the
  blob. `Zeroizing<T>` derefs to `T`. A decrypted scalar is still an
  ordinary owned value, and nothing wipes it on drop.

- **A blob refused part-way through reading wipes the fields it read**
  (#1676). A valid blob of another shape can be refused after some of its
  fields are read, for example when a later field is missing or has another
  type. serde holds those fields until the whole `T` is built, so
  decrypting reads the blob in place
  into a `T::default()` held in a `Zeroizing<T>`, through serde's
  `Deserialize::deserialize_in_place`, and a refusal wipes that value. This
  covers the fields of most derived structs, the fields of a struct nested
  in one, and the elements of a `Vec` stored before the refusal.
  - So decrypting an `OpaqueBlob<T>` needs `T: Default`. Add
    `#[derive(Default)]` to the type.
  - stack-encrypt turns on serde_derive's `deserialize_in_place` feature.
    Cargo shares a crate's features across a build, so every
    `#[derive(Deserialize)]` in a build with stack-encrypt also writes
    `deserialize_in_place`. `deserialize` does not change.
  - A field serde skips when reading (`#[serde(skip)]` or
    `#[serde(skip_deserializing)]`) keeps the value `T::default()` gives
    it. A `#[serde(default = "...")]` on that field or on its struct is not
    used, so make `T::default()` give the value the field should have.
  - serde still builds some values whole, and a refusal inside one of them
    still drops what it built unwiped (#1754): an element of a sequence, a
    map, an `Option`, a `Box`, an enum, a field read with
    `deserialize_with`, and a struct the derive writes no in-place read
    for. That is a struct marked `#[serde(transparent)]`, `from` or
    `try_from`, one with a `#[serde(flatten)]` field, and one whose every
    field uses `deserialize_with`; when `T` is such a struct, a refusal
    wipes nothing `T` read. A part that wipes itself on drop, such as a
    `Zeroizing<String>`, closes that gap for that part.
  - serde reserves room for at most 1 MiB of a sequence's elements before
    reading them. A longer sequence regrows its buffer as it is read and
    frees each old buffer unwiped, as it did before this change.

- **Encrypting an `OpaqueBlob` wipes the value in every case.** The value is
  wiped before `encrypt` returns the pending request, both on success and
  when the value cannot be encoded. A failed encoding requests no key. A
  context that is too long for a key request is refused before the value
  is encoded, as it is for a scalar. The encoded bytes are held in a `Buffer`
  that wipes itself. On decrypt, the opened bytes are held in a `Protected`
  buffer while they are read.

- **`Error::Blob(BlobError)` reports why a blob was refused.** It has one
  variant and one error code for each kind of refusal:
  - `blob_unwritable`: the value cannot be encoded. This error happens
    before any key is requested.
  - `blob_not_a_blob`: the decrypted bytes are not a storage blob.
  - `blob_unsupported_version`: the blob is a later version of the storage
    profile. Upgrade stack-encrypt to read it.
  - `blob_malformed`: the blob breaks a rule of its version.
  - `blob_mismatch`: the blob is valid. It is not a value of the type you
    asked for.

  The last four happen only after the ciphertext was authenticated, so
  they mean the data was written as something else, not tampered with.
  Other refusals are reported as before:
  - Tampering is `Aead`.
  - A wrong context is `Kms`, because ZeroKMS refuses to return the key.
    A key source that ignores contexts, such as `FakeDataKeySource`,
    reports `Aead` instead.
  - A blob decrypted as a scalar other than `Vec<u8>`, or such a scalar
    decrypted as a blob, is `OpenedType`.
  - A blob is sealed as a plain bytes leaf. So a blob decrypted as a
    `Vec<u8>` returns the encoded blob. A `Vec<u8>` decrypted as a blob
    reaches the blob reader. The reader returns a `Blob` error unless the
    bytes are a blob.

  No error names a text value or a map key. A mismatch's payload names the
  declared field. `blob_unsupported_version` includes the blob's version
  byte, and a mismatch can include the length of a sequence.

- **`Ciphertext` converts to and from `SealedValue`.** The bytes are the
  same. A `CipherText::Single` leaf from `encrypt_tree` decrypts through the
  owned API, and an owned `Ciphertext` can give its leaf to the structural
  API.

- **A match index can search words too short for its n-grams:
  `MatchOptions::short_words`** (#1309). Off by default. With it on, every
  word of the normalized, case-folded text that is at least 2 characters
  long and shorter than the n-gram length (two-letter words under the
  default 3-grams) is one more token, the word itself, beside the n-grams of
  the whole text. So the surname "Ng" stores one token rather than the empty
  filter. A query asks for its short words only when its whole text is
  shorter than one n-gram: the query "Ng" finds rows holding the word "Ng"
  or "Mike Ng", but not "Nguyen". A query with an n-gram asks for its
  n-grams alone, as it does with the option off, so "Mike Ng" finds "Mike
  Nguyen" and "san fr" finds "San Francisco". Every query path uses this one
  rule, so a query's filter and its `verify` agree. A word is a run of
  characters between the separators `Tokenizer::Standard` splits on (space,
  comma, semicolon, colon, exclamation mark). The word token is PRF'd under
  its own domain (`stack-encrypt/sem/match/word/v1`), so it never sets the
  bits of an n-gram of the same characters. The option is part of the
  index's identity, as `k` is, is written as `"short_words": true` in a data
  plan's `{"match": {...}}` (and only when on, so other plans serialize as
  before), and is refused beside the standard tokenizer or an n-gram length
  under 3 (`TermError::InvalidOptions`). What it reveals: one more token per
  short word, under the same PRF, in the same filter, by the same
  containment rule, so no new class of leakage; the token is specific to the
  word, so clustering tokens across rows can tell "Ng" from "Nguyen", where
  before only their shared boundary trigram `" ng"` was visible. A query
  shorter than one n-gram shows the word tokens it asks for, and a query
  with an n-gram sends no word token. `MatchOptions` gains the public field,
  so a struct literal naming every field names it too. The `sem` module docs
  carry the match index's leakage in full.

- **A document field's queries and reads through a data plan** (#1350,
  #1352). A field naming `JsonSearch` answers `contains`,
  `contained_by`, `eq_at`, `selector`, `subtree`, `children` and
  `child_count`, and, when it orders a path, `lt_at`, `lte_at`, `gt_at`,
  `gte_at` and `between_at`, each taking an object of named inputs
  (`{"json"}`, `{"path", "json"}`, `{"path", "low", "high"}`,
  `{"path"}`, `{"path", "wildcard_bound"}`; JSON values as JSON text).
  `query_term` derives the typed chain's operands, bit for bit: the
  containment needle and the leaf ordering operand as EQL JSON (bound as
  `eql_v4.query_json` and `eql_v4.query_json_leaf`), the
  selector as `text` and a read's tokens as `text[]`. A position in a
  path is refused where the operand is a selector (`json_path_position`),
  a wildcard where the operator names one node (`json_path_wildcard`).
  `json_open` opens the rows a read returned against the request that
  prepared it: the engine derives the selector or the read key again from
  the request, the field's options and the keyset, checks every row with
  the index's own checks, and opens each database row's group on its own,
  in one key request. `check_json_open` is its cipher-free check. A plan
  whose context comes from a field of each record (`context_field`) is
  refused by both (`query_context_field`), as it is by `query_term`: a read
  through the data plan names no record to take a context from.

- **A JSON document through a data plan** (#1349). A plan field may declare
  the new `json` value kind and name a target that stores a document,
  `JsonSearch`, with the JSON index's options: `"target": {"name":
  "JsonSearch", "options": {"sealed_root": true, "ordered": ["$.age"]}}`, or
  the bare name for the defaults. The plan resolves the options once when it
  is built (`FieldPlan::target_options`, `TargetOptions::Json`), so writes,
  queries and reads of the field run under one definition, and refuses
  options on a target that takes none (`Reason::TargetOptions`), a `json`
  field with no target (`Reason::JsonNeedsTarget`) and a sealed null on one.
  The document crosses as UTF-8 JSON text in a text or bytes leaf and opens
  back to its text in a bytes leaf (`dynamic::read_json`,
  `dynamic::json_frame`). `json::parse_text` is the one parser, the engine's
  own (held to serde_json's by a differential property test and the
  `fuzz:json-text` target), so no heap block it frees holds the document's
  strings or an array's buffer (a number or boolean in an object of twelve
  or more members can stay in a map node it frees; those are wiped
  best-effort): it refuses an object that names a member twice and an
  integer literal outside `i64::MIN ..= u64::MAX` (which serde_json would
  read as the nearest `f64`), as well as text that is not JSON, each with a
  code (`JsonTextError::code`) and, for a syntax error or a repeated key, a
  line and column, never a byte of the text. `json::to_text` sizes its
  buffer before it writes. `check_source` reads a document by these rules
  too, so a malformed one is refused before any key, as `encrypt` refuses
  it. A present `"options": null` is refused (`Reason::InvalidTarget`), not
  read as the defaults. `TargetError::Json` carries the code when a resolver
  refuses a document. `json::wipe_value` wipes a parsed document in place.
  `ValueKind::holds` says whether a value of one kind is a value of a
  declared one (`json` holds text and bytes).

- **A JSON index, `target::Json`**
  (`docs/plans/2026-10-17-json-tree-index.md`, ADR-0009). An
  `Index<serde_json::Value>` whose stored form, `json::JsonDocument`, is one
  entry per node under one data key per document: a path selector, the
  node's own ciphertext, a self tag and a parent tag by which the server
  finds the node a client-derived token names and walks beneath it, every
  token derivable from its node's path alone, a stored containment
  projection that agrees with `jsonb @>` across array elements, and, at the
  paths `JsonOptions::ordered` names, an ordering term on number and string
  leaves. It is what EQL v4's `json_tree` family stores.
  `target::json_document` seals one, a field reference queries it (see
  "Typed JSON queries from a field reference"), and
  `KeysetCipher::json_selector` and `json_subtree_key` derive the extraction
  keys. What the server returns (`JsonNode` rows) opens only through what
  the client derived for the read, which checks that the rows are the ones
  it asked for: an entry's ciphertext is bound to its own selector and
  position, so any entry of the row would otherwise open.
  `JsonSelector::open(node)` builds a `JsonExtracted`, which refuses an
  entry that does not carry the selector (another path's, or the sealed root
  in place of a node) before any key is retrieved;
  `JsonSubtreeKey::open(rows)` builds a `JsonSubtree`, which refuses a row
  that is not where the read's rows must be: a node a token names without
  the path's selector or last step (its key, its position, or the root), a
  row without the selector of its parent's path and its own label (the key
  holds the keyset's index-key PRF and the column's context to derive it), a
  row that does not follow the one before it in the document or whose parent
  is not among the rows, a row whose self tag is not the one the client
  recomputes (unauthenticated, so a consistency check), an entry returned
  twice, and rows of two documents. Each refusal is the new
  `Error::JsonWrongEntry`. Not checked, by design: which row of the column
  an entry comes from (ADR 0010), which element a node at a selector sits
  under, and whether the database withheld rows. `JsonOptions::sealed_root`,
  on by default, makes the root entry the whole document and chains the
  top-level fields from nothing, so the root's token finds the root entry
  and nothing beneath it. A document is at most 127 levels deep. New
  `TermError` variants: `JsonPath`, `JsonTooDeep`, `JsonTooWide`,
  `JsonWildcardTooWide`, `JsonLeafNotOrdered`, `JsonPathNotOrdered`,
  `JsonOrderingAtPosition` and `JsonValueNotScalar`. `JsonTooWide` also
  refuses a subtree key for a path naming an array position, or a wildcard
  bound, past 2^31 - 1, PostgreSQL's `integer`: no stored document has an
  element there. `JsonOptions::ordering([..])` names the ordered paths,
  `JsonPath::covers` is the rule that matches them, and a path naming an
  array position is refused there and in an ordering query, since the
  comparison extracts by selector and reads a position as the wildcard. A
  data plan reads and writes the index (`"json"`, or `{"json":
  {"sealed_root": bool, "ordered": [path, …]}}`) and refuses to run it with
  `Reason::JsonIndexPending`. `JsonPath` implements `Serialize` and
  `Deserialize` as its text, read back through `JsonPath::parse`. A subtree
  key (`KeysetCipher::json_subtree_key`, or `json_subtree_key_with_bound`)
  is one token per concrete path its path names, in document order: exactly
  one for a path with no wildcard, `$` included, and for each wildcard level
  the positions below its bound (64 by default,
  `JsonSubtreeKey::DEFAULT_BOUND`) and a probe at the bound
  (`JsonSubtreeKey::tokens()`, `probes()`, `bound()`), which
  `json_tree_subtree(doc, tokens, budget)` takes. A read whose probe finds
  an element, an array longer than the bound, fails with the new
  `Error::JsonWildcardTruncated { bound }` rather than return part of the
  answer, and a read that would send more than 8,192 tokens is refused as
  `JsonWildcardTooWide`. The rows open as a `Value` (the node at the path,
  `{}`, `[]` and scalars included), an `Option<Value>` (`None` where the row
  has no node there) or a `Vec<Value>` (one value per concrete path
  reached). A read past its budget returns the sealed root in place of the
  rows; the key carries the path it was derived from
  (`JsonSubtreeKey::path`) and builds the rows' wrapper, `key.open(rows) ->
  JsonSubtree`, the wrapper's only constructor, and evaluates its concrete
  paths and probes over the whole document, so the rows open to the same
  answer either way, the truncation included, over `JsonPath::select`, which
  evaluates a path over a value. On the wire every field the SQL reads (`s`,
  the pairs of `q`, `x`, `p`, `op`, `h` and the tokens) is padded standard
  base64, and the ciphertext `c` is RFC 1924 base85 (`base85-simd`). The
  document's plaintext is held under `Protected` throughout, as the scalar
  paths hold theirs: each node's plaintext is encoded straight from the
  caller's value into a `Protected<Vec<u8>>` for the cipher, and what an
  entry opens to (a key, a scalar, a sealed root's document) stays wrapped
  until it is handed to the caller. The sealed-root fallback moves the nodes
  at the read's paths out of the whole document rather than copying them, so
  their plaintext exists once, and the rest of the document is wiped.
  - Every entry's ciphertext commits to its children's ciphertexts (the
    cascade), so a container's entry does not open on its own: `->` on a
    container with members is `Error::JsonNotALeaf`. The client cannot
    tell a container from an altered entry before the open, so the error
    names both causes and claims neither, and the Go guest maps it to
    `STATUS_ENCODING`. Read a container with a subtree read
    (`KeysetCipher::json_subtree_key`). Decrypting a JSON document whose
    root is open loads the keyset it was sealed under, beside its data
    key. A load that fails is `Error::KeysetLoad` on those documents
    alone.

- **The JSON path grammar is its own crate, `stack-encrypt-jsonpath`**
  (#1687). So the derive parses a field's declared paths at compile time,
  with the engine's own grammar. `stack_encrypt::json` re-exports
  `JsonPath`, `Segment`, and `JsonPathError`. `JsonPathError` keeps its
  code, help, and payload. The encodings of a path's selector and tokens
  stay in this crate.

- **The order terms are serde types.** `OreTerm`, `OpeTerm` and
  `OreBlockTerm` serialize as the lowercase hex of their bytes in a
  human-readable format such as JSON, and as the raw bytes in a binary one,
  through `serdect`, whose hex is constant-time. Deserializing decodes
  through `from_bytes`, so it refuses what `from_bytes` refuses, and no
  error carries a byte of the term. EQL v4's bindings store them this way.

- **The vitaminc a binding speaks through is re-exported.** `dynamic::frame`
  is `recipher-frame` (the transport frame and ciphertext codec, with its
  `serde` module), `dynamic::plaintext` is vitaminc-aead's value model,
  for implementing `Encrypt` on a binding's own values, and the crate root
  adds `DecodeError`, `Protected` and `Controlled`. A binding that takes
  these from stack-encrypt cannot resolve a second vitaminc, which would
  fail only at an `OwnedFrame: Decrypt` bound. The Go guest now takes
  vitaminc only this way.

- **A data plan field says how it stores a null** (`dynamic` feature,
  #1298). A field spec takes `"null": "sealed"` or `"null": "sql"`
  (`dynamic::NullMode`, `FieldPlan::with_null`). `"sealed"` seals a null
  like a value, under the field's label, as vitaminc's typed null of
  the field's type, as long as a present value, so the stored record does
  not show which rows are absent; it opens as a null. Beside an equality
  index it stores a null's equality term, the one every null of the field
  shares, so the absent rows are one equality group, as any repeated value
  is, and an `eq` query whose input is a null finds them (`query_term`,
  `record::query`). It needs a declared type of fixed width (a bool's plain
  null is already as long as its value) and no index but equality, on the
  field or on the EQL type it names, since a null has no other term:
  refused otherwise with `Reason::SealedNullType` or
  `Reason::SealedNullIndex`. A null query of any other field or operator is
  `Reason::NullQuery`. `"sql"`
  stores nothing for a null, or for a row with no entry for the field: the
  stored record has no entry, so a host writes SQL `NULL`, and a stored
  record with no entry for the field opens it as a null. A batch's rows are
  run by one lowered plan per set of fields they leave out, and every
  group's requests go in the one ZeroKMS call. A passthrough takes no
  `"null"` (`Reason::NullPassthrough`), and an unknown mode is
  `Reason::UnknownNull`. A field with no `"null"` is unchanged: every row
  has it, and a typed field refuses a null.

- **A block ORE index, `OreBlock`** (ADR-0002 and ADR-0009, amended
  2026-10-19). It derives ore-rs 0.12's block ORE (`BlockOre`) under its own
  key domain, over the same order keys as the CLWW indexes: its 6-bit engine
  for targets of at most ten bytes (the integers from 16 to 64 bits and both
  floats) and its chained engine for text and the 128-bit integers, text
  padded to a power-of-two bucket of at least 16 bytes. As for ORE and OPE,
  a boolean and an 8-bit integer have no block ORE term. `sem::OreBlockTerm`
  is the term, the whole ciphertext; it carries a random nonce, so it
  compares by the scheme's comparator (`compare`, `PartialEq`,
  `PartialOrd`), never by its bytes, and `OreBlockTerm::from_bytes` checks a
  stored term's structure. The typed path reaches it with `OreBlockTerm` and
  `target::ore_block()`, and the dynamic path as the index `ore_block`. A
  query is the full ciphertext too: EQL v4's comparator reads the right half
  of the operand a btree index passes second. Text whose fold is longer than
  1023 bytes is refused with `TermError::OreBlockTooLong`, text whose fold
  ends in NUL with `TermError::OreBlockTrailingNul`, before any key is
  touched on the query path; `TermError::OreBlock` carries a scheme failure
  and `TermBytesError::MalformedOreBlockCiphertext` a malformed stored term.

- **Every integer width, 128-bit integers, dates, timestamps and decimals as
  dynamic values** (`dynamic` feature; #1144, ADR-0002). They are vitaminc
  leaves in a frame: `ValueKind` has `Int8`, `Int16`, `Int128`, `UInt8`,
  `UInt16`, `UInt128`, `Decimal`, `Date` and `Timestamp` (named `int8`,
  `int16`, `int128`, `uint8`, `uint16`, `uint128`, `decimal`, `date`,
  `timestamp` in a plan's `type`), and the value model keeps each integer at
  its own width (0.2.0's value model had no 8- or 16-bit integer). A
  timestamp is held at nanosecond precision. Equality applies to all of
  them, through vitaminc-normalize: one term per integer value at every
  width, decimals at any scale, timestamps to the microsecond. ORE and OPE
  apply to every integer width from 16 bits up, each passed to clww-ore as
  its own type; an 8-bit integer has no order term. A decimal, a date and a
  timestamp take an order index too (see "Dates, timestamps, and decimals:
  the `value` module"). `dynamic::not_admitted` says why a kind does not
  admit an index. `dynamic::read` converts between the new kinds where a
  value fits (an integer into any width that holds it, a whole integer into
  a decimal at scale 0). `tests/value_kinds.rs` and its fixture hold the
  record path, the data query path and the typed path to the same bytes, and
  the Go SDK reads the fixture too.

- **A target sealed under a context of its own can be queried through its
  field** (#1238). `op::LabelledTarget` says that a target type's stored
  terms were derived under the context that the field's label names.
  - A field reference, or a data plan field that names the type, answers
    the operators of the type's `op::Answers` impls. It does so only when
    the type also implements `op::LabelledTarget`.
  - A query derives through the index alone, and never runs the target's
    own encryption. So the target need not accept the label as its
    context. For example, an EQL type is sealed under a column
    identifier. It is queried under the label of the same two names.
  - A type sealed under a context that no label names must not implement
    the trait.
  - `op::Supports::check_label` lets an index refuse a context it cannot
    record. It runs when the query is awaited, before any keyset is
    resolved or term derived. By default it returns `Ok`.

- **A binding queries by operator** (`dynamic` feature; ADR-0009, ADR-0007
  amended 2026-10-16). `dynamic::query_term(keyset, &plan, field, op, input,
  &resolver)` derives the query term for a field of a data plan, an operator
  (`dynamic::Op`: for a scalar field `eq`, `lt`, `lte`, `gt`, `gte`,
  `between` or `matches`; a document field's operators are below) and its
  input, reading the input as the field's declared type first. The index
  that answers is the one `Op::answered_by` picks over the field's indexes,
  and the term is the bytes a field reference derives for the same query. A
  field that names an EQL type answers through the type's query twin. An
  operator the field does not answer is refused as a mistyped value is,
  `dynamic::Error::Source` naming the field with
  `Reason::OperatorNotAnswered`; `check_query` refuses the same without a
  cipher. `dynamic::verify` checks a page of decrypted values against a
  probabilistic query and `dynamic::target_limit` sizes its fetch from the
  term's bytes and `Stats` (`Stats::from_frame` reads their wire form), by
  the code the typed `MatchQuery` runs, with the field's own match options;
  neither uses a key. The catalog entry of an EQL type (a serialized
  `TargetDescriptor`) lists the operators the engine answers for it, each
  with its fidelity (`dynamic::Fidelity`), arity and index
  (`TargetDescriptor::operators`).

- **An EQL type with a match index answers `matches` through its twin.**
  `TargetDescriptor::with_match_options` gives the engine the options a
  type's match index is built under (`TargetDescriptor::match_options`, not
  on the wire), and such a type answers `matches` (probabilistic) as well as
  its exact operators: `query_term` derives the type's query twin, and
  `verify` and `target_limit` run under the type's options, the latter
  reading the twin's `bf`. A type with a match index and no options still
  answers no probabilistic operator. The Go guest gives `TextMatch` EQL's
  match options, so it answers `matches` through `TextMatchQuery`.

- **A binding asks which operators a field answers.**
  `dynamic::field_operators(&plan, field, &resolver)` lists the operators a
  field of a data plan answers, each with the index that answers it: what
  `query_term` derives a term for on that field and nothing else, for a
  field declared with indexes as for one that names an EQL type.
  `dynamic::OperatorEntry` is one entry in the catalog's wire form.
  A generator asks this before the program runs, so it writes one query
  method per operator and holds no copy of the table.

- **A match query has its own type, `sem::MatchQuery`.** It is the filter over
  the query's value; test a stored filter against it with
  `MatchTerms::matches(&query)`. A field reference's `matches` derives it, and
  only this crate can make one.

- **`verify` drops a match query's false positives after decrypt.** A
  `MatchQuery` is `op::Probabilistic`: `query.verify(&value)` is `true` when
  every token of the query's value, cut by the index's own tokenizer and
  case folding, is a token of the decrypted value. Filter decrypted rows
  with it. The query keeps its value's tokens to do this; they are zeroized
  on drop and never shown by `Debug`, and the tokenizer now zeroizes its own
  copies of the text. An exact term has no `verify`, and none of this
  crate's indexes can answer `op::Matches` but with a probabilistic term
  (`op::TermFor`).

- **The ordering operators, and `Between` as one term.** `op::Lt`, `Lte`,
  `Gt` and `Gte` take one value and `op::Between` a pair of bounds,
  inclusive at both ends: `EncryptedUser::AGE.between(18, 65)` on a field
  reference. They are answered over every `Orderable` type by the order
  index the field declares (ORE, OPE or block ORE); an ordering on bytes
  does not compile. A comparison's query term is the index's own term
  for the value (`OreTerm`, `OpeTerm`); a range's is one `sem::RangeQuery`
  carrying both bounds' terms, read with `lo()` and `hi()`, so no statement
  can pair the low bound of one query with the high bound of another. A
  range whose low bound is above its high bound is not refused: as SQL's
  `BETWEEN`, it matches nothing.
  What a query takes is the operator's `op::Arity` (`op::One` or
  `op::Pair`), and `op::Input` relates the value given to the plaintext the
  plan is checked against (ADR-0009, decision 7).

- **`target_limit` says how many rows a match query should fetch.**
  `query.target_limit(want, &stats)` is `want` plus the false positives
  expected at the confidence `stats` names (99% by default), as an
  `op::Limit`. `op::Stats::declared(rows)` uses the new
  `MatchConfig::expected_tokens()` prior; `op::Stats::measured(rows,
  histogram)` uses a histogram of the stored filters' set-bit counts. With
  neither, the limit is `Limit::Unbounded`, and the caller pages with a
  cursor. A `want` of 0 is `Limit::Rows(0)`. A limit, and `fetch_or`'s
  page, never exceeds `op::MAX_ROWS` (`i64::MAX`), the largest SQL `LIMIT`.
  `rows` counts the non-NULL rows; a table never analysed has an unknown
  count, not 0, and gets no `Stats` (the docs give the catalog read). The
  bound assumes a non-matching row shares no token with
  the query, so on natural text its confidence is nominal; `verify` still
  decides every row.

- **Errors now expose stable codes, help text, and structured details.**
  All error types implement `miette::Diagnostic` with codes such as
  `stack_encrypt::foreign_keyset`. Help text explains how to resolve
  errors callers can fix. `ErrorPayload::payload()` provides details such
  as both keyset IDs for a wrong-keyset error or the field rejected by a
  plan. `ErrorPayload` is re-exported from `stack-kms`. Codes
  identify errors across language boundaries; Rust callers can continue
  matching enum variants.
  The payload policy excludes plaintext, key material, tokens,
  ciphertext, search-index bytes, and raw context values.

- **Data-driven input errors identify the field and the reason.**
  `dynamic::Reason` provides fixed reasons such as `MissingContext`,
  `DuplicateOutput`, and `FieldMissing`, with stable `snake_case` names
  through `as_str()`. Use `dynamic::Error::field()` and `reason()` to
  inspect these details, or `in_field()` to attach a field name.

- **A data plan field may name an EQL type as its target.** Beside the
  output form, `dynamic::record::plan_with` reads `{"context": [...],
  "target": "TextEq", "type"?: ...}` — the two forms are exclusive — and
  resolves the name through a `dynamic::TargetResolver` the host installs:
  the EQL types a build holds (`targets()`, each a `Serialize`
  `TargetDescriptor` for a guest's `se_targets` export) and how
  to run one. `encrypt_with` zips the type's own `Pending` into the record's,
  so a record with target fields is still one ZeroKMS request, and stores
  the EQL value's JSON bytes under the field's `"eql"` key
  (`record::EQL_KEY`); `decrypt_with` opens it back through the resolver,
  confined to the scope's keyset like every other leaf; `record::query`
  derives a target field's query value. A name the resolver does not know
  or cannot produce and a `"type"` other than the type's plaintext kind are
  refused when the plan is built
  (`Error::Target`, `TargetError`), so a guest's `se_plan_check` reports
  them. `dynamic::NoTargets` is the resolver of a build without EQL types
  and refuses every name; the bare `plan`, `encrypt` and `decrypt` run
  under it. `FieldPlan::with_target`, `FieldPlan::target()`,
  `Plan::new_with`.
  - The resolver receives the field's scopes and bindings: `encrypt` and
    `decrypt` take `parts: &DeclaredContext` after the label, and `query`
    takes `scopes: &DeclaredContext`. A resolver runs the type under the
    label, then those parts (`parts.clone().under(label)`). The EQL value
    stores the label's column alone, so whoever reads it supplies the
    scopes and the bindings again.
  - `encrypt` takes the field's target options, and `query` takes the
    `&IndexSpec` that answers the operator. A type whose query carries
    every term may ignore it. One whose terms are optional derives that
    index's term alone.

- **A data plan can take its context from a field of the record**, as the
  derive's `#[stash(context_field)]` does: a plan-level `"context_field":
  "<name>"` key beside the field specs (`dynamic::record::plan`,
  `Plan::with_context_field`). The named field's value in each record (a
  label such as `"tenants/acme"`) is the context every other field is sealed
  under, and the field is carried as a passthrough of type `"string"`, so
  the record stores its own context. Under a context field each field's
  `"context"` is its identity alone, a one-segment label, extended as
  before; without the key the two-segment and shared-prefix rules hold and
  every existing plan seals the same bytes. `record::decrypt` and
  `record::check_record` take the context the caller expects (an
  `Option<Label>`) and refuse a record whose stored context differs with
  `Error::ContextMismatch` before any key is requested. `Plan::label` is an
  `Option<&Label>` (`None` under a context field) and `Plan::context_field`
  names the field. `LabelError` gains `NotText` for a context read from a
  value that is not a string.

- `KeysetCipher::run`: run a description held in a variable over a value,
  under a context, without an `EncryptTarget` declaration.

- `target::{SourceMode, WipeSource, ConsumeSource, Borrowed, Owned}`. In
  `Owned` mode a description is handed the plaintext by value, so a single
  operation consumes it with no copy and a plaintext that is not `Clone` (a
  zeroizing FFI value) can be sealed or indexed. `Borrowed` is a
  `WipeSource` for every plaintext, and `Owned` for a plaintext that is
  `Zeroize`, so a value sealed or indexed in `Owned` mode must be `Zeroize`
  and is wiped. `ConsumeSource` is for `passthrough` alone. The traits are
  sealed.

- Indexes as types: `target::{Index, Indexes, Equality, Match, Ore, Ope}`,
  `indexed`, `Encrypted`, `Select` / `At`. A match index on an integer does
  not compile, and an index set is one index or a tuple of two to five,
  never `()`. `Index::spec` lowers an index to its `IndexSpec`. An index
  derives its stored term with `Index::operation` and the term a query sends
  with `Index::query_operation`, and a set derives them with
  `Indexes::operations` and `query_operations`. Neither query method has a
  default: an index that wraps a match index must forward the query form, or
  its queries would send the stored value's tokens and miss rows.

- `target::passthrough`: a field carried unsealed and unauthenticated.

- `KeysetCipher::run_decryption` and `StackCipher::run_decryption`: run a
  `Decryption` held in a variable.

- A dynamic plan's match index can carry options, as
  `{"match": {"tokenizer", "downcase", "k", "m"}}`.

- A dynamic plan field may be carried through: `"outputs": ["passthrough"]`
  stores the value as it is under the `"passthrough"` key, unsealed and
  unauthenticated, and it comes back from `decrypt`.

- `IndexSpec` implements `Index<OwnedFrame>`, with `TermBytes` as its
  term, so an index named as data runs through `indexed()` like an index
  named as a type. `Vec<I>`
  implements
  `Indexes<S>` for any `I: Index<S>`: an index set sized at run time, whose
  terms are a `Vec`; an empty one is refused when it runs
  (`PlanError::EmptyIndexes`).

- **A dynamic plan field may declare its type**, as `"type": "<kind>"`.
  The names are those of `dynamic::ValueKind`. It is the `ValueKind` of
  `vitaminc-aead`, re-exported, and it has 22 kinds. `ParseValueKindError`
  is re-exported too.
  - A declared type refuses an index that it does not define
    (`dynamic::admits`). It refuses a value of another kind, on encrypt and
    on decrypt.
  - `dynamic::read` reads a query value as a kind. `FieldPlan::with_type`
    sets the declaration, and `field_type` reads it.
  - `ValueKind::of(ty, &value)` gives the kind of a scalar, and
    `ValueKind::zero()` gives a scalar of a kind.
    `ValueKind::sealed_null()` says how a null of the kind is sealed
    (`Option<SealedNull>`).
  - **A write converts a value to its field's type, as a query does.** A
    data plan's typed field now reads each value it seals by the rules
    `dynamic::read` reads a query's input by. A number of another width or
    kind converts when the conversion is exact: an `int64` 34, a `float64`
    34.0 or a JavaScript `bigint` 34n written to an `int32` field is stored
    as the `int32` 34. A conversion that would lose something stays refused
    with `field_type`: a fraction or an out-of-range number for an integer,
    a number a float type would round, a NaN to the other float type, a
    float to a decimal. Nothing converts between a number and a value that
    is not a number, to or from a date, a timestamp or a UUID, or from text.
    A container is taken as it is, and nothing in it converts. The value is
    sealed at the declared width, so stored bytes and terms are the ones
    the same value sent at that width gives. This covers `record::encrypt`,
    `encrypt_with`, `check_source`, `dynamic::Planned` and a target field's
    `record::query`. A binding no longer needs to know a field's type to
    write to it.
  - **`undefined` on a typed field is refused with a reason of its own.**
    JavaScript's `undefined` written to a field that declares a type is
    refused with the new `Reason::Undefined` (`"undefined"`). It is not
    stored as a null, even on a field with `"null": "sql"` or `"sealed"`:
    that would hide a property name spelt wrong. A query of `undefined` is
    refused the same way. In a field that declares no type, and inside a
    container, `undefined` is kept as it is.

- `PlanError`, carried in the new `Error::Plan`: every way a plan, or the
  value, record or query it runs with, is refused.

- **`target::TermSet`**: a term type, or a tuple of two or three terms,
  names the indexes that derive it. For example, `MatchTerms<O>` names
  `Match<O>`, options included.
  - `Encrypted<Terms>` and a derived `plaintext = T` record refuse a set
    that names one index twice, such as
    `Encrypted<(EqualityTerm, EqualityTerm)>`. The refusal is
    `PlanError::DuplicateIndex`.
  - They also refuse two indexes that answer one operator, such as
    `Encrypted<(OreTerm<u32>, OpeTerm<u32>)>`. The refusal is
    `PlanError::IndexOverlap`.
  - Both refusals come when the value is encrypted, before any key is
    requested.
  - A tuple of four or five terms always holds two that answer one
    operator. So it is not a `TermSet`, and a field of one does not
    compile. A tuple of four or five indexes passed to `indexed` runs.

- `stack-encrypt-derive`: `#[stash(identity = "..")]` on a field of a
  `struct = ..` derive keys it under that segment in place of the plaintext
  field's name.

- **`eql_simulator`: what the database does to read a JSON document**
  (#1755). The module `stack_encrypt::eql_simulator` has Rust copies of
  what the database (EQL) does when your app reads part of a document.
  Production code does not call them, because the database does that
  work. The module is behind the `eql-simulator` feature. The feature is off
  by default. Use it in tests and examples that run without PostgreSQL.

  | Function | What it copies |
  |---|---|
  | `eql_simulator::json_tree_children(&doc, token)` | `eql_v4.json_tree_children` |
  | `eql_simulator::json_tree_subtree(&doc, tokens)` | `eql_v4.json_tree_subtree(doc, tokens, 0)` |
  | `eql_simulator::find_by_token(&doc, token)` | How EQL finds the entry a token names |
  | `eql_simulator::entry_row(&doc, slot)` | The row EQL returns for one entry |

  Turn the feature on in your dev-dependencies:
  `stack-encrypt = { version = "0.3", features = ["eql-simulator"] }`.

### Changed

- **In a `wasm32` build, a data plan's batch of records is built a chunk
  at a time when it settles** (#1768). `dynamic::record::encrypt_with` and
  `decrypt_with`, given a batch, build its rows 64 data keys' worth at a
  time, with a yield to the async runtime between two chunks, as a column
  yields while it is fulfilled. So a host that cannot preempt a running
  guest call gets control back while a large batch is built. A native
  build still builds every row before it returns the pending. Fields with
  an EQL type are not built in chunks: every row's EQL fields are still
  run through the resolver before the first chunk. A call that succeeds
  returns the same output. Two things a caller can see change:
  - In a `wasm32` build, `Pending::context()` on such a batch lists no
    contexts, and does not say that the batch will fail, until it settles.
    A native build's batch lists its exact contexts, as before.
  - A decrypt of a batch with more than one row refused before any key is
    requested reports the first of those rows in the order they are
    opened: row order, with the rows that leave out the same fields taken
    together, in the order the first of them appears. This is so in a
    native build too. In a `wasm32` build
    the error comes after the yields of the chunks before that row, still
    with no key requested.

- **`recipher-frame` is always built**, with its `serde` feature. The
  `dynamic` feature adds no dependency of its own. It turns on the `jiff`
  and `rust_decimal` features. Those are on by default. In 0.2.0 it added
  `vitaminc-aead-value`.

- The rustdoc of `stack-encrypt` and `stack-encrypt-derive` states each
  rule itself. It no longer names design records or plans, since those are
  not published with the crates.

- **serde_json is built with `float_roundtrip`** (#1364). A JSON index
  document stores a number leaf as its shortest round-trip text. The
  number is parsed back when its entry or the sealed root opens. serde_json's
  default parser can return an `f64` one unit in the last place away from
  the one that the text names. The `float_roundtrip` parser returns the
  nearest `f64`. The cost is slower float parsing and a little more code.
  Cargo unifies features. So every serde_json parse in a program that
  links this crate uses that parser, the program's own parses included.

### Fixed

- **`Pending::zip` and `Pending::all` wipe the plaintext they recovered
  before a later failure** (#1666). When one decrypt in a batch failed
  after its key arrived, for example with the wrong context or another
  type, the plaintext the batch had already recovered was dropped without
  being wiped. A `String` from `String::decrypt_from` was one such value.
  - Every `DecryptFrom` call now marks the `Pending` it returns as
    plaintext that can be wiped. `zip` wipes a marked left side when the
    right side fails. `all` wipes each marked item recovered before the
    item that failed. A pair or a collection of marked values is itself
    marked, so a batch nested in another batch is wiped too.
  - A `Pending` from `Pending::ready`, `Pending::request` or `map` is not
    marked. Its output is dropped as before.
  - `Decryption::zip` and `Decryption::all` wipe in the same way:
    `target::open` and every target's own opening mark the leaf they
    return. So a hand-written `DecryptSource` that joins its leaves with
    them wipes the earlier leaves when a later leaf fails. A description
    from `Decryption::ready` or `Decryption::map` is not marked.

- **A match index no longer frees a copy of its text unwiped** (#1468).
  The index folds its text to lower case. Some text is longer when it is
  folded, such as text with `İ` in it. That text was folded in a buffer
  that grew. The old buffer was freed with the text still in it. The
  tokens are the same as before.

## [0.2.0] - 2026-10-04

### Breaking

- **A column has one encryption context, and its ZeroKMS descriptor renders
  `users/email`.** `Descriptor::SEPARATOR` is `/` (was `|`); a text part that
  contains `/` is escaped with URL-safe base64 (the standard alphabet contains
  `/`). A data key minted through 0.1.0 was bound to the old rendering of the
  same context and cannot be retrieved under this one. 0.1.0 had one known
  consumer, aware of this; see ADR-0006.
- `#[derive(EncryptFrom)]` with `struct = User, scope = "users"` binds each
  field under the pair `("users", "<field>")`, the same context EQL's
  `Identifier` is. A `#[stash(context = "…")]` literal on a field stays one
  text part, exactly as written.
- `Encryption::under` / `extend` and the context types accept any
  `NonEmpty<impl IntoContext>` as the own context, not only a static string.

### Added

- `Describe` and `Description`: a value whose parts are the descriptor of
  the data it keys. `to_context` is what the type's `IntoContext` returns, so
  the AAD and the ZeroKMS descriptor are one tree seen two ways. EQL's
  `Identifier` (table, column) implements it in `eql-bindings`.
- `Label` and `LabelError`: a path of plain segments written and read as
  `users/email`, for direct consumers. One segment is the same context as the
  bare literal; two are the pair a `struct = ..` derive binds.

## [0.1.0] - 2026-10-04

The first crates.io release. Everything below was in it; the heading was
added after the fact — this section said "Unreleased" when 0.1.0 shipped.

### Breaking

- **Sealed leaves gained a version byte, and the leaf AAD that binds it.**
  Leaves sealed before this change used an unlabelled `PAE(aad, tag)` leaf
  AAD with no version byte; the derivation is now
  `PAE("stack-encrypt/leaf", version, derived_aad, tag)`. Leaves sealed under
  the old derivation cannot be opened by this build — however they were
  persisted (`serde`, `into_parts`, or raw bytes) they fail AEAD verification
  with a plain authentication error, indistinguishable from tampering,
  because the old form carries no version byte to raise
  `LeafBytesError::UnknownVersion` against. Acceptable only because the crate
  is `publish = false` and only dev-persisted data exists; from
  `SealedValue::FORMAT_VERSION` onwards a format move is signalled by the
  version byte instead.

### Added

- `SealedValue::to_bytes` / `from_bytes` / `TryFrom<&[u8]>`: the canonical,
  frozen v1 leaf encoding
  (`version ‖ iv ‖ u16 tag_len ‖ tag ‖ local_ciphertext`), with
  `LeafBytesError` for structural decode failures.
- Frozen transport encodings for every index term (`EqualityTerm`,
  `MatchTerm`, `OreTerm`, `OpeTerm`) with `TermBytesError` for decode
  failures, plus golden vectors in `tests/frozen_bytes.rs`.

### Changed

- `TermError`, `TermBytesError` and `LeafBytesError` are `#[non_exhaustive]`,
  so the versioned decoders can gain variants without a source break.
