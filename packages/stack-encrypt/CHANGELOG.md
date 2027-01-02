# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **A JSON tree states its document, and has a typed output.**
  `json_tree().of::<T>()` states the document, as `ciphertext().of::<T>()`
  states a plaintext. `T` is a `serde_json::Value`, a `JsonPlaintext`, a
  value inside `AsJson`, or an `Option` of one. `JsonTree` has a parameter
  for it, `JsonTree<T>`, with the default `Unstated`. So `json_tree()` is
  a `JsonTree`, as before, and code that names `JsonTree` compiles as it
  is.
  - The output has no ciphertext of its own. Its one term is the stored
    tree, a `JsonDocument`. The output of
    `json_tree().of::<serde_json::Value>().path(label(segment!("profile")))`
    is `output::EncryptedTerms<HList![JsonDocument]>`. The labels of the
    declaration are its second parameter. A document that can be absent
    has the term `Option<JsonDocument>`, and keeps its path and its
    labels.
  - The typed route seals and opens a document under the contexts of the
    tree route, with the same key requests. So a document sealed by one
    route opens by the other. The typed route takes a path, a partition, a
    bind, labels, and `given` values as the tree route does. A stated
    document is a field of a record, an element of a sequence, and the one
    field of `only`. A visitor of a record reads the profile and the
    sealed fields together.
  - `decrypt_typed` opens the output into each type that `decrypt` opens
    a document into. The checks of a ciphertext come first: the labels,
    the path, and `expect`.
  - A declaration of `T` takes a `T` at the top of a call. A declaration
    of `Option<T>` takes a `T` or an `Option<T>`. A declaration of
    `Option<T>` decrypts only into an `Option`.
  - In a field or an element, a declaration of a `T` that is not an
    `Option` refuses an absent value before any key request. The reason
    is `Reason::FieldType`. `json_tree()` with no `of` stores no document
    for an absent value, as before.
  - A `json_tree()` with no `of` has no typed output. The compiler's
    message for `typed()` on it names `of`.
  - `JsonDocument` implements `Term`.

- **`output::EncryptedTerms`: one value that a declaration encrypted with
  no ciphertext of its own.** The type is
  `EncryptedTerms<TERMS, LABELS = HNil>`, an alias of the `Encrypted` of
  `recipher-aead` with `NoCiphertext` as its ciphertext. The output has
  its labelled path, its terms, and its labels. A `json_tree()` that
  states its document gives one, with the `JsonDocument` as its one term.
  `output::Encrypted<T, ..>` is the alias for a value with a sealed value.
  A caller names either type with no dependency on `recipher-aead`.

- **A query of a JSON tree has a typed output.**
  `json_tree().query::<Op>().encrypt(value, &keyset).typed()` gives an
  `EncryptedQuery` with the labelled path and the term. The output has no
  label.
  - `op::Contains`, `op::ContainedBy`, and `op::AtPath<op::Eq>` give
    `EncryptedQuery<HList![JsonQuery]>`.
  - `op::AtPath` of `op::Lt`, `op::Lte`, `op::Gt`, and `op::Gte` give
    `EncryptedQuery<HList![JsonLeafQuery]>`.
  - `op::AtPath<op::Between>` gives
    `EncryptedQuery<HList![RangeQuery<JsonLeafQuery>]>`: one range of the
    two leaf queries, low first.
  - Each term is the term that the tree route sends. The two routes share
    one derivation. `JsonQuery` and `JsonLeafQuery` implement `Term`.
  - The tree route of a query reads each label of the context into its
    output, and refuses a label whose value has no frame. The typed route
    writes no label, so it does not refuse one, as the typed query of an
    index does not.

- **One field of a stored record is encrypted, decrypted, or queried
  alone.** The derive of a stored record writes a field reference for
  each encrypted field, such as `EncryptedUser::EMAIL`. It is a constant
  with the name of the field in capitals. It has the visibility of the
  field. Its type is `output::stored::FieldReference<OnlyField<..>, Email>`:
  the declaration of the field alone, then the stored type of the field. A
  passthrough field has none. Part of #2028.
  - `keyset.encrypt_with(EncryptedUser::EMAIL, email)` encrypts the field
    alone, into the type that the `let` names: a stored struct, or an EQL
    type. `cipher.decrypt_with(EncryptedUser::EMAIL, stored)` opens it, on
    `StackCipher` and on `KeysetCipher`. The `KeysetCipher` call refuses a
    value of another keyset. `EncryptedUser::EMAIL.query::<op::Eq>()` is
    the query of the field. It has the path of the record and the
    partition of the record.
  - A field alone has the key context of the same field of the whole
    record. A value encrypted alone opens in the whole record, and a field
    of the whole record opens alone. An EQL type stores the table and the
    column of the field in `i`.
  - A field alone takes from the caller each value that its record reads
    from a field, such as the ID of `bind(UniqueId<u64> = field(id))`.
  - `encrypt_with` and `decrypt_with` take any declaration with a typed
    output, through the trait `encrypt::IntoDeclaration`. The
    declaration can encrypt, or decrypt, as for `encrypt` and `decrypt`:
    a ciphertext with no path does not compile.
    `encrypt_stored` and `decrypt_stored` are these calls, with the
    declaration that the stored struct states.
  - `RecordDeclaration::only(declaration)` declares a field alone
    by hand, as `encrypt::OnlyField`. The path of the field is the path
    that the declaration states. The field alone is the only field of its
    record: after `field(..)`, it does not compile. The record can read a
    partition or a bind from a field. The field alone then takes that value
    from the caller: `from_field::<K>(..)` becomes `given::<K>()` in its
    record. So one record value gives the whole record and each field
    alone. A labelled value has no field to compare it with in the field
    alone. So a decryption must expect it with `expect(..)`, and the tree
    route refuses a call without it before any key is requested.
  - A stored call that lacks a `given` value names the value and the
    method that gives it. An example is "the call lacks a partition of
    the type `TenantId<u64>`: give it with `.with_partition(..)`". The
    messages are on the new traits `context::PartitionToGive` and
    `context::BindToGive`. No type implements either.
  - `StoredDecryptCall` has a new first type parameter: the declaration
    that the call opens the value with.
  - The limits: `encrypt_with` does not check that the stored type states
    the declaration, so a stored struct encrypted under another path is
    refused by `decrypt_stored`. A field alone has no form for the dynamic
    interface.
- **A query encrypts into a query struct.** A query struct is the operand
  of a query, such as the value that SQL compares a column with. It stores
  the terms of the query, and may store its path. It has no sealed value
  and no label.
  - The new module `stack_encrypt::query` contains the query of a field
    and the traits of a query struct.
  - `keyset.encrypt_with(EncryptedUser::EMAIL.query::<op::Eq>(), email)`
    encrypts the query of a field into its query struct. The `let` names
    no type. The stored type of the field names the query struct, through
    the new marker trait `query::Satisfies<OP, OPERAND>`: the
    line `impl Satisfies<op::Eq, EmailQuery> for Email {}`.
  - `query::DeclaredQuery<FIELD, OP, PLAINTEXT>` gives the
    declaration of the query struct from the declaration of the field. A
    query struct states the plaintext of its query, with one impl for each
    plaintext. An email query takes a `String`. A range takes a pair, such
    as `(i32, i32)`. The value given to `encrypt_with` picks the impl. A
    borrow picks the impl of its owned type, so a `&str` picks `String`.
    A value of a plaintext that the query struct does not state does not
    compile.
  - `encrypt::IntoDeclaration` takes the stored type and the
    plaintext as parameters: `IntoDeclaration<STORED, PLAINTEXT>`. A
    declaration with a typed output and a field reference implement it for
    any stored type and plaintext. The query of a field implements it for
    the query struct of its stored type, and each plaintext that the
    struct states. `decrypt_with` takes a first argument whose output has a
    sealed value only.
  - `field_reference::QueryInput` takes a pair of two values, such as the
    two bounds of a range.
  - `FieldReference` has a second type parameter, the stored type of the
    field. `FieldReference::query` returns a `query::FieldQuery`. Its
    `encrypt(value, &keyset)` is the tree route of the query, as before.
    The root `stack_encrypt::FieldQuery` is the field query of the older
    interface, another type.
  - `IndexQuery` has a typed output. `.typed()` on its call gives an
    `output::EncryptedQuery`: the path of the query, with its one term. The
    term of a pair of bounds, such as the query of `op::Between`, is a
    `RangeQuery` of two terms.
  - recipher-aead has the output of a query: `EncryptedQuery`, and the leaf
    type `NoCiphertext`, a unit struct. A query struct implements
    `Transcode<NoCiphertext, EncryptedQuery<..>>`.
- **The derive writes a query struct.** `#[derive(QueryTarget)]` writes
  the code of a query struct: the `Satisfies` impls, the `DeclaredQuery`
  impls, a visitor, and a `Transcode` impl. It writes no way back.
  `#[stash(plaintext = String)]` states each plaintext of the query, and
  `#[stash(satisfies(op::Eq = Email))]` names each operator and stored
  type. `(op::Lt, op::Gt) = Age` names several operators of one stored
  type. The type of each field says what it stores: the term of the
  query, or the path. A struct with no path field drops the path. The two
  bounds of a range are marked `#[stash(low)]` and `#[stash(high)]`. A
  field for the sealed value or for a label does not compile.
  - The derive is exported as `stack_encrypt::QueryTarget` and
    `stack_encrypt::target::QueryTarget`.
  - A struct states one or more plaintexts. The derive writes one
    `DeclaredQuery` impl for each operator and each plaintext. It checks
    each field type for each plaintext. A struct with no `plaintext` is
    refused, with a message that says what to write.
  - A struct can derive `EncryptTarget` and `QueryTarget`. Both read
    `plaintext = T`, so one `plaintext` serves both. `QueryTarget`
    ignores `context_field`. A derive cannot see the other derives of a
    struct. `EncryptTarget` ignores `satisfies(..)` on a struct with no
    `error` and no `record`.
  - The derive refuses one operator written two ways, such as `op::Eq`
    and `stack_encrypt::op::Eq`.
  - A field type of a query struct implements
    `output::stored::EncryptedFrom<T>` for each plaintext `T` of the
    query. An order term over `T` implements it for the pair `(T, T)` of
    a range: `OreTerm`, `OpeTerm`, and `OreBlockTerm`.
- **The derive writes a stored record.** A struct with
  `#[stash(record = User, path = "users")]` stores the encrypted form of
  one plaintext struct, field by field. The type of each encrypted field
  is a stored struct, such as `Email`. An `Option` of a stored struct is
  not a field type. A field marked `#[stash(passthrough)]` stores the
  plaintext field as a passthrough value. Its type is a scalar, such as
  `u64`, or an `Option` of one. The derive declares it as
  `passthrough().of::<u64>()`, so the value keeps its type, and no frame
  is written or parsed. `keyset.encrypt_stored(user)` and `cipher.decrypt_stored(stored)`
  take the stored record, with `with_partition` and `expect`. A `Vec` of
  stored records is a batch. Encryption of a batch makes one request to
  generate the keys. Decryption of a batch makes one request to retrieve
  the keys for each keyset that the records were sealed under.
  - The declaration is a record with the path of the struct. Each field
    is the declaration of its stored struct, with one segment. The
    partition and the bind of the struct are on the record.
  - The segment of a field is written on the field: its
    `#[stash(path = "..")]` attribute, or its name. The `path` of the field
    type is only checked. A field with no attribute, whose type states a
    path of another text than its name, does not compile. Two encrypted
    fields with one segment do not compile either. A stored struct with a
    `path`, encrypted alone, keeps its own path.
  - `StoredStruct` has a hidden associated constant, `SEGMENT`: the
    segment of `path` on the struct, or `None`. The derive writes it.
  - A field takes the partition and the bind of its record. A field type
    with a partition or a bind of its own does not compile. The derive
    reads it from one more hidden constant of `StoredStruct`,
    `HAS_PARTITION_OR_BIND`.
  - The error of a stored record is always `TranscodeError`. A stored
    record takes no `error` key.
  - The compiler checks the plaintext and each field. The plaintext is a
    struct with named fields. It has a field of each name, through the
    hidden trait `FieldOf` of `recipher-aead`. Each field type encrypts the
    type of its plaintext field, and stores each label of the record. Each
    encrypted field stores the path, or none does.
  - The record has a field for each field of its plaintext. A record that
    leaves out a plaintext field does not compile, and the message names
    the field. The derive reads the names from the hidden constant
    `NamedFields::NAMES` of `recipher-aead`.
  - `plaintext = User` on a stored struct with a struct as `User` does not
    compile. The message says that `User` is not the Rust type of a kind.
  - The derive refuses `record` twice, `record` beside `plaintext`, an
    `error`, and a record with no `path` or a `path` of two segments. It
    also refuses a record whose every field is passthrough, and a field
    whose name is a raw identifier, such as `r#type`. On a field, it
    refuses `path` beside `passthrough`, `path` twice, and a `path` that is
    a list or is not a string.
  - Decryption refuses these, before any key request:
    - a field whose labels differ from those of the first encrypted field;
    - a field whose stored path does not begin with the path of the
      record.
- **A stored record reads its bind, or its partition, from a passthrough
  field.** `bind(UniqueId<u64> = field(id))` on a stored record binds each
  record to the value of its own passthrough field `id`.
  `partition(TenantId<u64> = field(tenant))` puts each record in the
  partition of its own tenant. Either takes `label` in front. The caller
  gives no value, so a batch of such records compiles, and each record has
  the key context of its own value.
  - The derive writes `from_field::<UniqueId<u64>>("id")`. The function
    `from_field` and its type `FromField<K>` are in
    `stack_encrypt::context`, beside `given`, for a record written by hand
    too.
  - Each field has the key context and the AAD of the same record with
    `bind(given::<UniqueId<u64>>())` and `.with_bind(UniqueId(7u64))`.
  - The record reads the value after the walk of the plaintext, and before
    its first field is sealed. At decryption, it reads the passthrough
    field before any key request. A label that differs from the field is
    refused with `Error::ContextMismatch`.
  - A partition read from a field takes `expect(..)` at decryption. A
    record of another tenant is refused before any key request.
  - The derive refuses a name that the record has no field of, and an
    encrypted field. A field of another type does not compile. The message
    is the text of the hidden trait `ValueOfKind`. A stored struct refuses
    `field(..)`: its plaintext has no fields.
  - A record written by hand is refused before any key request in three
    cases. It names no such field (`field_missing`). It names an encrypted
    field (`not_passthrough`). It reads a value of another type
    (`field_type`).
  - A value read from a field goes on a record before its fields. It
    does not compile on a ciphertext alone, on a JSON document, or on a
    field of a record. The compiler says "a
    value read from a field is for the partition or the bind of a record".
    A record inside `sequence().each(..)` takes one.
- `TranscodeError` has the refusals of a stored record: `NotARecord`,
  `FieldMissing`, `EntryNotAField`, `EntryRepeated`,
  `PathOutsideRecord`, and `PassthroughRefused`. Each but `NotARecord`
  names the field or the key.
- A stored record opens under the labels of its first encrypted field.
  The labels of a later field are not compared. `TranscodeError` has no
  variant for them. A later field sealed under other labels, such as
  a field moved from the row of another tenant, is refused with
  `Error::Aead`. That error names no field.
- `passthrough().of::<T>()` states the plaintext of a passthrough, as
  `ciphertext().of::<T>()` does. `T` is a scalar, or an `Option` of one.
  The value is staged as a `T`. The typed output is
  `output::Passthrough<T>`, the value itself, with no frame.
  - A record with such a field has a typed output, and `typed()` takes it.
    The field `passthrough().of::<u64>()` has an
    `Entry<output::Passthrough<u64>>`.
  - A value of another kind in a field of a record is refused with the
    reason `field_type`, before any key request.
  - A passthrough takes no partition, no bind, and no path, so no label
    is around one. Its typed output is defined only with no label around
    it.
  - Alone, it decrypts into a `T`, or into an `Option` of its scalar
    type, and into nothing else.
  - A `passthrough()` with no `of`, and `record.passthrough(name)`, have no
    typed output. The tree route keeps the frame of the value.
  - `output` names `Passthrough` of `recipher-aead`.
  - **Breaking:** `output::Visitor::passthrough` is generic over the value,
    as in `recipher-aead`. It took a `PassthroughFrame`.

- **`output::stored`: what a stored struct needs from the type of each of
  its fields** (#2079). A stored struct is the form that a program writes
  for one encrypted value, such as one column of a row. An encrypted
  component is one of the things a typed output has: the sealed value, the
  path, one term, or one label. The type of each field says which encrypted
  component it stores, as a field type tells serde how to read it.
  - `EncryptedFrom<T>` is the trait of a field type, for the plaintext
    `T`. Its associated type `Component` is the engine type of the encrypted
    component that the field stores. `from_component` builds the field from
    that component, and `try_into_component` gives the component back.
  - The engine types store themselves, for every plaintext. `SealedValue`
    stores the sealed value, and `output::Path` the labelled path.
    `EqualityTerm` stores an equality term. `TenantId<V>` and
    `UniqueId<V>` store a label of their own kind. `OreTerm<T>`, `OpeTerm<T>`, and
    `OreBlockTerm<T>` store an order term of their own `T` only. An order
    index has no term for a null, so an order term field with an `Option`
    plaintext does not compile.
  - A crate that stores an encrypted component in a form of its own
    implements `EncryptedFrom` for its own type. Its `Component` is the engine type. An EQL type
    that stores a term as hex is one.
  - `StoredLabels` stores every label under its key. Its type names itself
    as its component.
  - `VisitorError` builds each refusal of a stored struct, such as a term
    that no field stores. A label whose value is not a value of the type
    of its field is refused with `LabelValueError`.
  - A refusal of a term names the Rust type of the term, from
    `std::any::type_name`. `VisitorError::term_not_stored` takes it, and
    `TranscodeError::TermNotStored` has the field `term` for it.
  - `TranscodeError` is a ready-made error for a stored struct, so the
    struct needs no error type of its own:
    `#[stash(error = TranscodeError)]`, with
    `use stack_encrypt::output::stored::TranscodeError`. It is the error
    of both ways: of `transcode`, of `read` with the visitor, and of
    `into_output`. It implements `VisitorError`, and converts into
    `stack_encrypt::Error`. A crate whose field type has an error of its
    own converts it with `TranscodeError::field`. That keeps it as the
    source. No message quotes a value.
- **`EncryptTarget` writes the typed half of a stored struct** (#2079). A
  stored struct is a struct with `#[stash(error = E)]`. It gets only the
  typed half. The code for a struct with no `error` does not change.
  - The derive `EncryptTarget` alone writes both ways. It writes the
    visitor `NameVisitor<T>`, with the visibility of the struct, and a
    `Transcode` impl. So `output.transcode::<Name>()` builds the struct
    from a typed output of each `#[stash(plaintext = T)]`. It also writes
    an `IntoOutput` impl. So `name.into_output()` gives the output back,
    for `decrypt_typed`.
  - The derive `DecryptSource` writes nothing of the typed half. On a
    stored struct with the typed half only, it does not compile. The error
    says to remove `DecryptSource` and derive `EncryptTarget` alone.
  - A field needs no attribute for its encrypted component. Its type
    implements `EncryptedFrom`. A field that stores no component takes a
    default, such as `#[stash(default = Self::VERSION)]` on a version field.
    `#[stash(default)]` builds it with `Default`. The terms of the output
    are in the order of the fields that store them.
  - `E` is `TranscodeError`, or a type of your own that implements
    `VisitorError`. It converts the error of each field type.
  - These do not compile: a field type that stores no component, and a
    second field of the sealed value or of the path. Nor does a struct
    with no field of the sealed value, or a field of every label beside a
    field of one label. The derive refuses a struct with no
    `plaintext`.
  - A struct with no path field refuses an output with a path. A struct
    with no field of every label is built from an output whose labels are
    its label fields, or none.
  - `output.transcode::<Name>()` is checked: an output of another
    plaintext, or with its terms in another order, does not compile.
    `output.read(NameVisitor::<T>::new())` takes an output of any type,
    with no check of its plaintext. `into_output` checks the width of the
    sealed value for a plaintext of a fixed width. Decryption checks the
    opened value, after the key request. Neither check refuses a plaintext
    with the same sealed form, such as a `String` and an `Option<String>`
    that is not a null.
- **A stored struct can have the older half of the derives too** (#2079).
  A stored struct with a field marked `#[stash(context_field)]` gets both
  halves, as an EQL type does. The older target and a declaration both
  build it. Each one opens the sealed value of the other when the
  declaration states only the labelled path of the column. With a
  partition or a bind, the older target does not open what the
  declaration stored.
  - Such a struct derives both names. `EncryptTarget` writes the encrypt
    code of the older half, and both ways of the typed half.
    `DecryptSource` writes the decrypt code of the older half.
  - The older half reads the struct without `error`, `path`, `partition`,
    and `bind`. Its code is the code of the struct without them.
  - The typed half ignores `context_field` and `default`. So each field
    stores an encrypted component. The version field of an EQL type, marked
    `#[stash(default)]` for the older half, has a type whose component is
    `output::stored::Nothing`. That type leaves with the older interface.
  - With no `context_field`, a stored struct gets the typed half only.
- **The derive writes the declaration of a stored struct** (#2079). A
  stored struct with `#[stash(path = "notes")]` gets one
  `output::stored::Declared<T>` impl for each `#[stash(plaintext = T)]`.
  `path` takes one segment: a stored struct with a `path` is a value of
  its own, with no parent in its context. The derive refuses a list, such
  as `path = ["users", "note"]`.
  `<Note as Declared<String>>::declaration()` is a static declaration. It
  is `ciphertext().of::<String>()` with one index for each term field, in
  the order of the fields. Then come the path, the partition, and the
  bind.
  - The index of a term field comes from its encrypted component.
    `EqualityTerm` adds `equality()`, and `OreBlockTerm<String>` adds
    `ore_block::<String>()`. A field type of another crate whose component
    is an `EqualityTerm` adds `equality()` too.
  - The segment of the path is a label when a field stores the `Path`.
  - `#[stash(partition(TenantId<u64>))]` takes the value from the caller.
    `#[stash(partition(TenantId<u64> = 7))]` fixes it to an integer
    literal. `label` in front stores the value as a label too. The kind can
    be a type alias. `bind(..)` takes the same forms.
  - The derive refuses a value read from a field of the plaintext,
    `= field(name)`. It refuses the grammar of the older derive, such as
    `bind(field = "id")`, with a message that says what to write. It
    refuses a partition or a bind with no `path`, and a `path` or a
    `partition(..)` with neither `error` nor `record`.
  - The derive does not check the segment. It makes the segment with
    `segment!`, at the span of the string. So `segment!` refuses a segment
    that breaks its rule when the program compiles, and
    `SegmentError::for_text` stays the one copy of the rule.
  - The compiler checks that the struct stores the typed output of its
    declaration. A labelled partition with no field for its label does not
    compile. Nor does a field of a label with no labelled partition or bind
    of its kind. A declaration gives at most one label of each kind, so a
    second label field of one kind does not compile either.
  - A declaration refuses two indexes that answer one operator. So two
    term fields of one kind, such as two `EqualityTerm` fields, do not
    compile with `path`. The visitor still takes them without `path`.
  - A stored struct with no `path` gets no impl, and its code is as
    before. No stored byte changes.
- **A stored struct is encrypted and decrypted in one call** (#2079).
  `let note: Note = keyset.encrypt_stored(text).with_partition(TenantId(42u64)).await?`
  encrypts under the declaration of `Note` on the typed route, and builds
  the struct. `let text: String = cipher.decrypt_stored(note).expect(TenantId(42u64)).await?`
  reads the typed output back and opens it. `KeysetCipher` has
  `decrypt_stored` too, and refuses a value of another keyset. The call
  types are `encrypt::StoredEncryptCall` and `decrypt::StoredDecryptCall`.
  Each takes `with_partition` and `with_bind` for each value that the
  caller gives, and a decrypt call takes `expect` for each label. A call
  that lacks one, gives one twice, or gives one of another type does not
  compile, and the message names what is wrong.

  A `Vec` of stored structs is a batch. Encryption of a batch makes one
  request to generate the keys. Decryption of a batch makes one request to
  retrieve the keys for each keyset that the stored structs were sealed
  under. Each partition and bind that the caller gives is given to every
  stored struct of the batch.

  `pending()` makes either call a `Pending`. Audit metadata and a
  credential attach to the `Pending`.

  The calls return `Error`. The type in `#[stash(error = ..)]` implements
  `std::error::Error`, `Send`, and `Sync`. A refusal of the struct is
  `Error::Other`, with that error in its box. `Error::Other` is
  transparent, so its `source()` is not that error. To read that error,
  match `Error::Other(boxed)` and downcast the box.

  The calls state their bounds with the traits that a stored struct
  implements: `Declared`, `Transcode`, and `IntoOutput`. So a call that
  does not compile names the bound that it lacks. A `Vec` of stored
  structs implements `Declared` for a `Vec` of plaintexts, with
  `sequence().each(..)` as its declaration. The new traits
  `context::TakesPartitions`, `context::TakesBinds`, and
  `context::NothingGiven` are bounds of the calls too. Each is sealed. No stored byte changes.

  `output::stored::Declared` has a hidden impl for every type, for a
  plaintext that has no value. So two forms that compiled before this
  change do not compile:
  - a generic impl of `Declared` written by hand, such as
    `impl<P> Declared<P> for Note`. The derive writes the impls of
    `Declared`.
  - `Note::declaration()`, for a struct with one plaintext. Two impls
    apply to the call. A call names the plaintext:
    `<Note as Declared<String>>::declaration()`.
- **`output::IntoOutput`.** The crate re-exports the trait of
  `recipher-aead`. A stored type gives back the typed output that it was
  built from, for `decrypt_typed`.

- **`stack_encrypt::EncryptNull`.** The crate re-exports the trait of
  `recipher-aead` that says how a null of a type is sealed. A type that
  implements `Encrypt` needs an impl of it. With the re-export, a caller
  who imports `Encrypt` from `stack_encrypt` can write that impl too.

- **A declaration encrypts and decrypts a value or a record, under a
  context.** A declaration says how a value is sealed, and under which
  context. The value is walked once.
  - `encrypt::ciphertext()` seals a value, and `encrypt::passthrough()`
    keeps it in the clear. The `encrypt::Declaration` trait adds a context
    component to one: `path`, then `partition`, then `bind`. The compiler
    refuses another order, and a ciphertext with no path.
  - A path segment is a `context::PathSegment`, which the `segment!` macro
    makes. A segment is text that is not empty, with no control
    character and no whitespace at its start or end. A partition is a
    `context::TenantId`, and a bind is a `context::UniqueId`. Each is a
    pair of its name and its value in the context.
  - A value in a declaration is never empty: an integer, or a value that
    implements `IntoNonEmpty`. `context::given::<T>()` takes the value
    from the caller at each call, with `with_partition` or `with_bind`.
    `context::label(..)` keeps a component beside the sealed value, so
    that decryption reads it back.
  - `EncryptionDeclaration::encrypt` returns an `encrypt::EncryptCall`,
    and `decrypt::DecryptionDeclaration::decrypt` returns a
    `decrypt::DecryptCall`. `DecryptCall::expect` says what the caller
    expects a label to be.
  - `encrypt::record()` is a record: a value with named fields, each with
    a declaration of its own, added with `field` or `passthrough`. A
    record whose fields repeat a name, or that has two ciphertext fields
    of one context, is refused before the value is walked.
  - To decrypt, a record opens the fields that the stored record has, and
    requests a key for those only. A database query can select some of
    the columns of a row, so a stored record can lack a field. The record
    does not refuse it. The opened value has no entry for a missing field.
    The type that the caller names decides what a missing field means. A
    struct with `#[derive(Decrypt)]` gets `None` for a missing field of an
    `Option` type. A newtype reads a missing field as its inner type
    does, so `struct Nickname(Option<String>)` gets `Nickname(None)`. The
    struct refuses any other missing field with `Error::OpenedType`. A
    stored record with no field opens to an empty map, and requests no
    key. Before #2125, a record refused a stored record that lacked a
    field, with the reason `field_missing`. No released version had that
    rule.
  - With the `dynamic` feature, `dynamic::DynamicDeclaration` reads a
    declaration from data. With the `test-support` feature, a declaration
    in Rust is written as the same data. A declaration with no lossless
    form as data is refused.
    `DynamicDeclaration::from_declaration` refuses some with
    `dynamic::NotDynamic`. The writer of the data refuses the others.
- **`sequence().each(declaration)` encrypts many values in one call.** Use
  it for many rows of a table, or for many values of one kind. The value
  is a sequence, such as a `Vec`. `declaration` encrypts every element.
  Decryption returns a type that is built from a sequence.
  - `encrypt::sequence()` is a starting point, like `record()`.
    `Sequence::each` returns an `Each`. The `Each` is the complete
    declaration.
  - A `sequence()` has no context of its own. `.path(..)`,
    `.partition(..)`, and `.bind(..)` do not compile on one. Each element
    is encrypted under the context of `declaration`. When `declaration`
    takes a `given` partition or bind, the caller gives the value once,
    for every element.
  - The encrypted value is a sequence. Each element of it is what
    `declaration` returns for that element. `declaration` opens one
    element without the others. So a batch of records,
    `sequence().each(record()..)`, is a sequence of encrypted records.
  - One call makes one key request for every element. A sequence with no
    element makes none.
  - A `sequence()` can be a field of a record when `declaration` can be
    one: `.field("tags", sequence().each(ciphertext().path(segment!("tags"))))`.
    The field's context is the context of `declaration`. So a record
    refuses a `sequence()` field that has the context of another field,
    as a record refuses two ciphertext fields of one context.
  - `encrypt` takes a value that is a sequence. `decrypt` takes a type
    that is built from one. A value or a type of another shape does not
    compile. `declaration` checks each element when the code runs.
  - `Seq` makes an iterator a sequence, so `encrypt` takes the items of an
    iterator with no `collect` first: `.encrypt(Seq(rows.map(..)), &keyset)`.
    Each item is one element, in the order of the iterator. The encrypted
    value has the form that a `Vec` of the same items gives. `Seq` is
    `recipher-aead`'s type, exported from the root of this crate (#2123).
  - A `sequence()` never binds the position of an element. The call seals
    each element alone, as a single value. So nothing authenticates the
    order of the elements, how many there are, or which sequence an
    element is in. The docs of `sequence()` say what follows from that.
  - When a `sequence()` refuses a row for its shape, the error names the
    row. `row()` returns the position of the row, counted from 0. The
    error names the location inside the row too, such as the field and the
    element of a sequence field. An error that a value in the row returns
    itself names no row.
  - A `sequence()` takes no index. The index goes on the ciphertext inside
    `each(..)`, and each element then has its own term.
  - Three kinds of value have no declaration yet:
    - a sequence that can be null, such as `Option<Vec<T>>`, because a
      `sequence()` takes no null;
    - a field whose value is a struct, a map, or a sequence of structs,
      because a record cannot be a field of a record;
    - a sequence in a declaration that is data, because the data has no
      form for a `sequence()`.
  - `Reason::NotAnArray` (`not_an_array`) is new. A `sequence()` gives it
    for a value that is not a sequence, to encrypt or to decrypt.

- **A declaration can have an index: `ciphertext().index(equality())`
  (#2136).** A value that a declaration encrypted could not be found by a
  query. Now a declaration can store an equality term beside the
  ciphertext, and give the term that a query sends.
  - `Declaration::index` puts the term of an index beside a ciphertext.
    The method returns an `encrypt::Indexed`. The value is walked once,
    into the ciphertext and into the index. The term is written after the
    outputs of the ciphertext, under the key of the index. For equality
    that key is `eq`, the key that a plan as data writes. No stored byte
    of a ciphertext changes.
  - `encrypt::equality()` is the equality index. The term is the term that
    `EqualityTerm` describes, byte for byte. So a declaration with the
    paths `users` and `email` derives the term that the older code derives
    under the label `users/email`. A term alone, `equality().path(..)`, is
    a declaration that writes the term only.
  - The term is derived under the paths and the partitions of the
    declaration, and never under its bind. A label does not change the
    term. The index goes on `ciphertext()`, before the path: an index
    after a path does not compile. A term alone takes no bind.
  - A declaration has at most one index for each operator, as each field
    has (decision record 0009). A second index that answers an operator
    does not compile, and the error names the operator.
  - Each index says once which operators it answers, with
    `op::OperatorAnswer`. That trait now has an impl for each index type:
    `Equality`, `Match<O>`, `Ore`, `Ope`, and `OreBlock`. One row of the
    crate's table gives the answers of an index and of its term.
  - `Declaration::query::<Op>()` is the declaration of the term that a
    query of `Op` sends, under the declaration's own paths and
    partitions. The query runs on the one index that answers `Op`, and
    has no bind. A declaration with no such index has no `query::<Op>()`.
  - The query is an `encrypt::IndexQuery` inside the same adapters. The
    output of the query is the term under the key of the index. A `given`
    partition is given to the query call, as to an encrypt call. The query
    takes the values that a field reference's query takes (`QueryInput`).
  - The query writes the label nodes of the stored value before its term,
    with the same bytes and in the same order. The `path` node comes
    first, when the path is a label. A visitor that builds an EQL query
    value reads the table and the column there. The node of each labelled
    partition comes next, under the name of the partition, such as
    `tenant_id`. So the query has every label of its context. A query has
    no bind, and no `c` node.
  - The index's `op::Supports` impl for the operator says what a query
    refuses. The query calls `prepare` when the value is given. A refused
    query requests no key.
  - The term of a query is derived under the paths and the partitions of
    the declaration, as the stored term is. The query sends that term. So
    a query takes every path that the declaration takes, such as the
    segment `2fa_secret`. The query builds no `Label`, and calls neither
    `Supports::check_label` nor `Supports::query`. The query of a field
    reference and the EQL types still call those two methods. The bound
    of the query says that the query term of the index is of the type of
    its stored term.
  - A query takes one value, and the compiler checks its type against the
    index. So a query goes into no other declaration. `sequence().each(..)`
    of a query does not compile. `each` takes an
    `encrypt::ElementDeclaration`, and a query does not have that trait.
    Every other declaration has it. A query is not a field of a record or
    an index either.
  - A function that returns a declaration as `impl EncryptionDeclaration`,
    and gives it to `each(..)`, names `ElementDeclaration` in its return
    type too.
  - Decryption does not read the term. A stored value with no term
    decrypts.
  - A field of a record can have an index. The term of a field of a
    record is derived under the paths and the partitions of the record
    too. The query of a field of a record is the query of its field
    alone, `only(..).query::<Op>()`, or of its field reference,
    `FieldReference::query`.
  - The view of a call (`Pending::context`) shows the context of a term
    beside the context of the ciphertext that it is stored with.
  - The match index and the JSON tree are not declarations yet. The order
    indexes are: see the next entry.
  - `Declaration::zip`, with `encrypt::Zip` and `encrypt::ZipDeclaration`,
    is removed. The method was added after the last release, so no
    released code used it. A term joins a ciphertext with `index(..)`, and
    a record joins its fields with `field(..)`.

- **A declaration takes the three order indexes: `ore::<T>()`,
  `ope::<T>()`, and `ore_block::<T>()` (#2138).** A value that a
  declaration encrypted could not be found by a range query. Now
  `index(..)` takes an `OrderIndex` of a scheme and a type, beside the
  equality index.
  - The term is stored beside the ciphertext, under the key that a plan
    as data writes: `ore`, `ope`, or `ore_block`. The term is the frozen
    encoding of the older index of the same scheme, byte for byte. A test
    derives the frozen order terms of `stored_rows_v1.json`. No stored
    term changes.
  - The term of a value depends on the type of the value: a `u32` and an
    `i32` of the same number have different terms. So an order index
    names the type of its value, as in `ore::<u32>()`. The types are
    listed at `encrypt::OrderValue`: an integer of 16 bits or wider, a
    float, `String`, `value::Date`, `value::Timestamp`, and
    `value::Decimal`. `ore()` alone does not compile. A `bool`, an `i8`,
    bytes, a uuid, an `Option`, or a reference does not compile either,
    and the error says why.
  - The compiler checks the value at the top of a call. The index takes
    a value of its type, or a reference to one. An index of `String`
    takes a `&str` too. A value of another type does not compile. An
    integer literal takes the type of the index, so a query of `40` on
    `ore::<u32>()` is a query of a `u32`.
  - The compiler does not check the value of a field of a record, or of
    an element of a sequence. There the index converts each scalar to its
    type, as a record plan converts a value to the type of its field. A
    frame of `34u16` and one of `34u64` both have the term of `34u32`. A
    scalar that does not convert is refused with `Reason::FieldType`,
    before any key is requested. The error names the location of the scalar,
    and the row of a batch. A float is not converted to an integer.
    A null gets no order term, and the ciphertext beside it still seals
    the null. Block ORE refuses text that it cannot take before any key is
    requested too.
  - A null has no order term. So a query of a null is refused with the
    new `TermError::NoOrderTerm` (`stack_encrypt::no_order_term`).
  - A declaration takes one order index. Two do not compile, and the
    compiler gives one error for that mistake, not one for each operator.
    An order index of every type except text answers `op::Eq` too, so it
    takes no equality index beside it. The error names the type of the
    order index, and says to remove `equality()`. An order index of text
    does not answer `op::Eq`: its terms fold case and accents. With an
    equality index beside it, each operator gets the index that answers
    it.
  - The compiler reports a second index for an operator once, at the
    call that adds it. An index after that call gives no second error.
  - `query::<Op>()` gives the query of `op::Lt`, `op::Lte`, `op::Gt`, and
    `op::Gte` on an order index. The query of `op::Between` takes its two
    bounds as a pair: `query::<op::Between>().encrypt((low, high), &keyset)`.
    Under the key of the index, it writes a sequence of two terms: the
    low bound, then the high bound. The terms are what the older code
    sends in a `RangeQuery`. A refused bound requests no key.
  - Decryption does not read the term. A stored value with no term
    decrypts.
  - `EncryptionDeclaration::encrypt` no longer needs the value to
    implement `Encrypt`: `Self: Encrypts<V>` is the bound. That is what
    lets a query take a pair. A record still refuses its fields before
    its sink takes the value: `Encrypts::stage` gives that refusal now.

- **A declaration takes the match index: `matching()` (#2160).** A
  search of text could not find a value that a declaration encrypted.
  Now `index(..)` takes the match index, beside the equality index and
  an order index.
  - `encrypt::matching()` returns the match index, a `MatchIndex`:
    3-grams of the text, with no token filter. Its methods set the
    other options: `with_tokenizer`, `with_filter`, `with_bloom_filter`,
    and `with_expected_tokens`. Each one takes the index and returns an
    index whose type has the state of that option. So the options are
    written in one chain. A result does not go back in a variable of the
    first type.
    The token filters are `downcase()` and `short_words()`.
  - Each method is called once, in any order. A second call of
    `with_tokenizer`, `with_bloom_filter`, or `with_expected_tokens` does
    not compile, and the message names the option. The method
    `with_filter` is called once for each filter.
  - The type `MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>` has the
    state of each option. Each state is a type at `stack_encrypt::encrypt`
    and at `stack_encrypt::index`:
    - the tokenizer: `DefaultTokenizer`, then `WithTokenizer`;
    - the token filters: `NoFilter`, then `WithFilter`;
    - the Bloom filter: `DefaultBloomFilter`, then `WithBloomFilter`;
    - the prior: `NoExpectedTokens`, then `WithExpectedTokens`.
  - `MatchIndex` with no parameter is the index of `matching()`. The terms
    of every state are `MatchTerms<MatchIndex>`.
  - With no token filter, a query finds text only in the same case. So
    these options are not `MatchOptions::default()`. That default folds
    the case: `matching().with_filter(downcase())` has its options.
  - Making the index never fails. The options are checked when a value
    or a query is encrypted.
  - Callers make the index with `stack_encrypt::encrypt::matching()`.
    `MatchIndex`, `TokenFilter`, `downcase()`, and `short_words()` are at
    `stack_encrypt::encrypt`, and also at `stack_encrypt::index`.
    `MatchVerifier` is at `stack_encrypt::index`. The older index,
    `Match<O>` with its `MatchConfig`, does not change.
  - The stored terms and the queries of one declaration have the same
    options, because a query is made from its declaration.
  - The terms are stored beside the ciphertext, under `match`: the key
    that a plan as data writes. The terms are those that the older index
    derives under the same keyset, context, options, and text. A test
    derives the frozen match terms of `stored_rows_v1.json`. No stored
    term changes.
  - The index takes text: a `String`, a `&str`, or a `&String`. Another
    type does not compile, and the error says that the index takes
    text. In a field of a record, or an element of a sequence, a scalar
    that is not text is refused with `Reason::FieldType`, at its location.
    Text with no normal form, and options that the index cannot use, are
    refused too, as `refusal::Error::IndexRefused` at the location of the
    value. For options, its term error is `TermError::InvalidOptions`.
    Each refusal is before any key is requested.
  - A null gets no match terms, as for an order index. The ciphertext
    beside it still seals the null. Text with no token is stored as the
    empty filter.
  - A declaration takes one match index. Two do not compile, whatever
    their options. The match index answers `op::Matches` and no other
    operator.
  - `query::<op::Matches>()` sends the filter that the older query
    sends. Text with no token is refused before any key is requested,
    because its filter would find every row.
  - The filter can find a row that does not match. The new, optional
    `EncryptCall::with_result_verifier` also gives an
    `index::MatchVerifier`, from the tokens of the query.
    `MatchVerifier::verify` checks a decrypted row against those tokens.
    The verifier has no method that gives the tokens back. It wipes them
    when it is dropped.
  - Decryption does not read the terms. A stored value with no terms
    decrypts.

- **A declaration encrypts and decrypts a JSON document: `json_tree`
  (#2162).** A declaration could not seal a document as the JSON tree, so
  a document could not be a field of a declared record. Now
  `encrypt::json_tree()` seals it.
  - `json_tree()` returns the new declaration type
    `index::json::JsonTree`, with the default options: the root sealed,
    and no path ordered. Its method `ordered(paths)` orders each leaf at
    the paths, and `unsealed_root()` leaves the root unsealed. Each method
    takes the declaration and returns it, so building one cannot fail. A
    path that names an array position is refused when a value is
    encrypted, with `TermError::JsonOrderingAtPosition`.
  - The output has an entry under the key `json`. The value of that entry
    is the whole stored JSON tree, as JSON text. In that text, the entries
    of the tree are under `sv`. The selector set is under `q`.
  - Each label of the context adds an entry after `json`, as for
    `ciphertext()`. That is `path` for a labelled path, and an entry for
    each labelled partition or bind. Decryption refuses a stored value that
    lacks a label that the declaration names. So a stored value needs those
    entries to decrypt.
  - An absent value has no `json` entry. The entries of its labels are
    still written.
  - The JSON tree is the one that the older code stores for the same
    keyset, context, options, and document. A test uses a cipher with a
    fixed seed. It compares the header, the selectors, the tags, the order
    terms, the order of the entries, and the selector set. No stored byte
    changes. The older code opens what a declaration seals, and a
    declaration opens what the older code sealed.
  - One data key is requested for each document. The selectors are
    derived under the paths and the partitions of the declaration. The
    entries are sealed under the bind too.
  - At the top of a call, it takes a `serde_json::Value`, a
    `JsonPlaintext`, or a struct or a map inside the new `AsJson`. Each
    can be in an `Option`.
    - A `serde_json::Value` is moved in and read in place, with no JSON
      text. It is wiped as a `JsonPlaintext` is. So is a `JsonPlaintext`.
    - `AsJson(value)` walks a struct or a map, such as the map of frames
      of a language binding, into the document. A struct or a map that is
      not inside `AsJson` does not compile there. The compiler says to
      wrap it.
    - `AsJson` is `stack_encrypt::AsJson`, and `stack_encrypt::value::AsJson`.
      It implements `Encrypt`, and walks as the value inside it. Its
      `Debug` does not print the value.
  - A struct or a map below the top of a call needs no `AsJson`. That is
    a field of a record, a member of a struct or of a map, and an element. A `JsonPlaintext` there is the
    document that it contains, nested where it is.
  - A `String` is never read as JSON text. Below the root it is a JSON
    string. At the root of a field or of an element it is refused with
    `Reason::FieldType`: give a `JsonPlaintext` instead.
  - A scalar that JSON has no kind for is refused with
    `Reason::FieldType`, at the location of the field. Examples are a date,
    bytes, a float that is not finite, and an integer outside the range of
    64 bits. `recipher_aead::Unencryptable::WrongType` is the reason that
    the sink gives.
  - JavaScript's `undefined` is refused with `Reason::Undefined`.
  - A document that nests deeper than 127 levels is refused. The error
    depends on how the value gives the document:
    - A `serde_json::Value` or a `JsonPlaintext` given to the call:
      `refusal::Error::IndexRefused`, with `TermError::JsonTooDeep`, at the
      root of the call.
    - A `JsonPlaintext` of more than 127 levels anywhere else, such as a
      field or an element: `Reason::SourceFailed`. The `JsonPlaintext`
      refuses itself before the sink reads it. So the error names no location
      and no row.
    - A struct, a map, or a map of frames, with any shorter
      `JsonPlaintext` inside it: `Reason::Unframeable`, at the field and
      the row. The walk stops at the 128th level.
  - A value of a recursive type of your own can still use up the stack.
    The rest of it is wiped through its own walk, one call for each level.
    Limit its depth before you encrypt it.
  - A hand-written walk that drops the sink of a member or an element is
    refused with `Reason::Unframeable`.
  - Each refusal is before any key is requested. Each refusal but
    `Reason::SourceFailed` names the location of the field or the row.
  - The root of the document refuses three more cases, with the errors of
    the older code. A `serde_json::Value` or a `JsonPlaintext` given to
    the call that nests too deep is refused with `TermError::JsonTooDeep`,
    as above. A leaf at an ordered path that has no order is refused with
    `TermError::Normalize`. An ordered path that names an array position
    is refused with `TermError::JsonOrderingAtPosition`.
    - Each is a `refusal::Error::IndexRefused` that names the location of the
      document: the field, and the row of a batch. It is before any key is
      requested, even on a keyset that is not loaded yet.
    - An absent value is refused for such options too.
  - An absent value stores no document, as for the older code. An absent
    value is a `None`, or a null from a language binding. That is at the
    top of a call, or at the root of a field or of an element. There is no
    `json` entry. No key is requested. EQL stores a database NULL for
    it. It decrypts into `None`.
  - A stored value with no `json` entry decrypts into `None` only when
    every entry of it is a label. A stored value with no `json` entry and
    any other entry is refused with `Reason::NotJsonDocument`. The output
    of a `ciphertext()` is one such value. With a `json` entry, other
    entries are not read.
  - A JSON `null` is a document: a `serde_json::Value::Null`, or a
    `JsonPlaintext` that contains it. It is stored under `json` with a key
    of its own, and decrypts into the JSON `null`. A JSON `null` inside a
    document is sealed with the document.
  - It decrypts the whole document, into a `serde_json::Value`, a
    `JsonPlaintext`, or its JSON text, a `String`, or an `Option` of one.
    Another type does not compile. The text is parsed by the parser of
    `JsonPlaintext`. The document is then moved out of it. A
    `serde_json::Value` is not wiped when it is dropped. A `JsonPlaintext`
    is. A node under `json` that is not a stored JSON tree is refused with
    the new `Reason::NotJsonDocument`. So is a stored value with no `json`
    node, if one of its nodes is not a label.
  - It takes a path, a partition, and a bind. It can be a field of a
    record, and the declaration of each element of a sequence. It takes no
    index, and has no query of `op::Eq` or `op::Matches`.
  - A declaration with a JSON tree has no form as data yet. With
    the `test-support` feature, `DynamicDeclaration::from_declaration`
    refuses it with `NotDynamic::Kind`.
  - `decrypt` no longer names the bound `T: Decrypt + Zeroize` itself.
    The declaration's `Decrypts<T>` has it. The types that each other
    declaration decrypts into do not change.
  - The older API's `target::Json` and `target::json_document` do not
    change.

- **A declared JSON tree has queries (#2162).** No query could be
  derived from a declared document. To search the documents that a
  declaration stores, a caller needed the older field reference. Now
  `query::<Op>()` on a `json_tree()` gives the new
  `encrypt::JsonTreeQuery<Op>`.
  - `op::Contains` and `op::ContainedBy` take a document: a
    `JsonPlaintext` or a `serde_json::Value`. The output under `json` is
    the `JsonQuery` of the document.
  - `op::AtPath<op::Eq>` takes a path and a scalar, such as
    `("$.name", "Ada")`. The output is the `JsonQuery` of the scalar at the
    path. A path and `()` ask for a JSON `null` there, as the older
    `is_null()` does: `("$.left_at", ())`.
  - `op::AtPath` of `op::Lt`, `op::Lte`, `op::Gt`, or `op::Gte` takes a
    path and a number or text. The output is the `JsonLeafQuery` of the
    value.
  - `op::AtPath<op::Between>` takes a path and a pair of bounds. The output
    is a sequence of two `JsonLeafQuery` terms: the low bound, then the
    high bound.
  - The path is JSONPath text, in the syntax that `at_text_path` reads.
    A query takes the text as a `&str`, a `String`, or a `&String`. The
    query puts the text in storage that is wiped. Equality at a path
    takes `[*]`, not a position. An ordering needs a path that the
    declaration orders.
  - Each query sends the bytes of the older query of a document field, for
    the same keyset, context, options, and value. A test compares them
    with a cipher of a fixed seed. The term is derived under the paths and
    the partitions. It is never derived under the bind.
  - A query is refused before any key is requested whenever the older
    query refuses it. Some examples are an ordering at a path that is not
    ordered, and an ordering at a position. Others are a path that is too
    deep, a document that is too deep, and a NaN at a path. A document
    is not checked for a NaN: serde_json writes one as `null`.
  - A query refuses its value when it takes it, before the call goes on.
    Most errors are `Error::Term`, as for the older query. Equality at a
    position is `Error::Input`, with `Reason::JsonPathPosition`.
  - A query of another operator does not compile. Examples are `op::Eq`,
    `op::Matches`, `op::AtPath<op::Matches>`, and
    `op::AtPath<op::Contains>`. The error of the `Queries` trait now lists
    the operators of the queries of a JSON document.
  - The internal inputs of the older JSON query are now typed values, one
    for each kind of query. Each is checked when it is built. The older
    query and the new one share their checks and their derivation. No
    byte that a query sends changes.
  - Two hints now name the new form for a JSON `null` too. They are the
    compiler's note for a boolean given to an ordering at a path, and the
    help of `TermError::JsonNumberNotFinite`.

- **The ciphertext tree has a label node.** A label is a part of a context
  that is safe to show, such as a field path or a row ID. It is kept
  beside what it is bound to.
  - `CipherText::Label` contains the frame of the label's value. The map
    key above the node says which label it is.
  - `sealed::transcode::Visitor` has a method `label` for that frame. The
    tree's reader calls it. The default refuses the label.
  - A label needs no data key. It counts as nothing sealed.
  - A record or a row that is a label is refused, naming `Found::Label`.
  - A declaration writes a label for a value that `context::label(..)`
    takes, and reads it back as context at decryption. The record path
    writes no label.

- **`Error` implements `From<error::refusal::Error>`.** So `?` turns a
  refusal into the crate's error, as the crate did before inside its own
  code. A cipher error passes through. A bug of this crate, and a target
  resolver's own failure, are `Error::Other`. Every other refusal is
  `Error::Input`.

- **A refusal of a value names its location** (#2157). The location has each
  field and each element on the way to the refused value, from the root.
  A step is a field's declared name or an element's position. The location
  is for a refusal in the walk of a declaration.
  - `refusal::Error::location()` returns the location of a `Source`, a
    `SourceFailed`, or an `IndexRefused` error, as a `refusal::Location`
    of `refusal::Step`s. These are `recipher-aead`'s `Location` and
    `Step`, re-exported. For every other error, `location()` returns `None`.
  - The payload has the new field `location` for those three variants, when
    the location has a step. A field is a JSON string. An element is a JSON
    integer: `"location": ["tags", 0]`. The fields `field` and `row` stay.
  - For example, a record has the field `tags`, a sequence of
    ciphertexts. It refuses `{"tags": [["admin"]]}` with the reason
    `not_a_scalar` at the location `["tags", 0]`. Before, the error named no
    field. In a batch, `row()` names the row, and the location starts inside
    the row.
  - A dropped element is placed at the element. A scalar that is not valid
    for its type is placed at its field.
  - An order index refuses a scalar that does not convert to its declared
    type at the location of the scalar, as `["ages", 1]`. The reason is
    `field_type`, as before.
  - The new variant `refusal::Error::IndexRefused` is a value that an
    index of a declaration refused. Text with no normal form is one. It
    has the index's `TermError` as its cause, with the location and the row.
    A declaration returns it as `Error::Input`, at the root too. Before,
    the error was an `Error::Term` with no location.
  - The payload of `IndexRefused` has the code of the cause as `cause`,
    and the payload fields of the cause. The cause is the miette
    `diagnostic_source` too, so a report shows its code and its help.
  - `recipher_aead::Unencryptable::WrongType` gives `Reason::FieldType`.
  - A plan as data names only the field, as a location of one step.
  - The error names the position of an element. That position is not bound
    in what is sealed: a `sequence()` binds no position.
  - `Reason` implements `From<recipher_aead::Unencryptable>`, with the
    reason that a record as data gives for the same value.

- **A ciphertext can state its plaintext: `ciphertext().of::<u32>()`
  (#2207).**
  - `Ciphertext::of::<T>()` states the plaintext `T`. `T` is the Rust type
    of one kind of value, `recipher_aead::plaintext::AsValueKind`, such as
    `u32` or `String`. `of::<Option<u32>>()` states a plaintext that can
    be null. A kind with no Rust type, such as `uint8`, cannot be stated.
  - The compiler checks the value given to `encrypt`, and the type that
    `decrypt` opens into. A value is taken when it is stored as `T`
    (`recipher_aead::plaintext::StoredAs`). A `&str` is stored as a
    `String`, a derived newtype as the type inside it, and a derived
    fieldless enum as a `u32`. A plaintext that is not an `Option` takes
    no `Option`. A plaintext that can be null opens only into an
    `Option`. A literal with no suffix takes the stated type:
    `of::<i64>()` takes `7`, and `of::<f32>()` takes `1.5`.
  - The value of a field of a record, or of an element of a sequence, is
    checked when the code runs. Three values are refused with the reason
    `field_type`, before any key request:
    - a value of another kind;
    - a null for a plaintext that is not an `Option`;
    - the typed null of another type.
  - A plaintext that can be null seals a null with no type of its own as
    the null of the stated kind. Such a null is a call to `null`, or the
    scalar `(None, Physical::Null)` that a host walks. The null of a
    fixed-width kind is a typed null, as long as a value. The null of
    text or bytes is the plain null.
  - `encrypt::Ciphertext` has a type parameter for its plaintext. The
    default of the parameter is the new `encrypt::Unstated`, the plaintext
    of a ciphertext that states none. `ciphertext()` states none, and
    takes the same values as before. So does `CiphertextSink`.
  - A dynamic declaration states the plaintext too (#2210), with the
    `dynamic` feature. The key `plaintext` of its ciphertext names the
    kind, and whether it can be null:
    `"plaintext": { "kind": "uint32", "nullable": true }` is
    `of::<Option<u32>>()`. The key is optional: with no `plaintext`, the
    data takes a scalar of any kind, as `ciphertext()` does.
    - With the `test-support` feature,
      `DynamicDeclaration::from_declaration` writes the key for a
      ciphertext that states its plaintext. It refused such a declaration
      with `NotDynamic::Kind` before.
    - The name of the kind is read with `ValueKind`'s `FromStr`. A kind
      that no Rust type has is refused when the data is read: `uint8`,
      `array`, `object`, and `json`.
    - The dynamic declaration checks each value as the static declaration
      does, before any key request, with the same reasons. A value of
      another kind, and a null for a plaintext that is never null, are
      refused with `field_type`. The null of a host is sealed as the null
      of the stated kind.
    - Decryption checks the opened value against the stated plaintext,
      after the leaf is authenticated. It refuses with `Error::OpenedType`
      a value of another kind, such as an `i32` for the data of a `uint32`.
      It refuses a null for a plaintext that is never null too. A static
      declaration refuses them when it compiles, by the type it opens into.
    - With the `test-support` feature, a static declaration can be written
      as a dynamic declaration. The declaration that is read back takes and
      refuses the same values. The data of the data states the same
      plaintext.

- **The typed output of a declaration (#2207).** A declaration of one
  value returns an output whose type lists its labels.
  - The new module `stack_encrypt::output` names the output types and the
    visitor of `recipher_aead::output`. `output::Encrypted<T, TERMS, LABELS>`
    is one sealed value with its labelled path, its terms, and its labels.
    `T` is the plaintext that the declaration states. `T` has no default.
  - The sealed value of an `output::Encrypted<T, ..>` is an
    `output::Ciphertext<T, SealedValue>`: a `SealedValue` with the type of
    its plaintext. `output::Ciphertext` is `recipher_aead::output::Ciphertext`.
    `Ciphertext::try_from(bytes)` reads stored bytes. It refuses bytes that
    are not a sealed value this build can read. It also refuses a sealed
    plaintext of a length that no value of `T` has, such as an `i64` read
    as an `i32`. An `Option` also takes the plain null. Decryption checks
    the type of the plaintext. `IntoLeaf::into_leaf` gives the
    `SealedValue` back. The docs of `output` have an example that writes
    the bytes and reads them back.
  - A visitor of the output is a `Visitor<SealedValue>`. It is given the
    `SealedValue`, without the type of the plaintext, so one visitor reads
    the output of any declaration. `output` re-exports `IntoLeaf`.
  - `SealedValue` implements `recipher_aead::output::SealedLeaf`. It reads
    the length of its leaf before it was sealed from its local ciphertext,
    without the key. The length is exact, because AES-256-GCM adds no
    padding.
  - `SealedValueError` has two new variants. `UnknownCiphertextVersion`
    (`stack_encrypt::sealed_ciphertext_version`) is a local ciphertext of
    an unknown version. `PlaintextLength`
    (`stack_encrypt::sealed_plaintext_length`) is a sealed plaintext of a
    length that no value of the kind has. `SealedValue::from_bytes` returns
    neither, because it does not read the local ciphertext.
  - `context::TenantId` and `context::UniqueId` implement
    `output::Label`. The key of each is its name in the context. The value
    of an integer is the integer. The value of text is a `str`. The value
    of bytes is a `serde_bytes::Bytes`, so a visitor serializes it with
    `serialize_bytes`.
  - `EncryptCall::typed()` returns an `encrypt::TypedEncryptCall`. The
    caller gives the values of the `given` components to it, with
    `with_partition` and `with_bind`, and awaits it. The typed call
    returns an `output::Encrypted` with each label in the order of the
    declaration, and each labelled path segment. A partition, a bind, or a
    path segment that is not a label is in the context only. A call that
    lacks a given value does not compile: its given values are an
    `encrypt::NotGiven` until the caller gives them.
  - `DecryptionDeclaration::decrypt_typed` opens that output, and returns a
    `decrypt::TypedDecryptCall`. A label of another type does not compile.
    A label whose value is in the declaration is compared with the label
    of the output. A label of another value is refused with
    `Error::ContextMismatch` before any key request.
  - `decrypt_typed` refuses a stored path where the declaration labels no
    path segment, with `Error::ContextMismatch` before any key request. A
    record checks the path stored around it and the path of each field. A
    sequence checks each element. `decrypt` reads no stored path when the
    declaration labels no path segment.
  - Each label that the caller gives at encryption is checked at
    decryption. A `decrypt_typed` call does not compile until it has
    `expect(..)` for each labelled `given` partition or bind.
    - The error names the label. Pass the caller's own value, such as
      the tenant of the caller.
    - A label of another value is refused with `Error::ContextMismatch`
      before any key request.
    - A label whose value is in the declaration needs no `expect`.
    - No method skips the check. `decrypt` does not need `expect`.
  - The typed route seals under the same key descriptor and the same AAD
    as `encrypt`. A scalar sealed by one route opens by the other.
  - The typed route takes only a ciphertext that states its plaintext,
    with `of`. `typed()` and `decrypt_typed` do not compile for a
    ciphertext that states none, and the error says to state it. They do
    not compile for an index, a record, or a sequence either, and the error
    names those.

- **The terms of a typed output (#2208).** A declaration with indexes
  returns the typed output. Each index adds its term, as its own type.
  - The type of the output lists the terms in the order of the indexes.
    `ciphertext().of::<String>().index(equality()).index(ore::<String>())`
    returns an
    `output::Encrypted<String, HList![EqualityTerm, OreTerm<String>], ..>`.
    `Encrypted::term` reads one term by its type. A kind that the list
    does not have does not compile.
  - The stated plaintext says whether a value can be null. An order index
    or the match index derives no term for a null, as `encrypt` stores
    none. So under a plaintext that can be null, its item in the list is
    an `Option`: `of::<Option<u32>>().index(ore::<u32>())` gives
    `Option<OreTerm<u32>>`, and a null gives `None`. Under a plaintext
    that is never null, its item is the term: `of::<u32>()` gives
    `OreTerm<u32>`. The same rule gives `OpeTerm<T>`, `OreBlockTerm<T>`,
    and `MatchTerms<MatchIndex>`. The equality index derives a term for a
    null too, so its item is always the term. A query of a null is still
    refused.
  - Each index takes the stated plaintext. An order index over `T` takes
    `of::<T>()` or `of::<Option<T>>()`. The match index takes
    `of::<String>()` or `of::<Option<String>>()`. The equality index
    takes a plaintext of any kind. Another plaintext does not compile:
    `ciphertext().of::<i64>().index(ore::<u32>())` is an error. The error
    names the index and the plaintext.
  - Under a stated plaintext of `Option<T>`, an order index takes a
    `None` as one value, and writes no term for it. Before, an order
    index took no `Option` as one value. The match index is the same
    with `Option<String>`.
  - `index::EqualityTerm`, `index::MatchTerms<O>`, `index::OreTerm<T>`,
    `index::OpeTerm<T>`, and `index::OreBlockTerm<T>` implement
    `output::Term`. Each converts into a `Vec<u8>`: the bytes that
    `encrypt` writes. `OreTerm<T>`, `OpeTerm<T>`, and `OreBlockTerm<T>`
    have this conversion from this release.
  - A visitor gets the real type of a term with `Term::downcast`. The
    term of an order index has the type of its plaintext, so a visitor
    names it: `downcast::<OreTerm<u32>>()`. A visitor is given a term only
    when there is one.
  - `decrypt_typed` takes the output with its terms, and reads no term,
    as `decrypt` reads none. No key is requested for a term.
  - `output::Push` is the trait `recipher_aead::output::Push`. `push`
    adds an item at the end of a list. `pop` takes the last item off
    again.
  - An index around a record or a sequence still does not compile.

- **A record and a sequence return the typed output (#2209).**
  - `record().field(..)` returns an `output::Map` with one `output::Entry`
    for each field, in the order of the declaration, inside an
    `output::UnderContext`. A labelled path segment or a label that the
    record states before its first field is stored once, in that
    `UnderContext`. A field stores only what it states itself. A record
    that states no labelled segment and no label has an `UnderContext` too,
    with an empty path and no label.
  - Each field, and the declaration given to `each(..)`, states its
    plaintext with `of`, and the type of the output names it. A record
    with a field that states no plaintext has no typed output.
  - A field of `of::<Option<T>>()` takes a null. An order index or a match
    index gives the null no term, so its term in the output is `None`. An
    equality index gives the null its term. A field of `of::<T>()` refuses
    a null with `Reason::FieldType`, before any key request. So does an
    element of a sequence. A null that a host walks as a scalar follows the
    same rules, and is sealed as the null of the stated kind.
  - `sequence().each(..)` returns a `Vec` with the output of each element.
    A sequence states nothing, so nothing is stored around the `Vec`. In
    `sequence().each(record()..)`, each row has the labels of the record
    once.
  - A visitor of the output is given the full path of each value and every
    label: the labels stored around the value first, then its own.
  - `decrypt_typed` opens the output of a record or a sequence. A label
    stored around a record is compared before any key request when its
    value is in the declaration. Another value is refused with
    `Error::ContextMismatch`.
  - A `decrypt_typed` call of a record does not compile until it has
    `expect(..)` for each label that the caller gives around the record.
    The same holds for a sequence. The value of `expect(..)` is compared
    with the label of each row.
  - Each field seals under the key descriptor and the AAD of the tree
    route, with the same number of key requests.
  - The typed output of a record has every field. A value taken out of a
    record has only what is stated on it. A field moved from the row of
    another tenant fails with `Error::Aead` after the key request, where
    the tree route refuses it with `Error::ContextMismatch` before. A
    `passthrough()` field and a `json_tree()` field with no `of` have no
    typed output, so a record or a sequence with either has none.

- **A label is read back as the type of its declaration (#2196).** A
  visitor that stores a label can give it back to `decrypt_typed`.
  - `context::TenantId<T>` and `context::UniqueId<T>` implement
    `output::DeserializeLabel`. The value is an integer, a
    `NonEmpty<String>`, or a `NonEmpty<Vec<u8>>`.
  - An integer reads back from any integer of the format in its range.
    JSON has no width for an integer. So the JSON number `42` reads back
    as a `TenantId<u32>` and as a `TenantId<u64>`.
  - A label of borrowed text, such as `TenantId<NonEmpty<&str>>`, does
    not read back. The compiler says to declare it as a
    `NonEmpty<String>`.
  - `output::Transcode` is re-exported from `recipher-aead`.
  - `output::AsValueKind` is re-exported from `recipher-aead`. It names
    the plaintext of `Ciphertext::try_from_leaf` with no `dynamic`
    feature.

- **A record as data (#2247).** With the `dynamic` feature,
  `dynamic::DynamicDeclaration` reads a record:

  ```json
  { "record": {
      "path": ["users"],
      "partition": { "label": { "given": "tenant_id" } },
      "fields": [
        { "name": "id", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
        { "name": "email", "declaration": { "ciphertext": { "path": ["email"], "plaintext": { "kind": "string" } } } }
      ]
  } }
  ```

  - It is the data of `record()`. It gives each field the same context, the
    same outputs, and the same errors. The declaration of an element of a
    sequence can be a record.
  - It has the typed route only: `encrypt(..).typed()` and `decrypt_typed`.
    `encrypt` with no `typed()`, and `decrypt`, are refused with
    `Reason::Refused`, before any key request. So is such a call for a
    sequence of records.
  - serde refuses data that breaks a rule of a static record:
    - a record has a field;
    - a field is not a record;
    - two fields do not have one name, or one context;
    - a field has no partition and no bind when its record has a partition;
    - a field has no bind when its record has a bind;
    - a field has no `given` partition or bind;
    - the path of a field is a label when the path of the record is one,
      and only then.
  - `with_given` on the call gives the partition and the bind once, for
    every field.
  - The typed output is an `output::Tree::UnderContext` over an
    `output::Tree::Map`. A passthrough field is a `Tree::Passthrough` in the
    map. A typed call is refused with `Reason::NoPlaintext` when a field
    states no plaintext, a passthrough field included.
  - `decrypt_typed` takes the entries of the map in any order. It refuses a
    map that lacks a field, has an unknown entry, or has a name twice. The
    error is `Error::OpenedType`, before any key request.
  - With the `test-support` feature, `DynamicDeclaration::from_declaration`
    and serde write a static record. A record with a `from_field` partition
    or bind has no form as data. Neither has a record with a `json_tree()`
    field. serde does not write a record with two fields of one name or of
    one context.
  - **Breaking:** `DynamicDeclaration` has a new variant, `Record`, with a
    `dynamic::DynamicRecord` in it. A `match` with an arm for each variant
    needs an arm for it.
  - **Breaking:** with the `test-support` feature,
    `DynamicDeclaration::from_declaration` of a static record returns the
    data. Before, it returned `NotDynamic::Kind`.

- **A sequence, and the kind of a passthrough, as data (#2264).** These
  items are in the `dynamic` feature.
  - `dynamic::DynamicDeclaration` reads a sequence:
    `{ "sequence": { "each": { "ciphertext": { "path": ["tags"] } } } }`.
    It is the data of `sequence().each(..)`, and runs the code of it. The
    declaration of an element can be a sequence too.
  - A refused element has the reason, the row, and the location that the
    static sequence gives.
  - `with_given` on the call gives the partition and the bind once, for
    every element. An empty sequence is refused when a value is missing or
    extra. A typed call of an empty sequence is refused when its ciphertext
    states no plaintext.
  - The typed output of a sequence is an `output::Tree::Sequence`.
  - A passthrough can state its plaintext:
    `{ "passthrough": { "plaintext": { "kind": "uint64" } } }` is
    `passthrough().of::<u64>()`. Encryption refuses a value of another
    kind, and a null for a plaintext that is never null. Decryption refuses
    a value of another kind with `Error::OpenedType`. The value is not
    authenticated, with a plaintext or without one.
  - With the `test-support` feature, `DynamicDeclaration::from_declaration`
    and serde write a static `sequence().each(..)`, and the plaintext of a
    static `passthrough()`.
  - **Breaking:** the variant `DynamicDeclaration::Passthrough` has a
    `dynamic::DynamicPassthrough` in it. Match `Passthrough(_)`. To make
    one, read the data `"passthrough"`.
  - **Breaking:** `DynamicDeclaration` has a new variant, `Sequence`, with
    a `dynamic::DynamicSequence` in it. A `match` with an arm for each
    variant needs an arm for it.
  - **Breaking:** the data of `passthrough().of::<T>()` has the plaintext.
    Before, it was the text `"passthrough"`. An older reader refuses the
    new data.
  - **Breaking:** the message of `Error::OpenedType` is "the value is not of
    the type {expected}". The old message said that the ciphertext opened.
    That is not true for a passthrough.

- **A dynamic declaration takes its partition and its bind from the caller
  (#2246).** With the `dynamic` feature, the partition and the bind of a
  `dynamic::DynamicDeclaration` can each be `given`:
  `{ "ciphertext": { "path": ["users"], "partition": { "given": "tenant_id" }, "bind": { "given": "unique_id" } } }`.
  A label takes the same form: `{ "label": { "given": "tenant_id" } }`.
  - Each call of a dynamic declaration has `with_given(values)`: the calls
    of `encrypt` and `decrypt`, and their typed calls. The context is that
    of the static declaration with the same values.
  - `dynamic::DynamicGivenValues` reads the values of one call:
    `{ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }`.
    Each key can be absent. A null and a list are refused.
  - A call with a missing value, or with a value that no component takes,
    is refused before any key request. The error is `Error::Other`, with a
    `dynamic::GivenError` in it.
  - At decryption, a `given` label takes no value. The encrypted value has
    it. `expect(..)` takes what the label must be, and compiles on a call
    of a dynamic declaration. A typed decrypt call must expect each
    `given` label.
  - The data does not state the integer type of a `given` value. An
    integer of another type, in its width or its sign, is another context.
    JSON reads a number as a `u64`, or as an `i64` when it is negative. A
    caller that needs another type sends a frame. An `i64` that is not
    negative needs one too.
  - With the `test-support` feature, `DynamicDeclaration::from_declaration`
    writes a static declaration with a `given` value, and so does serde.
  - **Breaking:** `dynamic::NotDynamic::GivenValue` is removed. Nothing
    returns it.

- **A dynamic ciphertext has indexes (#2197).** With the `dynamic`
  feature, the data of a ciphertext takes the key `index`: a list of the
  indexes that a static declaration adds with `index(..)`.
  - Each index has the name of its function: `"equality"`, `"matching"`,
    `{ "ore": "uint32" }`, `{ "ope": "string" }`, or
    `{ "ore_block": "date" }`. An order index names its own kind. It does
    not take the kind from `plaintext`.
  - `"matching"` alone is `matching()`, with no token filter. The options
    have the names of the methods:
    `{ "matching": { "tokenizer": { "ngram": 4 }, "filters": ["downcase", "short_words"], "bloom_filter": { "k": 6, "m": 2048 }, "expected_tokens": 20 } }`.
  - `MatchIndex` implements `Serialize` with those keys in every state,
    with the `dynamic` and `test-support` features. `MatchIndex` implements
    `Deserialize` only
    in the state in which every option is set:
    `MatchIndex<WithTokenizer, WithFilter, WithBloomFilter, WithExpectedTokens>`.
    `MatchIndex` implements `PartialEq` and `Eq` without those features too.
    Two indexes in any states are equal when they have the same options
    and the same prior. The order of the token filters does not count.
  - Each term is the term of the static declaration with that index. A
    typed output has a `dynamic::DynamicTerm` for each index, in the order
    of the data. A null has no order term and no match terms, so the list
    has none for it.
  - The rules that the compiler checks on a static declaration are checked
    when the data is read. Two indexes that answer one operator, an order
    index over a kind such as `bool`, and an index that does not take the
    stated plaintext are refused.
  - With the `test-support` feature, `DynamicDeclaration::from_declaration`
    writes the indexes of a static ciphertext. It refused such a
    declaration with `NotDynamic::Kind` before.

- **A dynamic declaration returns the typed output (#2210).** These items
  are in the `dynamic` feature.
  - `DynamicDeclaration::encrypt(..).typed()` returns a
    `dynamic::DynamicOutput`. It is an `output::Tree` of the same structs
    as a static declaration returns. The value is an
    `output::CiphertextOfKind`, with the kind that the data states.
  - Only a ciphertext that states its plaintext has a typed output. Data
    with no `plaintext` is refused with the new reason `no_plaintext`,
    before any key request.
  - A term of the dynamic output is a `dynamic::DynamicTerm`, with the
    real term inside. An order term has an `OrderTerms`, with one variant
    for each type that an order index takes. A label is a
    `dynamic::DynamicLabel`: `Tenant` or `Unique`. All three enums are
    `#[non_exhaustive]`.
  - The value of a label of the dynamic output serializes as the value of
    the same label of a static declaration does, in every format. A
    visitor writes `7` to JSON for the tenant 7, from a `TenantId<u32>`
    and from a `TenantId<DynamicValue>`.
  - One visitor reads the output of a static declaration and the dynamic
    output of the same declaration.
  - `DynamicDeclaration::decrypt_typed` opens a `DynamicOutput`, with the
    checks and the key requests of the typed route. It refuses a value of
    another kind than the data states with `field_type`, before any key
    request. It reads a path and labels stored over a value in a
    `Tree::UnderContext`, as a static record does. It refuses a
    `Tree::UnderContext` over a passthrough with `not_passthrough`.
  - After the leaf is authenticated, `decrypt_typed` refuses with
    `Error::OpenedType` an opened value that is not of the stated
    plaintext. A `CiphertextOfKind` built by hand can state a kind that
    its leaf does not have.
  - `output::Tree` and `output::CiphertextOfKind` are re-exported from
    `recipher-aead`.
  - The tree route does not change. No stored byte changes.

- **A match index takes its options from a type:
  `matching().under::<C>()` (#2196).** The terms of `matching()` are
  `MatchTerms<MatchIndex>` under every set of options. So the type of a
  match term could not name the options that cut it.
  - `MatchIndex::under::<C>()` returns an `encrypt::MatchIndexUnder<C>`.
    It takes every option from `C::options()`, and the prior from
    `C::expected_tokens()`. The method is called on `matching()` alone.
    After another method, the call does not compile.
  - `MatchIndexUnder<C>` has no method that changes an option. Its terms
    are `MatchTerms<C>`. They equal the terms of `matching()` with the same
    options chained, and the terms of the older match index under `C`.
  - A query of `op::Matches`, its verifier, and the data of a dynamic
    declaration are those of `matching()` with the options of `C`.
  - Options of `C` that the index cannot use are refused with
    `TermError::InvalidOptions`, before any key request.
  - `MatchTerms<C>` is an encrypted component of a stored struct. It
    stores a component of a `String` only, because the match index has no
    terms for a null.
  - No stored byte changes.

- **`stack-encrypt-derive`: a stored struct takes a field of match terms
  (#2196).** A field of the type `MatchTerms<C>` adds
  `matching().under::<C>()` to the declaration of the struct. A struct
  with a `MatchTerms<A>` field is not built from the output of a match
  index with other options. The compiler names the two types of options.

### Changed

- **Breaking: the writer of a dynamic declaration needs the `test-support`
  feature.** The writer turns a declaration in Rust into its data. Only
  tests need it. An application only reads the data. A program that used the
  writer turns on `test-support` beside `dynamic`. These items need the feature:
  - `dynamic::DynamicDeclaration::from_declaration`, and its error
    `dynamic::NotDynamic`;
  - the `Serialize` of `DynamicDeclaration`, and of `DynamicCiphertext`,
    `DynamicSequence`, `DynamicRecord`, and `DynamicValue`;
  - the `Serialize` of a static declaration: `encrypt::Path`, `Partition`,
    `Bind`, `Each`, `Passthrough`, and `WithField`;
  - the `Serialize` of `context::TenantId`, `UniqueId`, and `Labelled`, and
    of `encrypt::MatchIndex`.

  The `Deserialize` of each type needs the `dynamic` feature alone. A label of
  a typed output is written without `test-support`. No stored byte changes.

- **Breaking for a visitor of a query: `output::NoCiphertext` is a unit
  struct.** The type was an empty enum. The type is in `recipher-aead`.
  Its path does not change. A visitor of an `EncryptedQuery` wrote
  `fn ciphertext(self, leaf: NoCiphertext) -> Result<Self, E> { match leaf {} }`.
  That body does not compile with the unit struct. Write
  `fn ciphertext(self, _: NoCiphertext) -> Result<Self, E> { Ok(self) }`.
  No reader calls the method for a query.
  - A visitor of any leaf type reads a value with `NoCiphertext` as its
    ciphertext. The reader does not call `ciphertext` for it. The typed
    output of a JSON tree is such a value.

- **`stack-encrypt-derive`: the visitor that `#[derive(QueryTarget)]`
  writes takes the `NoCiphertext` value and ignores it.** It matched on
  the empty enum before. The code of a struct that derives `QueryTarget`
  does not change.

- **A failed nullness check has a message.** A declaration of
  `Option<T>` that is decrypted into a type with no `None` does not
  compile. The message says that a type that is never null does not take
  a value that can be null.

- **Breaking: the note of a declaration with no typed output names
  `of` for a JSON tree.** The note was "a `json_tree()` field or element
  has no typed output". The new note shows how to state the document.

- **Breaking: the hidden trait `Nullness` has two new items: `NULLABLE`,
  and `term`.** Only this crate implements the trait. The hidden traits
  `DocumentValue` and `DocumentText` have a new item, `Null`. The hidden
  trait `JsonTreeOperator` derives a term in place of a node. The new
  hidden trait `StatedDocument` names the types that
  `json_tree().of::<T>()` takes: a document, or one `Option` of one.

- **Breaking: the length of an n-gram in a match index is at most 16**
  (#2241). Before, `Tokenizer::Ngram { length }` took any length of 1 or
  more. The memory and the time to tokenize a text grow with its length
  times the length of an n-gram. So one very long length, with one long
  text, could use up the memory of a process.
  - A greater length is refused with `TermError::InvalidOptions`, at the
    same point as a length of 0. The message is `n-gram length must be at
    most 16`.
  - A record plan with a greater length is refused when it is read, with
    the reason `match_tokenizer`. The text of that reason now gives the
    range.
  - Every option that a match index cannot use is now refused before any
    key request. Before, a record with a `MatchTerms` field, or with a plan
    built in Rust, requested a data key first when its keyset was not
    loaded.
  - A field whose index has a greater length can no longer be written or
    queried. Its ciphertexts still decrypt. A record plan must have
    another length, or no match index, before it can be read. To search the
    field again, choose a length from 1 to 16, and encrypt the values
    again.

- **The `Debug` text of a term or a query shows none of its bytes.** No
  stored byte, no term byte, and no sent byte changes.
  - The text of `EqualityTerm`, `OreTerm`, `OpeTerm`, `MatchTerms`, and
    `dynamic::TermBytes` is the name of the type and the length of the
    term's bytes. An example is `EqualityTerm { len: 32 }`. The length of
    `MatchTerms` is the length of `to_bytes`.
  - The text of `MatchQuery` and `index::json::JsonSelector` is the name
    of the type and the length of the bytes in the same way. An example is
    `JsonSelector { len: 16 }`. The text of a `MatchQuery` ends in `..`,
    as before.
  - The text of `index::json::JsonLeafQuery`, `index::json::JsonEntry`,
    and `dynamic::Operand` shows the length of each byte field. An example
    is `Range { lo_len: 40, hi_len: 40 }`. The `len` of an
    `Operand::TextList` is its number of tokens.
  - `dynamic::QueryTerm` and `index::json::JsonExtracted` derive
    `OpaqueDebug`. The text of a `QueryTerm` shows its operator, index,
    and domain. The operand is masked. An example is
    `stack_encrypt::dynamic::query::QueryTerm { operator: Eq, index: Equality, domain: None, operand: "***" }`.
    The text of a `JsonExtracted` shows its row. The selector is masked.
  - Before, the text of `MatchTerms` and `MatchQuery` showed their
    positions. The text of `JsonSelector` showed its base64. The text of
    each other type showed its bytes or its text. A log of terms or
    queries would show which values are equal, their order, or which rows
    a query matched.
  - `OreBlockTerm` showed its length only before this change.
  - The `Debug` text of a typed output shows each term in the same way.
    The text of a `JsonDocument`, a `JsonNode`, a `JsonChild`, and a
    `JsonSubtree` shows each entry in the same way.
  - The `Debug` text of a `Request` shows the kind of the request, its
    descriptor, and its keyset. The `iv` and the `tag` of a request to
    retrieve a data key are masked. Before, the text showed them. With the
    descriptor, they are what ZeroKMS needs to give the data key.
  - The `Display` text and the serialized form of a `JsonSelector` do not
    change.

- **The term type of an index declaration.** These items are hidden from
  the docs.
  - `IndexDeclaration::Term` now has the bound
    `output::Term + Into<Vec<u8>>`. Before, it had
    `Into<Vec<u8>> + 'static`. Generic code that calls `.into()` on a term
    for its bytes is as before.
  - The term of `OrderIndex<S, T>` is now `OreTerm<T>`, `OpeTerm<T>`, or
    `OreBlockTerm<T>`. Before, it was `Vec<u8>`. A caller of
    `IndexDeclaration::derive_term` on an order index gets the term type,
    and calls `as_bytes` or `into_bytes` for the bytes. The bytes are the
    same.
  - `IndexDeclaration` has two new items: the generic type
    `OutputTerm<NULLNESS>` and the method `derive_output_term`. The two
    give the item of the index in a typed output. `NULLNESS` is
    `NeverNull` or `MaybeNull`, from the stated plaintext.
    `derive_term` is as before: it refuses a null that has no term.
  - `IndexDeclaration` has a new provided method,
    `sink_for::<PLAINTEXT>()`. The method gives the sink of the index
    under the stated plaintext `PLAINTEXT`. The default is `sink()`.
  - New hidden items. Only this crate implements each of the traits.
    - the trait `Nullness`: the item of a term under `NeverNull` or
      `MaybeNull`;
    - the trait `IndexPlaintext<PLAINTEXT>`: the plaintext that an index
      takes under the stated plaintext `PLAINTEXT`;
    - the trait `TakesValue<VALUE, PLAINTEXT>`: the values that an index
      takes under the plaintext `PLAINTEXT`;
    - the associated type `TakesAnIndex::Plaintext`.
  - `OrderValue` has the new supertrait `AsValueKind<Scalar = Self, Null =
    NeverNull>`. Each type that it names already implemented
    `AsValueKind`.
  - `OrderValueOf<T>` is now `OrderValueOf<T, NULLNESS = NeverNull>`.
    Under `NULLNESS = MaybeNull`, an `Option` of a value is an order value
    too.

- **Breaking: a null under an order index or the match index needs a
  plaintext that can be null.** Before,
  `ciphertext().index(ore::<u32>())` and `ciphertext().index(matching())`
  sealed a null in a field of a record or in an element of a sequence.
  The index wrote no term for it. A null that a host walks as the scalar
  `(None, Physical::Null)` was sealed the same way. Now each of those
  nulls is refused with `Reason::FieldType` before any key request.
  Options that the match index cannot use are still refused first, with
  `TermError::InvalidOptions`. The dynamic route of a plan is not changed.
  - To seal a null of a field or an element as before, state a plaintext
    that can be null: `ciphertext().of::<Option<u32>>()` or
    `ciphertext().of::<Option<String>>()`. The stored bytes are the same.
  - A stated plaintext takes a scalar of its own kind only. Before,
    `ciphertext().index(ore::<u32>())` converted a `u16` of a frame to
    `u32`, and sealed a null beside it. Under `of::<Option<u32>>()`, the
    null is sealed. The `u16` is refused with `Reason::FieldType`. No
    declaration takes both. Convert the scalar to the stated kind before
    the call.
  - A null that a host walks as a scalar is sealed in the same way, with
    no term. The stated plaintext seals it as the null of its kind. So
    under `of::<Option<u32>>()`, it is the typed null of `u32`, and not
    the plain null that was stored before.

- **Breaking: `IndexSpec::key` is now `IndexSpec::output_key`.** It
  returns the output key of an index, such as `eq` or `ore`. That is the
  name of the node that stores the term of the index in a stack
  ciphertext. It is not a cryptographic key. The old name could be read
  as one. The names that it returns are the same.

- **Breaking: `Error::Source` and `Error::SourceFailed` of
  `error::refusal` have `location` in place of `field`** (#2157). The
  type of `location` is `refusal::Location`. Code that builds or matches either
  variant by `field` no longer compiles. Read the field with `field()`,
  as before, and the location with `location()`.
  - `field()` of either variant is the first step of the location, when that
    step is a field.
  - `in_field(name)` makes the field the location, when the location has no
    steps yet.
  - The message names each step of the location after the field:
    `(row 3, field "tags"[0])`. A location of one field reads as before:
    `(field "email")`.
  - `Debug` of either variant shows the location with each key masked, as
    `Location`'s `Debug` does. Before, it showed the name of the field.

- **Breaking: the sink of a declaration returns what it staged.**
  `EncryptFold::sink` takes only the declaration, and its `Ok` is the
  staged plaintext. `Encrypts::stage` takes the value and returns what it
  staged. `EncryptFold::StagedPlaintext` has no `Default`, so the fold
  has no value for a declaration that the walk did not reach.
  - A record and a sequence have a place for each field or element, and
    the sink of each child writes into its place with
    `recipher_aead::plaintext::IntoSlot`.
  - A value that drops the sink of a child before the sink finishes is
    refused by the walk. Before, the fold refused it with `Error::Aead`.
    - In a sequence the refusal is `Reason::Unframeable`. When the
      sequence is the value of the call, the refusal is in the row of that
      element. A sequence in an element of that sequence gives the row of
      the outer element.
    - A sequence in a field of a record gives no field and no row. No
      refusal from inside such a sequence names either, as for an element
      that is not a scalar.
    - In a record the refusal is `Reason::FieldMissing`, and names the
      field.
  - `EncryptFold::StagedPlaintext` of `passthrough()` is `OwnedFrame`.
    The sink of a passthrough is `OwnedFrameSink<WalkError>`.
  - `EncryptFold` no longer has the hidden method `row_in_progress`. The
    row of a refused batch comes with the refusal of the walk.

- **Breaking: a value that the caller gives cannot be empty, by its
  type.** A `given` partition or bind takes the bound that a value in the
  declaration has, `IntoNonEmpty`: an integer, or a `NonEmpty` value. An
  empty value was refused when the call ran. It is now a compile error, on
  `with_partition` and `with_bind` of both calls, and in `expect`.
  - `given::<TenantId<String>>()` no longer compiles. Write
    `given::<TenantId<NonEmpty<String>>>()`, and give
    `TenantId(NonEmpty::new(tenant)?)`. An integer is never empty, so
    `given::<TenantId<u64>>()` is unchanged. The context, and so the
    stored bytes, do not change.
  - A declaration no longer gives `PlanError::EmptyComponent`. The older
    context code still does, for an empty `Scope` or `Bind`.
  - `TenantId` and `UniqueId` no longer implement `MaybeEmpty`.
  - One refusal of a value from the caller still comes when the call
    runs. The refusal comes after the value is walked, before any key is
    requested. A context that is too long for a key descriptor is refused with
    `Error::DescriptorTooLong`. A long value from the caller can cause it,
    because a partition and a bind are still in the descriptor (#1566). A
    labelled value with no form beside the ciphertext no longer compiles:
    the next entry says how.
- **Breaking: a label takes only a value whose type has a form beside
  the ciphertext (#2130).** Encryption writes the value of a labelled
  `TenantId` or `UniqueId` beside the ciphertext. The compiler now checks
  the type of that value. Before, the call checked the context of the
  value when the call ran, after the value was walked. So a label whose
  type is not in the list below changes in one of two ways:
  - **A label that worked before no longer compiles** when the context of
    its value was text, bytes, an integer, or a list of those. The label
    was written, and the value opened. A type of the caller's own whose
    context is text is one example, such as a `Region` that gives `"eu"`.
    A pair, an `Option`, and a `ContextPiece` in a `NonEmpty` are others,
    such as `TenantId(NonEmpty::new(("eu", 7u64))?)`.
  - **A label that was refused before no longer compiles** when the
    context of its value was of any other kind, such as the unit context.
    The call was refused with the reason `label_kind`.
  - The new trait `context::LabelValue` says what a label takes. Only
    this crate implements it. A label takes:
    - an integer, or an integer in a `NonEmpty`;
    - text in a `NonEmpty`: a `&str` or a `String`;
    - bytes in a `NonEmpty`: a `&[u8]`, a `Vec<u8>`, a `Cow<[u8]>`, a
      `[u8; N]`, or a `&[u8; N]`;
    - a `dynamic::DynamicValue`.
  - The rule is the same for a label in the declaration and for a `given`
    one. The compiler says "a label cannot have a value of the type `..`".
  - For a label that worked before, label the text, the bytes, or the
    integer inside the type instead: `label(TenantId(nonempty!("eu")))`,
    or `label(given::<TenantId<NonEmpty<String>>>())`. Give the label the
    context that the old type gave. Then the stored values open as before.
  - For a label whose value was a pair, an `Option`, or a list, label a
    `DynamicValue` with the same parts:
    `label(given::<TenantId<DynamicValue>>())`. No other type in the list
    gives a pair or a list. Read the value from data. A list of two values
    gives the context of a pair, and a list of one value gives the context
    of a `Some`. So the JSON `["eu", 7]` gives the context of
    `("eu", 7u64)`, and `["eu"]` gives the context of `Some("eu")`. JSON
    reads a number as a `u64`, or as an `i64` when it is negative. JSON has
    no bytes. Read any other value from a frame, such as
    `recipher_frame::serde::to_vec(&("eu", 7i32))`. Then the stored values
    open as before.
  - For a label that was refused before, label a value from the list, or
    do not label the component. A partition or a bind that is not a label
    still takes a type of the caller's own.
  - No stored byte changes. A label that compiles is written as before.
- **A record refuses a stored record whose copies of one label differ
  (#2130).** A labelled partition or bind of a record is a label of every
  field. Each ciphertext field stores a copy of it, and a field that is a
  `sequence()` stores a copy in each element. To decrypt, the record now
  compares the copies before any key is requested.
  - A stored record that opened before is now refused with
    `Error::ContextMismatch` when two copies of one label of the record
    have two values. That happens when a field, or an element of a
    sequence field, was moved from a record of another tenant or another
    row. The record must also have another copy of the label. Before, each
    field opened under its own copy, and the record had the fields of two
    tenants.
  - The copies are read in the order of the declaration. The first copy
    that is read as a value is the one that the others must equal. The
    error has the first copy that differs from that one. A field in the
    clear, a field with no copy, and a copy that is not a value are
    skipped.
  - A labelled partition or bind that one field declares is not
    compared, because only that field stores it. A field in the clear
    stores no copy. A batch, `sequence().each(record()..)`, checks each
    row alone.
  - A record with one ciphertext field has one copy. A field moved into
    it has nothing to differ from. A whole stored record of another tenant
    has copies that agree. When the label is `given`, both still open.
    `expect(..)` refuses them, as before.
  - The help of `Error::ContextMismatch` names this cause too. It says to
    check where each field of a stored record came from. The code, the
    message, and the payload do not change.
  - Encryption does not change, and no stored byte changes.
- **A path segment is any text that is not empty, with no control
  character and no whitespace at its start or end (#2132).** `segment!`
  took only text that the key descriptor prints as it is. Now it takes
  `segment!("2fa_secret")`, `segment!("a/b")`, `segment!("users (old)")`,
  and `segment!("first name")` too. So the table and the column of an EQL
  value have a path.
  - `segment!("")` still does not compile. A value that is not a string
    literal does not compile either.
  - A segment with a control character does not compile. A NUL byte, a
    tab, and a newline are control characters. PostgreSQL refuses a NUL
    byte in a name.
  - A segment that begins or ends with whitespace does not compile
    either. `"email "` looks like `"email"`, but it is another context. A
    value encrypted under one does not decrypt under the other.
  - A space inside a segment is allowed. The message of a refusal names
    the rule that the text breaks.
  - The data form of a declaration takes the same segments. The data form
    refuses such text when the data is read. The message names the
    segment by its place and the rule that it breaks.
    The new `context::SegmentError` (with the `dynamic` feature) is that
    rule. The new `dynamic::PathError` says why a list of segments is not
    a path: it has no segment, or a segment breaks the rule.
  - The rule has one copy, `SegmentError::for_text` in
    `recipher_aead::output`. `context::SegmentError` is a re-export of
    that type. `segment!` calls the rule in a `const` item, so a refused
    literal is a compile error with the message of the rule. The data form
    calls the same function. The derive crate has no copy of the rule.
  - The key descriptor does not change. The descriptor prints some text as
    `b64:` and the base64 of the text, for a segment as for any text piece
    of a context. So the path `users`, then `2fa_secret`, has the
    descriptor `users/b64:MmZhX3NlY3JldA==`. That is the descriptor of the
    pair `("users", "2fa_secret")`, the context of an EQL value for that
    table and column.
  - No stored byte changes for a path that was accepted before.
  - A declaration no longer returns `PlanError::ContextLabel`. The older
    plan code still returns it.
  - **Breaking:** `dynamic::NotDynamic::NoPath` is removed.
    With the `test-support` feature, `NotDynamic::Path` now has a
    `dynamic::PathError` in place of a `LabelError`. Match
    `NotDynamic::Path(PathError::NoSegment)` where you
    matched `NotDynamic::NoPath`. `segment!` refuses a segment that breaks
    the rule when the program compiles, so only a segment made without
    the macro gets `PathError::Segment`.
  - `Label`, and the `scope` and `identity` attributes of the older
    derive, keep the rule of the key descriptor.
- **A declaration as data takes an integer of every width (#2134).** A
  partition or a bind in Rust takes an integer of 8, 16, 32, 64, or 128
  bits. The data form of a declaration now takes each of them too. Before,
  the data form took 32 and 64 bits only.
  - With the `test-support` feature, `DynamicDeclaration::from_declaration`
    no longer refuses a value of 8, 16, or 128 bits, such as
    `UniqueId(9u128)`. The declaration is written to a frame. The frame is read
    back as the same declaration.
  - A frame keeps the width of an integer. So a `u8` and a `u64` with the
    same number are still two values, and two contexts.
  - `dynamic::NotDynamic::Value` is removed. With the `test-support`
    feature, `from_declaration` no longer checks the value of a partition or
    a bind. A value whose context has a part with no form as data is refused
    when the data is written, to a frame or to JSON. The unit context `()`
    in a tuple is such a part. Before, `from_declaration` refused that value
    with `NotDynamic::Value`.
  - The JSON form does not change. JSON reads a number as a `u64`, or as an
    `i64` when the number is negative. So, with the `test-support` feature,
    a value is written to JSON only when JSON reads it back as the same
    value. Such a value is text, a `u64`, a negative `i64`, or a list of
    those. Every other value is refused, and the error says to write it to a
    frame. A `u128` is never written to JSON. A JSON number above `u64::MAX`
    or below `i64::MIN` is refused when the JSON is read.
  - The context of a dynamic call, `dynamic::context`, and the older plan
    still read an integer of 32 or 64 bits only. No conformance case
    changes.
  - No context, descriptor, or stored byte changes for a value that was
    accepted before.
- **Breaking: a sink has one trait for each shape that it takes.**
  `recipher-aead` split its `Sink` trait, and this crate follows. No
  stored or wire byte changes, and no value is accepted or refused that
  was not before.
  - A hand-written `Encrypt` is bounded by `AnySink`:
    `fn visit<S: AnySink>(self, sink: S)`. The constant `FIXED` is now
    `NULL_TYPE`. Derived types need no change.
  - A passthrough is walked into a sink. Write
    `value.visit(entry.passthrough()?)` where you wrote
    `entry.passthrough(&value)`.
  - A target's sink takes only the shapes of the target. To walk a value
    of any shape into it, call `checked()` on it first:
    `frame.visit(u32::sink().checked())`. `checked` is a method of
    `recipher_aead::plaintext::Sink`. A value of the wrong shape is
    refused with the same error as before.
  - `EncryptFold::Sink` is still bounded by `Sink`.
  - `JsonPlaintext` is a `Scalar`, as before. Its walk is
    `Scalar::visit_scalar`.

- **Breaking: a declaration takes a value of one shape, and the compiler
  checks it.** A value of another shape given to `encrypt`, and a type
  that is built from another shape given to `decrypt`, do not compile. The
  error names the declaration and the type: "`Ciphertext` does not encrypt
  a `User`".
  - `EncryptionDeclaration::encrypt` has the bound `Self: Encrypts<V>`,
    for the type `V` of the value. `DecryptionDeclaration::decrypt` has
    the bound `Self: Decrypts<T>`, for the type `T` that it decrypts into.
    `Encrypts` and `Decrypts` are new, in `encrypt` and in `decrypt`.
  - `encrypt` keeps the bound `V: Encrypt`, which every value with a
    shape has. A record that refuses the call needs it, to walk the value
    into a sink that keeps nothing.
  - `ciphertext()` encrypts one scalar, or an `Option` of one, and
    decrypts into a type that is built from one scalar, or an `Option` of
    one. Before, `encrypt` took a value of any shape, and a ciphertext
    sealed a struct as a tree.
  - A record encrypts a struct with named fields, or a map, and decrypts
    into a type that is built from a map.
  - `passthrough()` and a declaration that is data take a value of any
    shape, and decrypt into any type, as before.
  - A function that returns a declaration as `impl EncryptionDeclaration`
    must also say what it encrypts, such as `+ Encrypts<String>`. The same
    goes for `impl DecryptionDeclaration` and `Decrypts<T>`.
  - The value of each field of a record is not checked by the compiler.
    The sink of the field's declaration checks it when the code runs.
  - A newtype that derives `Encrypt` has the shape of its inner type. The
    next entry says how.
  - No stored byte changes for a value whose `Scalar::visit_scalar` walks
    as its `Encrypt::visit` does. `ciphertext()` now walks a value
    through `ScalarOrNull::visit_scalar_or_null`. That method calls
    `visit_scalar`. Before, `ciphertext()` called `visit`. Every type in
    this repository walks the same way through both methods. A `Scalar`
    impl written by hand must do the same, as the docs of `Scalar` say.

- **Breaking: a newtype that derives `Encrypt` has the shape of its
  inner type (#2012).** The derive writes an impl of
  `recipher_aead::Transparent` for every newtype. That impl names the
  inner type. The blanket impls of `recipher-aead` over `Transparent`
  give the newtype the shape of its inner type, and no other. The
  developer writes the derive and nothing else.
  - `ciphertext()` encrypts `struct Email(String)`, an `Option<Email>`, a
    borrow of one, and a `Protected<Email>`. `sequence()` encrypts
    `struct Tags(Vec<String>)`. A record encrypts a newtype over a struct.
    A newtype over a newtype, and a newtype with a type parameter, have
    the shape of the type inside.
  - `ciphertext()` does not encrypt a newtype over an `Option`, such as
    `struct Nickname(Option<String>)`. Rust cannot tell a blanket impl of
    `ScalarOrNull` for such a newtype apart from the impl for every
    `Scalar`. Write the `Option` outside the newtype: `Option<Nickname>`,
    with `struct Nickname(String)`. That value is stored as the same
    value. Before the change in the entry above, `ciphertext()` took such
    a newtype, as it took a value of any shape. A field of a record and
    `passthrough()` still take it, and `ciphertext()` still decrypts into
    it. The error of `ciphertext()` says to put the `Option` outside.
  - `keyset.encrypt(Email(..))` compiles when `Email` also implements
    `Zeroize`. `keyset.encrypt(Tags(..))` is still refused when the
    program compiles.
  - `keyset.encrypt` and `keyset.encrypt_with_context` refuse a type in
    the terms of Stack Encrypt. The error says that the type "cannot be
    encrypted into one `SealedValue`", and that one `SealedValue`
    encrypts one owned value that can be wiped. The notes of the error
    give the conditions, and what to use for a sequence, a struct, an
    `Option`, or a whole `Serialize` value. Before, the error named the
    bound of Vitamin C that failed, such as "`&Vec<String>: Scalar` is
    not satisfied".
  - A declaration refuses a newtype whose inner type has another shape.
    The error names the newtype: "`Ciphertext` does not encrypt a
    `Tags`".
  - A hand-written impl of `recipher_aead::Scalar`, `EncryptSeq`, or
    `EncryptMap` for a newtype that derives `Encrypt` can conflict with
    the blanket impl of the same trait (E0119). The compiler reports the
    conflict when the inner type has that shape, or when the inner type
    comes from another crate, such as `Vec<String>`. Change your code
    only when the compiler reports E0119:
    - When the inner type has that shape, delete the hand-written impl.
    - When it does not, stop deriving `Encrypt` for the type, and write
      `Encrypt` by hand too.

    A hand-written impl that still compiles needs no change.
  - A `pub` newtype over a private type no longer compiles (E0446).
    Before, `#[derive(Encrypt)] pub struct Pin(Digits)` compiled when
    `Digits` was private. The impl of `Transparent` names the inner type
    now. Declare the inner type `pub` inside a private module, or write
    `Encrypt` by hand. The changelog of `recipher-derive` has the
    details.
  - No stored byte changes. A newtype walks as its inner value.

- **Breaking: `ciphertext()` seals one scalar, wherever it is.** A
  ciphertext takes one scalar or a null, and no other shape. Before, a
  ciphertext sealed a sequence or a map as a tree of leaves under `c`.
  That happened when the ciphertext was a field of a record, or was in a
  declaration that is data.
  - A ciphertext refuses a sequence, a map, and a value in the clear
    before any key is requested. The error has the reason `not_a_scalar`.
  - A record names the field whose value has the wrong shape. The error
    has the field's name in `field`, as the error for a missing field
    has. A field with a ciphertext is named in this way. So is a field
    with a `sequence()`, when its value is not a sequence
    (`not_an_array`). An error from further inside the value names its
    place. For one element of a sequence, the place is the field, then the
    element.
  - A `None` is sealed as a null, as before.
  - To encrypt a sequence, use `sequence().each(ciphertext()..)`. The
    encrypted value is then a sequence of what the ciphertext returns for
    each element. That form is not the tree under `c` that a ciphertext
    wrote before.
  - To encrypt a value with named fields, use a record.
  - Decryption is not changed. A stored tree under `c` still opens as a
    field of a record, into a type that is built from that shape.
  - `EncryptFold::Sink` of `Ciphertext` and of `DynamicCiphertext` takes a
    scalar and a null. Before, that sink took every shape.
  - `EncryptFold::StagedPlaintext` of `Ciphertext` and of
    `DynamicCiphertext` is `Option<Plaintext>`: one plaintext. Before, the
    type was `Option<Node<Plaintext>>`: a tree.

- **`SealedValue` is the one type for one sealed value.** The type
  `Ciphertext` is removed. `keyset.encrypt` returns a `SealedValue`, and
  `keyset.decrypt` takes one. A `SealedValue` is a target of `EncryptInto`
  and a source of `DecryptFrom`. Call `tag()` where you called `key_tag()`.
  The bytes that `to_bytes` returns do not change.
  - The leaf of a `CipherText::Single` from `encrypt_tree` is a
    `SealedValue`. So `keyset.decrypt` takes the leaf with no conversion.
  - **Breaking: a `SealedValue` serialises as the bytes that `to_bytes`
    returns.** A human-readable format, such as JSON, writes padded standard
    Base64 text. A binary format writes bytes. So a record with a
    `SealedValue` field that derives `Serialize` needs no attribute, and
    no call to `to_bytes` or `from_bytes`.
    - In 0.1.0 and 0.2.0 a `SealedValue` serialised as a struct of four
      parts: `keyset_id`, `iv`, `tag` and `ciphertext`.
    - A human-readable format still reads that older form.
    - A binary format does not. Most binary formats do not say whether the
      next item is bytes or a struct. Read such a value with the version
      that wrote it, and write it again.
  - `Debug` of a `SealedValue` prints the keyset. It hides the ZeroKMS `iv`
    and `tag`, and the sealed bytes. Before, it printed the `iv` and the
    `tag` in full.

- **Breaking: `LeafBytesError` is renamed `SealedValueError`.** Its
  codes and two of its messages change too:

  | Variant | Code before | Code now |
  |---|---|---|
  | `UnknownVersion` | `stack_encrypt::leaf_version` | `stack_encrypt::sealed_version` |
  | `Truncated` | `stack_encrypt::leaf_truncated` | `stack_encrypt::sealed_truncated` |
  | `TagTooLong` | `stack_encrypt::leaf_tag_too_long` | `stack_encrypt::sealed_tag_too_long` |

  The messages say "sealed value" where they said "sealed-leaf".

- **Breaking: the readers and the visitor are in `sealed`.** `Reader`,
  `Visitor`, `Transcode`, `SequenceReader` and `MapReader` were in
  `target::transcode` in 0.2.0. Name them as `stack_encrypt::sealed::Visitor`,
  and so on.

- **Breaking: a record contains each search term as a term node.**
  `dynamic::record::encrypt` writes each index output, such as `eq`, as
  `CipherText::Term`. Before, a term was a passthrough of a bytes value.
  The term's bytes are the same. The `eql` output stays a passthrough.
  - What a language stores does not change. Each sealed leaf keeps its
    bytes. Each term keeps its bytes too.
  - A tree from an earlier build, with each term as a passthrough, still
    decrypts, because decrypt reads no index output.
  - A term under a field's `c` output is refused, with the reason `term`.
    A record or a row that is a term is refused, naming `Found::Term`.
  - `sealed::Visitor` has a method `term` for a term's bytes.
    The tree's reader calls it. The default refuses the term, as the
    default of every other method does.
  - `stack_encrypt::Term` is re-exported from `recipher-aead`.

- **The crates of the value model are renamed.** `vitaminc-aead` is renamed `recipher-aead`. `vitaminc-normalize` is renamed `recipher-normalize`.
  The types `stack-encrypt` re-exports from them keep their paths in
  `stack_encrypt`, such as `value::Date` and `dynamic::plaintext`. Those
  types now come from `recipher-aead` and `recipher-normalize`. Code that
  names those crates directly must use the new names. No stored or wire
  byte changes.

- The AES-256-GCM leaf cipher is part of this crate, in the private module
  `cipher::aes`. Before, it came from `vitaminc-encrypt`. A leaf is the
  same bytes as before. The cfg that makes a native build use the
  RustCrypto backend is `stack_encrypt_rust_crypto`.

### Fixed

- **Breaking: the query of the equality index takes a value of the stated
  plaintext.** On `ciphertext().of::<String>().index(equality())`, the
  call `.query::<op::Eq>().encrypt(42u32, &keyset)` compiled. It derived a
  term that no row has. The query takes a `String`, a `&str`, or a
  `&String`. A ciphertext of `Option<T>` takes an `Option` too. A value of
  another type does not compile. The compiler names the stated type and the
  given type.
  - `IndexQuery` has a third parameter: the plaintext that the ciphertext
    states. A ciphertext with no `of` states `Unstated`. Its query of the
    equality index takes any value that a field reference's query takes.
  - A query of an order index or of the match index takes the same values
    as before. Each refuses a value of another type.

### Security

- The AES seal on aws-lc-rs no longer frees a copy of the plaintext
  without wiping it. Before it encrypts, aws-lc-rs makes the buffer longer
  for the tag. A buffer with no spare room moves to a new block. The old
  block still held the plaintext. The seal now makes room for the tag
  first, and wipes the old block before it is freed.
- A seal that fails wipes and clears its buffer, on both backends. Before,
  the buffer still held the plaintext when the caller dropped it.

### Added

- **`SealedValue` implements `recipher_frame::EncodeLeaf`.** The transport
  codec writes a sealed value as the bytes `SealedValue::to_bytes` returns,
  straight into its output. So a binding encodes a `StackCipherText` as it
  is, with no second tree of byte strings. To read the tree back, pass
  `SealedValue::from_bytes` to `recipher_frame::decode_ciphertext_with` as
  the leaf reader. The bytes are the same as before.

- **Encrypt and decrypt one value whose type is known only at run time**
  (#2009). `dynamic::value` has two functions for a value in a frame. The
  two functions are the run-time counterparts of the typed `keyset.encrypt`
  and `keyset.decrypt`. A frame is one value written as bytes. A language
  SDK has each value as a frame. The kind of the value is only known when
  the code runs.
  - `dynamic::value::encrypt(&keyset, frame, kind)` takes a borrowed
    `Frame` and an optional declared `ValueKind`. The call returns a
    `SealedValue` that `keyset.decrypt::<T>` decrypts. So each language can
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
    does. The entry must have a parent tag and sit one level down. The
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
  - Every `Pending` has `.with_credential(..)`. So it works for scalars,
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
  - `init` is the same call for every auth strategy. With an access key or
    a saved login it loads the default keyset, as before, so wrong
    credentials still fail at startup. With a key source that takes a
    credential with each call, `init` has no credential to load the keyset
    with. It then makes no request and returns the cipher. So a server
    builds its cipher at startup:
    `StackCipher::builder().auth_strategy(strategy).key_provider(provider).init().await?`.
    `init` has a type parameter that says which kind the key source is.
    You never write it: the compiler works it out.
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
  - `init` loads the default keyset's index key, so call `init` where the
    strategy can return a token. With an OIDC provider that returns the
    current request's JWT, that is while your program handles a request.
  - The builder state is `WithAuthStrategy<C, P>`, behind the `http`
    feature.
  - Needs stack-auth 0.44.0 and stack-kms 0.2.0.

- **`predicate!`** (#1459). `predicate!(EncryptedCustomer::PROFILE, "$.age
  >= $min && $.name == $name", min = 30, name)` checks a SQL/JSON path
  predicate when the program compiles and sends the same text when it
  runs: it expands to `predicate(text)` with a `var` for each variable,
  so its query, its `scope` and `encrypt`, and its operand are the text
  form's. The text is read with the engine's own parser, now in
  `stack-encrypt-jsonpath`. Refused at compile time: text that does not
  parse; a construct the JSON index cannot answer whatever the variables
  hold; a variable used and not given, given and not used, or given twice;
  a path the field does not declare (under `ordered` or `paths`), an
  ordering of a path declared under `paths`, and a member of an array, in
  a filter of more than one condition, that the array does not order; and
  a value, variable or literal, of another type than the path's, which
  for a number literal means one the path's type does not hold (`1.5`,
  `-1` and `99999999999` for a `u32`). A variable's value is moved into
  the query. The macro finds a path's accessor by the path's text, through lookups the
  derive now generates (hidden, in `field_reference::json::predicate_checks`),
  so a `names` override changes nothing. It is a `macro_rules` wrapper
  that passes `$crate`, so it works however a program reaches this crate.
  The predicate parser moved to `stack-encrypt-jsonpath` with no change to
  what it reads, refuses or derives.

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
  and the data plan read one definition of each input, which no longer
  needs the `dynamic` feature.
  - **Typed paths.** `#[stash(json(ordered = { "$.age": u32,
    "$.visits[*].place": String }, sealed_root = false))]` on the field
    names the JSON index's options and the type of the values at each
    ordered path. The derive seals the field under them, and the field
    queries under them. It parses each path at compile time with the
    engine's grammar (`stack-encrypt-jsonpath`): a path that does not
    parse, has no `$`, names an array position or is given twice is a
    compile error at the path, and a type other than an integer type,
    `f64` or `String` (`JsonPathType`) is one at the type. Each path gets
    a method under `at()`, returning a `DeclaredPath` of its type, and
    each array whose elements have an ordered member gets one under
    `elements()`, whose methods are the members (`ElementMember`). A
    path, member or array the field does not declare has no method, a
    value of another type does not compile (`PathValue`), and `and()`
    after a condition gives the same array's members, so a member of
    another array cannot be given. A method is named after the path's
    keys (`$.visits[*].at` is `visits_at()`); `names = { "key": word }`
    names a key the rule cannot. `paths = { "$.name": String, "$.vip":
    bool }` declares a path for equality alone: its type is any
    `JsonScalarType` (a `JsonPathType` or `bool`), it adds nothing to the
    field's options, so no stored or derived byte changes, and its
    `DeclaredPath` (kind `EqualityPath`, where an `ordered` path's is
    `OrderedPath`) has `eq`, `is_null` and `selector`; an ordering of it
    does not compile (`OrderedPathKind`). A path under both keys is a
    compile error. An element-scoped condition compares ordering terms,
    so `elements()` has ordered members only. The field reference has a fifth type
    parameter, the field's paths (`DocumentPaths`); a field that declares
    none has `TextPaths`. A field reached through an outer record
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
  - **New public items.** `index::json::JsonTarget`, which seals a document under
    options; `index::json::JsonQueries`, which converts each operand into the
    field type's query type; `index::json::JsonElementsQuery` and
    `index::json::JsonPredicateQuery`, the typed element and predicate operands;
    and `field_reference::json`, the query types: `DeclaredPath`,
    `ArrayElements`, `ElementMember`, `DocumentPaths`, `ElementArray`,
    `TextPaths`, `JsonPathType` and `PathValue` among them.

- **A value passed by value is sealed without a copy** (#1687). Sealing
  a value took a copy of it when the target had no owned form of its own.
  Both copies were wiped, so nothing leaked, but the copy was not needed.
  - A `JsonDocument` field marked `#[stash(json(..))]` moves the document
    out of the `JsonPlaintext` into the seal
    (`JsonTarget::json_owned_encryption`), as `encrypt_into` already did.
  - A derived `plaintext = T` record with exactly one field derived from
    the plaintext has its own `owned_encryption`. It moves the value into
    the owned form of that field's target. So a record whose one field is a
    `StackCipherText` seals the value with no copy. When the record's
    context cannot be stored, or its indexes are refused, the value is
    wiped. A record with two or more such fields is unchanged.
  - Three items for generated and binding code, hidden from the docs:
    `Encryption::storing` in `Owned` mode (requires `S: Zeroize`, and
    wipes the value when the context cannot be stored),
    `Encryption::refused_wiping` (requires `S: Zeroize`), and
    `Encryption::over_json_plaintext`, which turns an owned description of
    a `serde_json::Value` into one of a `JsonPlaintext` by moving the
    document across. No item returns the document to its caller.
  - The stored bytes do not change. A target with search terms keeps its
    behaviour.

- **`Error::Input`: a refusal of the caller's input** (#1459). A field
  field reference's JSON query whose input has the wrong shape, and a data plan run
  through `dynamic::Planned` whose source does not fit it, now fail with
  `Error::Input`, which holds the dynamic interface's error. Its message,
  code (`stack_encrypt::dynamic_source`, `stack_encrypt::dynamic_predicate`
  and the rest) and payload (`reason`, and `field`, `construct` and `at`
  where it has them) are that error's, so a refusal reports the same way
  on both paths. They used to be `Error::Other`, whose code
  (`stack_encrypt::other`) a caller could not tell from an engine fault.
  The error type is now public without the `dynamic` feature too, as
  `stack_encrypt::error::refusal::Error` and `error::refusal::Reason` (the same types as
  `dynamic::Error` and `dynamic::Reason`). This module's own bug
  (`Internal`) and a target resolver's own failure stay `Error::Other`.
- **Two more records derive** (#1661). The owned derives did not accept
  these shapes, and the removed derives did:
  - A `plaintext = T` record can have a `struct = ..` record as a field.
    The caller's context extends each of the inner record's fields.
  - A record with `context_type = NonEmpty<T>` can have a ciphertext or a
    term as a field.
- **The JSON targets implement the owned traits** (#1660). The plaintext
  is `index::json::JsonPlaintext`, which holds a `serde_json::Value` and wipes it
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
  implements the new trait `context::ContextFromField`.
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
    `context::StoredContext<T>`, in place of
    `RequiredContext<NonEmpty<T>>`. A caller passes a `NonEmpty<T>`.
    Generic code names the input as
    `ContextInput: AcceptsContext<Value = NonEmpty<T>>`.

- **`index::json::JsonPlaintext`, a JSON document as one ciphertext** (#1636).
  `JsonPlaintext` holds a `serde_json::Value` and wipes it when it is
  dropped. Build one with `JsonPlaintext::from(value)` or
  `JsonPlaintext::parse(text)`, which applies the strict checks of
  `index::json::parse_text`, and read it with `value()`. It is a single value to
  the cipher, so `keyset.encrypt(document)` returns one `SealedValue`, and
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
  - `dynamic::JsonPlaintext` is now this type, re-exported, so
    `dynamic::read_json` returns it. It gains `Clone`, `Zeroize`, a
    redacted `Debug`, `From<Value>` and `parse`.
  - ADR-0013 records the decision.
- **Field references** (#1486, #1590, #1596, #1600). `#[derive(EncryptTarget)]` on
  a `struct = ..` record emits one `FieldReference` per derived field. It is an
  associated constant named after the field in upper case:
  `EncryptedUser::EMAIL`. A field reference is `FieldReference<W, T, C, P>`. `W` is where
  the field sits: `field_reference::Root<R>` for a field of the record `R`, or
  `field_reference::Nested<W>` for one reached through a record field. `T` is the
  field's target type. `C` is the type of the scopes a query takes:
  `NoScope`, one `Scope<U>`, or `context::Scopes` for a field of a nested
  record.
  `P` is the type a query takes: `field_reference::TakesAny`, or `field_reference::Takes<V>`
  for a field marked `#[stash(query = V)]`.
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
    `field` (`field_reference::Holds`). A row whose field is `None` stores nothing
    to match.
  - An inner record may list a scope of its own, such as
    `scope(field = "tenant")`. The query then takes one scope for each
    record that lists one, outermost first. The new `Scope::scope`
    chains them: `.scope(Scope::new(outer).scope(inner))`
    (`field_reference::JoinScope`). The chain returns the new `context::Scopes`,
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
  - A query from a field reference derives under the declaration the derive wrote,
    so it is the stored term. No plan is written by hand beside the
    record. A method takes its value by value, and a string literal as
    it is (`QueryInput`). The query's value is wiped when it is derived,
    refused, or dropped. `assert_context!` takes a field reference, and
    `FieldReference::contexts()` is the record's contexts narrowed to the field.
    A tuple field has no field reference.
- **Tuples of terms answer a query too** (#1596). The field reference of a field
  typed `Encrypted<(EqualityTerm, MatchTerms)>` answers `eq` and
  `matches`. The query uses the one term that answers the operator. `OreBlockTerm` implements `LabelledTarget`, so a block ORE field
  is queried under its label.
- **`dynamic::Planned`, a value under a plan that is data** (#1486). A
  record under a `Plan`, or a query value under a `QueryPlan`, each a
  `ValueFrame`, is a target in the owned API's sense. `StackCipherText`
  implements `EncryptTarget<Planned<Plan, ValueFrame>>`. `QueryTerm`
  implements `EncryptTarget<Planned<QueryPlan, ValueFrame>>`.
  `Planned<Plan, StackCipherText>` implements `DecryptSource<ValueFrame>`.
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
- `ValueFrame` implements `Zeroize`. `dynamic::query_term` takes any
  `K: 'static`, as `record::encrypt_with` does. The key source's bounds
  apply when the pending is awaited, not when the term is described.

### Breaking

- **Modules are grouped by what they contain.** The code is the same. Only
  the paths have changed. The names at the crate root are the same, so code
  that uses them needs no change. These paths have moved:
  - `cipher::Error` is now `error::Error`. `refusal` is now
    `error::refusal`.
  - `descriptor` is now `context::descriptor`. `contexts` is now
    `context::display`. `testing` is now `context::testing`.
  - The context types and inputs in `target` are now in `context`. They
    are these:
    - `AcceptsContext`, `AeadContext`, `AllowsNoContext`, `Bind`,
      `BindPart`, `CallerContext`, `CheckedInput`, `ContextFromField`
    - `ContextInput`, `DeclaredContext`, `DeclaredScopes`,
      `ExpectedContext`, `Extends`, `NoBind`, `NoCallerContext`, `NoScope`
    - `OptionalContext`, `Parts`, `RequiredContext`, `ScalarContext`,
      `Scope`, `ScopePart`, `Scopes`, `StoredContext`, `StoredParts`
  - `blob` is now `value::blob`.
  - `cipher::SealedValue` and `cipher::StackCipherText` are now in
    `sealed`. `cipher::LeafBytesError` is now `sealed::SealedValueError`.
    The items of `target::transcode` are now in `sealed`.
  - `keyset`, `audit` and `credential` are now `cipher::keyset`,
    `cipher::audit` and `cipher::credential`.
  - `target::CipherRef`, `target::PendingFuture`, `target::Request` and
    `target::Responses` are now in `cipher`. `target::Pending` is at the
    crate root only, as `Pending`.
  - `sem` is now `index`. `json` is now `index::json`.
  - `#[derive(EncryptTarget)]`, `#[derive(DecryptSource)]` and
    `predicate!` now name only the hidden module `__private`.

- **The re-exports `Aad` and `AadPiece` are removed.** They were deprecated
  names for `Context` and `ContextPiece`, which are still re-exported. Use
  those.

- **A plan is read with `Plan::from_frame`.** Three paths have moved too.
  The code is the same. Only the names and the paths have changed.
  - `dynamic::record::plan(frame)` is now `Plan::from_frame(frame)`.
    `dynamic::record::plan_with(frame, resolver)` is now
    `Plan::from_frame_with(frame, resolver)`. `Plan` is at
    `dynamic::Plan` and `dynamic::record::Plan`, as before.
  - `plan::IntoLabel` is now `dynamic::IntoLabel`. The trait needs the
    `dynamic` feature, because only the dynamic interface uses it. The
    `plan` module keeps `PlanError`.
  - The module `dynamic::planned` is now `dynamic::record::planned`.
    `Planned`, `QueryPlan`, `FieldHandle`, `DynamicQuery` and `QueryValue`
    are still at `dynamic::`, so code that uses those paths needs no
    change.

- **A `SealedValue` decrypts only into a type that is built from one scalar**
  (#2009). `OpaqueDecode` was implemented for every `Decrypt` type that is
  `Zeroize`. So `keyset.decrypt::<Vec<String>>(ciphertext)` compiled,
  requested a key, decrypted, and only then failed with
  `Error::OpenedType`. That call could never succeed, because a ciphertext
  contains one scalar. `OpaqueDecode` is now bounded on Vitamin C's
  `ScalarTarget`, so such a call does not compile.
  - The bound applies to `keyset.decrypt`, `keyset.decrypt_with_context`,
    `T::decrypt_from(ciphertext, ..)`, and a `SealedValue` field of a derived
    record.
  - Still accepted:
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
  - No longer accepted:
    - a `Vec` of anything but bytes
    - a `HashMap` or a `BTreeMap`
    - a struct that derives `Decrypt` with named fields
    - a newtype, a `Protected`, or an `Option` of one of those
  - A type of your own is accepted when it is built from one scalar. The
    type must also implement `Zeroize` and `Send`, and be `'static`. A
    `'static` type borrows no data.
  - You cannot implement `ScalarTarget` directly. A type is a
    `ScalarTarget` when it is built from one scalar. The compiler derives
    that from how the type decrypts.
  - The compile error names the type that you wrote, such as
    `Vec<String>`. The error says what one `SealedValue` decrypts into, and
    what to use for the other types.
  - A sequence, a map, or a struct is stored as a tree of encrypted
    scalars: a `StackCipherText`. Decrypt one with `keyset.decrypt_tree`.
  - A column of ciphertexts is a `Vec<SealedValue>`. A `Vec<SealedValue>`
    still decrypts into a `Vec` with `Vec::<T>::decrypt_from`.
  - No stored byte changes. Every ciphertext that decrypted before still
    decrypts into the same type.

- **An error about input that is not an object names the kind of value
  and the row** (#1985). The input is a plan, a field spec, a record to
  encrypt, or a stored record. A field spec is the entry in a plan that
  describes one field. Before, the engine refused each one with the reason
  `not_an_object` and no more detail. Most of those errors named no field
  and no row.

  To upgrade, add `..` to a match that names every field of `Error::Plan`,
  `Error::Source`, or `Error::Record`. `Error::Plan` has a new `found`
  field. `Error::Source` and `Error::Record` have new `row` and `found`
  fields. The existing reason codes keep their names. The two new codes
  are `not_a_frame` and `source_failed`.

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
    Before, the error named no field. A typed null is a null that records
    a type.
  - A value that returns an error of its own while the engine reads it
    gets the new `Error::SourceFailed`. An example is a JSON document that
    is nested too deep. The code is `stack_encrypt::dynamic_source_failed`.
    The reason is `source_failed`. Before, the reason was `not_an_object`,
    and the error named no field.
    - The error names the row that the engine was reading, and the field
      whose value the engine was writing. An error between two fields
      names no field. An error between two rows names no field and no row.
    - The value's error is the cause, and `source()` returns it. The
      message leaves the cause out, and `Debug` prints the cause as
      `SourceError(..)`, because the text of the caller's error can
      include the value.
  - The message of an `Error::Source` names the input that the reason is
    about. Before, every such message started with `record source does not
    fit the plan`. Now the message starts with one of these:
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
    does not match the plan`. Before, that message started with `stored
    record does not fit the plan`.
  - The message of an `Error::SourceFailed` starts with `a value in the
    record to encrypt returned an error while it was read`. The row and
    the field follow. For an error that names no field, the message starts
    with `the record to encrypt`.

- **The `vars` of a `match` query that are not a JSON object get the new
  reason `json_vars_not_object`** (#1987). Before, the reason was
  `json_input`. The error had no more detail. `json_input` is the reason
  for any input that a JSON operator does not take. To upgrade, change
  code that compares the reason with `json_input` for this case.
  - The error names the field.
  - The payload field `found` is the kind of value that the vars are,
    such as `"array"`, `"uint64"`, or `"null"`.
  - The message for vars that are null is
    `the vars of the match are null, not a JSON object`. The field
    follows.
  - The engine refuses the vars before it reads the predicate.
  - Only the dynamic path can get vars that are not an object. A field
    reference always builds an object.

- **`dynamic::ValueFrame` is removed. The engine reads a plaintext as a
  borrowed `Frame` and keeps one as vitaminc's `OwnedFrame`** (#1955).
  `dynamic::frame` re-exports both from vitaminc. A `Frame` is one value's
  transport frame, checked and borrowed from bytes the caller keeps. An
  `OwnedFrame` is a buffer, wiped when it drops, that holds exactly one
  frame: what a record or a target opens into, and a value an async call
  holds. What changes for a caller:
  - Replace `dynamic::ValueFrame` with `dynamic::frame::OwnedFrame` where a
    value is kept, and read bytes a host hands over with
    `dynamic::frame::Frame::parse(&bytes)`, which borrows them with no
    copy. `ValueFrame::from_bytes` and `ValueFrame::check` are gone:
    `Frame::parse` accepts and refuses the same frames, and
    `OwnedFrame::from_buffer` keeps a `Buffer` that holds one.
  - `OwnedFrame::of` writes any source, `frame()` lends the frame, and
    `into_buffer()` hands back the `Buffer`. `kind`, `is_null` and
    `elements` are on `Frame` (`owned.frame().kind()`); `elements` lends
    each element as a `Frame` with no copy. `risky_ref` and `into_inner`
    are gone: read the bytes with `frame().as_bytes()`.
  - An `OwnedFrame` has no `==`. Compare `a.frame() == b.frame()`, in
    constant time.
  - `TargetResolver::encrypt` and `TargetResolver::query` take the
    plaintext as `Frame<'_>`; `decrypt` still resolves to an `OwnedFrame`.
    An implementation reads `plaintext.kind()` and walks `plaintext` as
    before.
  - `dynamic::read_json` takes a `Frame<'_>`. `IntoLabel` is implemented
    for `Frame<'_>` and `&OwnedFrame`.
  - `FieldHandle`'s operator methods take a `dynamic::QueryValue`: an
    `OwnedFrame`, a `&OwnedFrame` or a borrowed `Frame`. The trait is
    sealed, because a query holds its value until the term is derived, so
    only a value whose bytes are wiped is accepted. Write any other value
    into a frame first with `OwnedFrame::of`. `DynamicQuery` takes the
    value as a third type parameter, `V`, which defaults to `OwnedFrame`.
    A borrowed `Frame` is queried with no copy.
  - `Planned` is a target over an `OwnedFrame` or a borrowed `Frame`: a
    record under a plan encrypts to the stored row, and a query value to
    its term, from either. `Planned` is `Zeroize` for those two values
    alone: an owned frame is wiped, and a borrowed one is its owner's to
    wipe. Before, `Planned` was `Zeroize` for any value that is `Zeroize`,
    so a bound such as `Planned<P, V, R>: Zeroize` with another `V` no
    longer holds.
  - `ValueFrame::from_bytes` returned `FromFrameError::Frame`;
    `dynamic::FromFrameError` is removed.
  - `dynamic::Modeled`, `dynamic::Opening` and `dynamic::Children`, the
    sinks behind `ValueFrame`, are removed. `OwnedFrame::sink()` (from
    `Decrypt`) is the sink a ciphertext opens into, and it writes the
    whole value into one buffer.
  - A zeroized `OwnedFrame` holds the plain null. It used to hold no bytes
    and walk as an error.
  - No stored byte, frame byte or wire name changes.

- **The engine no longer keeps its own list of the value types it
  accepts; each index says which kinds it takes** (#1918). What changes:
  - **A field can be declared `"uuid"`.** `dynamic::ValueKind::Uuid` is a
    new kind, named `"uuid"`: sixteen bytes under vitaminc's UUID logical
    type. A `uuid` field is sealed, opened and refused like any other
    typed field: it holds a UUID and nothing else, and a `bytes` field
    does not hold a UUID. Its null can be sealed (`"null": "sealed"`) as
    long as a value. It takes an equality index, whose term is the one
    `recipher-normalize` gives a UUID and never matches the same sixteen
    bytes as a byte string. It takes no order index and no match index:
    a plan that asks for one is refused with `index_not_admitted`. A
    `match` on `ValueKind` that lists every variant needs a `Uuid` arm.
  - **A UUID in an untyped or passthrough field is stored.** It was
    refused when the source was read. It is sealed, or carried, in the
    `0xF3` envelope it arrived in, and opens to the same bytes.
  - **A logical type this build does not know is carried as it is.** An
    untyped field seals it and a passthrough carries it, and each opens to
    the bytes it was written as. It has no `ValueKind`, so no typed field
    holds it and no index takes it, as before.
  - `ValueFrame::check` and `ValueFrame::from_bytes` refuse only a frame
    that is not one value, or a scalar its logical type does not admit (a
    date out of range, a UUID that is not sixteen bytes). Which values a
    field takes is its declared kind's and its indexes' rule, checked
    when the record is split.
  - **`FromFrameError::Value` is removed.** The frame parse refuses a
    scalar its logical type does not admit, so `from_bytes` refuses it as
    `FromFrameError::Frame`, as `check` already did. A `match` on
    `FromFrameError` loses its `Value` arm.
  - `admits` takes a kind, not a value. The order indexes refuse bytes and
    a UUID in one place.

  No stored byte or frame byte of a value accepted before changes.

- **A timestamp keeps the unit the host wrote it in** (#1846). A
  `ValueFrame` no longer rewrites a timestamp in seconds, milliseconds or
  microseconds to nanoseconds. A passthrough field now stores exactly the
  bytes the host sent, and opens to them. A sealed timestamp is unchanged:
  `recipher-aead` seals every unit as the same instant in nanoseconds,
  so the leaves and terms are the bytes they were. Rows stored before
  this change still open.

- **`KeysetCipher::equality_term`, `match_terms`, `ore_term`,
  `ope_term`, and `ore_block_term` are no longer public** (#1760). Each
  method built one term on its own, outside the target path and the
  query path, and copied its target's code. A query built with one of
  them was not tied to the field it searched. Not all query terms are
  the same as the stored terms. With `MatchOptions::short_words` on, the
  `match_terms` filter of "Mike Ng" misses "Mike Nguyen".

  A query must be built in the same domain as the stored term it
  searches. A field reference does this: it builds the query under the
  field's own context and options. A term does not have to share its
  ciphertext's context. A type that needs that ties the two together, as
  an EQL type does with its one context field.

  To upgrade, build each term one of two ways:
  - **To store a value**, encrypt it into a derived record with a field
    of the term type, or run `target::indexed` over it. Use
    `EqualityTerm` for `equality_term`, `MatchTerms<O>` for
    `match_terms`, `OreTerm<T>` for `ore_term`, `OpeTerm<T>` for
    `ope_term`, and `OreBlockTerm<T>` for `ore_block_term`. Encrypting
    the value into the bare term type gives the same term, with no
    ciphertext beside it. `OreTerm::inner()` and `OpeTerm::inner()`
    return the ciphertext the old methods returned. A target takes text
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

  `OreTerm<T>`, `OpeTerm<T>`, and `OreBlockTerm<T>` need `T: Zeroize`.
  The old `ore_term`, `ope_term`, and `ore_block_term` also took three
  types that are not `Zeroize`: jiff's `civil::Date` and `Timestamp`,
  and rust_decimal's `Decimal`. For these, convert the value to
  `value::Date`, `value::Timestamp`, or `value::Decimal` first. Or run
  the borrowed operation, as below, to read the value in place:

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
  way. The two routes give the same bytes. `target::ore_block` gives the
  block ORE term the same way. A block ORE term contains a random nonce,
  so its two routes give terms that compare equal, with the same left
  half. No stored byte changes.

- **`Index` and `Indexes` each gain a required method** (#1398). A field
  query now derives its terms through these methods.
  - `Index::query_operation` derives the term that a query of the index
    sends. `Index::operation` still derives the term that a stored value
    contains.
  - `Indexes::query_operations` derives the query term of every index in
    the set, in one batch.

  To upgrade:
  1. In each index you define, add `query_operation`. If the index sends
     the term it stores, return the same description as `operation`. If
     the index wraps another index, call that index's `query_operation`.
  2. In each set of indexes you define, add `query_operations`. Build it
     from each index's `query_operation`.

  Neither method has a default, on purpose. A default that returned the
  stored term would let an index that wraps a match index forward only
  `operation`. That index would compile. The index's queries would then
  send the stored value's tokens, and miss rows. No stored byte changes.

- **The JSON document read helpers moved to `eql_simulator`** (#1755).
  `JsonDocument` had four methods that copy, in Rust, what the database
  (EQL) does when your app reads part of a document. Production code does
  not call them, because the database does that work. The four methods are
  now functions in the module `stack_encrypt::eql_simulator`. The module is
  behind a new feature, `eql-simulator`. The feature is off by default. Use
  it in tests and examples that run without PostgreSQL.

  | Removed method | Replacement | What it copies |
  |---|---|---|
  | `doc.children(token)` | `eql_simulator::json_tree_children(&doc, token)` | `eql_v4.json_tree_children` |
  | `doc.subtree(tokens)` | `eql_simulator::json_tree_subtree(&doc, tokens)` | `eql_v4.json_tree_subtree(doc, tokens, 0)` |
  | `doc.find(token)` | `eql_simulator::find_by_token(&doc, token)` | How EQL finds the entry a token names |
  | `doc.node(slot)` | `eql_simulator::entry_row(&doc, slot)` | The row EQL returns for one entry |

  Pass the document first, then the method's argument. Each function
  returns what its method returned. To upgrade:

  1. Turn the feature on in your dev-dependencies:
     `stack-encrypt = { version = "0.4", features = ["eql-simulator"] }`.
  2. Change each call to the function in the table.

  No stored byte changes.

- **Seven `PlanError` variants that nothing raised are removed** (#1671).
  Only the plan builder and `plan::all` raised them, and both are gone,
  so no call returned them: `IdentityWithoutField`, `IndexNotDeclared`,
  `IndexOptions`, `MixedCiphers`, `NoContext`, `PassthroughIndexed` and
  `TargetWithVerbs`. `plan::all` raised `MixedCiphers`; the builder raised
  the other six.
  Their error codes go with them (`stack_encrypt::plan_identity_without_field`,
  `plan_index_not_declared`, `plan_index_options`, `plan_mixed_ciphers`,
  `plan_no_context`, `plan_passthrough_indexed` and
  `plan_target_with_verbs`). The other variants keep their codes. No
  `dynamic::Reason` is removed: a data plan with a passthrough beside
  another output, or with both outputs and a target, is still refused as
  `passthrough_with_outputs` or `outputs_with_target`. To upgrade, delete
  match arms that name a removed variant; `PlanError` is
  `#[non_exhaustive]`, so a wildcard arm already covers the rest. No
  stored byte changes.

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
    `.key_provider(FallbackKeyProvider::new(EnvKeyProvider, ProfileKeyProvider::for_detected_workspace()))`
    before `init()`. That builds the same cipher on a native target.
    `ProfileKeyProvider` exists on native targets only, so on wasm32 write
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

- **`CipherRef` is `Clone` and no longer `Copy`** (#1708). A reference to
  a keyset selected by name, and not loaded yet, keeps the name. Call
  `.clone()` where a `CipherRef` was copied. Code that passes `&cipher` or
  `&keyset` to an entry point does not change. `CipherRef::keyset_id()`
  returns `None` for a keyset that is not loaded yet, unless it was
  selected by its id.

- **A plaintext is read in place, and no longer needs `Clone`** (#1734).
  One value that feeds a ciphertext and several terms is not copied.
  - A sealed or indexed plaintext is bounded by `Encrypt + EncryptRef`,
    where it was `Encrypt + Clone`. `EncryptRef` means `&T: Encrypt`.
    vitaminc's types and its derive provide it. A type with only a
    by-value `Encrypt` impl must add `impl Encrypt for &T`.
    `stack_encrypt::EncryptRef` is a new re-export.
  - `Encryption::zip` takes a borrowed description as its second
    argument, and runs it first. The outputs keep their written order.
  - `target::ShareSource` is removed. `target::ConsumeSource` stays for
    `passthrough` only.
  - `dynamic::ValueFrame` and `index::json::JsonPlaintext` are no longer `Clone`.
  - A call on a keyset that is not loaded yet keeps no borrow of the
    plaintext. The call keeps what it derived without the keyset: a
    term's normalized form or order encoding, wiped on drop. A borrowed
    JSON document is the one plaintext that is copied. That copy is made
    once, and wiped.
- **An operation in `Owned` mode wipes the value it is handed** (#1734).
  `ciphertext` dropped a value whose context was refused without wiping
  it. A match term dropped every value it was handed without wiping it.
  Both wipe the value now, as every other operation does.
  - `ciphertext`, `equality`, `matching`, `ore`, `ope`, `ore_block`, and
    `indexed` are bounded by the new `target::WipeSource`, where they
    were bounded by `SourceMode`. `Borrowed` implements it for every
    plaintext. `Owned` implements it for a plaintext that is `Zeroize`.
    So a value sealed or indexed in `Owned` mode must be `Zeroize`.
  - `Index::operation` and `Indexes::operations` are bounded by
    `WipeSource`. An `Index` implemented outside this crate changes
    `M: SourceMode<'s, S>` to `M: WipeSource<'s, S>`.
  - A query's value is handed to its index by value, so it must be
    `Zeroize` too. Every query value this crate and `eql-bindings`
    accept already is.
  - A JSON document keeps its own guard and needs no `Zeroize`.
    `json_terms` and `json_document` stay bounded by `SourceMode`.
  - `Encryption::zip` is bounded by `WipeSource` too. While its argument
    reads an owned value, `zip` holds the value in a guard. If a reader
    panics, the value is wiped as the stack unwinds. A match term guards
    the value it reads in the same way.
- **An order index is bounded by vitaminc-ore's `Orderable`** (#1734).
  `sem::Orderable` and `op::Ordered` are removed. `stack_encrypt::Orderable`
  re-exports vitaminc-ore's trait, and its table is vitaminc-ore's.
  - It covers the integers of 16 bits and wider, `f32`, `f64`, `String`,
    `&str`, and `value::Date`, `value::Timestamp`, and `value::Decimal`. It
    covers a reference to each. It does not cover bytes, an 8-bit integer,
    or a `bool`.
  - An order term, an order index, or an ordering operator over bytes does
    not compile. Before, `OreTerm<Vec<u8>>` compiled, but no ordering
    operator answered it. Its term revealed the order of the rows.
  - To upgrade a record with an order index on bytes, remove the index.
    Rows stored before stay readable. Opening reads only the ciphertext
    and ignores the stored order term, so name the field
    `StackCipherText`, or `Encrypted<..>` over the terms it keeps.
  - `KeysetCipher::ore_term`, `ope_term`, and `ore_block_term` no longer
    take bytes. They take a reference such as `&String` or `&str`, as well
    as a value.
  - An order index reads its value in place, so it is bounded by
    `Orderable + EncryptRef`. A target or a query value of it is also
    `Zeroize` and `'static`.
  - A data plan still accepts an order index on bytes, and derives its term
    as before. Stored rows and the conformance corpus do not change.
  - The JSON index derives a string leaf's OPE term from the document in
    place, and a data plan derives a text field's order term from the
    frame in place. Each copied the text before.
- **`value::Date`, `value::Timestamp`, and `value::Decimal` are vitaminc's
  types** (#1734). Stack Encrypt's own copies are removed. The stored
  format is unchanged.
  - Build a `Date` from a jiff `civil::Date`, a `Timestamp` from a jiff
    `Timestamp`, and a `Decimal` from a rust_decimal `Decimal`, with
    `new` or `From`. Read one back with `to_jiff` or `to_decimal`.
  - These are removed: `Date::from_days_since_epoch`,
    `Date::days_since_epoch`, `Timestamp::new(seconds, nanoseconds)`,
    `Timestamp::seconds`, `Timestamp::nanoseconds`,
    `Decimal::new(mantissa, scale)`, `Decimal::mantissa`,
    `Decimal::scale`, and `value::RangeError`.
  - `Timestamp::new` returns `value::OutOfRange` for an instant that jiff
    1.0.0 can make before its own minimum. `Date::new` and `Decimal::new`
    cannot fail.
  - None of the three is `Clone`.
  - The `jiff` and `rust_decimal` features are on by default, and the
    `dynamic` feature turns both on. With one off, its types do not
    exist. A build with `default-features = false` must name them.
- **The tree entry points return a `Pending`** (#1705), so they can take
  audit metadata like every other call. `KeysetCipher::encrypt_tree`,
  `KeysetCipher::decrypt_tree`, and `StackCipher::decrypt` were
  `async fn`s. `.await` on them works as before. To migrate:
  - Code that used the result as a `Future` (`tokio::spawn`,
    `futures::join!`) calls `.into_future()` on it first.
  - Awaiting a `Pending` on a native target needs the key source to be
    `Sync`, as the scalar and plan entry points already did. Generic code
    over the key source adds `K: Sync`.

- **`PendingStackCipherText::seal` is removed** (#1705). Once `seal`
  returned a `Pending`, it was the same function as `into_pending`. Call
  `into_pending(cipher, context)` instead, with the same arguments. Await
  the result as before. `KeysetCipher::encrypt_tree` plans and seals in
  one call.

- **Stack Encrypt now uses vitaminc 0.10, clww-ore 0.8 and ore-rs 0.12.**
  The two order scheme releases only move to vitaminc 0.10: no order term
  changes. vitaminc 0.10 is a breaking release, and three of its changes
  reach callers of this crate.
  - **The `chrono` feature is now `jiff`.** vitaminc 0.10 takes dates and
    timestamps from the `jiff` crate, because `chrono` is marked
    unmaintained (RUSTSEC-2026-0543). To upgrade:
    - Enable the `jiff` feature in place of `chrono`.
    - Convert a `value::Date` to and from `jiff::civil::Date`, in place
      of `chrono::NaiveDate`. Every jiff date converts.
    - Convert a `value::Timestamp` to and from `jiff::Timestamp`, in
      place of `chrono::DateTime<Utc>`. `Timestamp::try_from` refuses one
      instant: jiff 1.0.0 can make an instant up to one second before its
      own `Timestamp::MIN` when it parses text with a UTC offset, and that
      instant has no encoding.
  - **Dates and timestamps must be in years -9999 to 9999.** The range
    was years -262143 to 262142. The new range is jiff's, and every
    language's binding uses it, so a value one binding encrypts, every
    binding can decrypt. The exact limits:
    - dates from `-009999-01-01` to `9999-12-31`;
    - timestamps from `-009999-01-02T01:59:59Z` to
      `9999-12-30T22:00:00.999999999Z`.

    Encrypting a date or timestamp outside the range is refused, and so is
    building a `value::Date` or `value::Timestamp` outside it
    (`RangeError::Date`, `RangeError::Timestamp`). The stored format is
    unchanged: a value in range has the same ciphertext and the same terms
    as before. A row stored earlier with a date or timestamp outside the
    range still passes authentication, but no longer decrypts: its leaf
    no longer reads, so it is refused as `Error::Aead`, the error a damaged
    ciphertext gets. A clearer error needs a change in vitaminc, which
    cipherstash/vitaminc#630 tracks. PostgreSQL's `date` and `timestamptz`
    allow years after 9999, so check before you upgrade if you might have
    stored one.
  - **`RangeError::LeapSecond` is renamed `RangeError::Nanoseconds`.**
    jiff has no leap seconds, so the error now says only what is wrong:
    `Timestamp::new` was given nanoseconds of one second or more.

- **An index run over a `ValueFrame` refuses a value as `Error::Input`**
  (#1459). An `IndexSpec` run directly over a `ValueFrame` it has no term
  for (a boolean under equality, a container under ORE) failed with the
  dynamic `Error::Term` boxed in `Error::Other`. It is now in
  `Error::Input`, matched as `Error::Input(refusal)` with
  `refusal.as_ref()` the `dynamic::Error::Term`, and its code is
  `stack_encrypt::dynamic_term` rather than `stack_encrypt::other`.
- **The structural API is removed** (#1661, #1662). Stack Encrypt had two
  ways to encrypt a record and two ways to query one. The owned API stays:
  `EncryptTarget`, `DecryptSource`, `EncryptInto`, `DecryptFrom`, field
  references, and `dynamic::Planned` for a plan that is data. These are gone:
  - The traits `EncryptFrom` and `DecryptInto`, the derives
    `#[derive(EncryptFrom)]` and `#[derive(DecryptInto)]`, and the calls
    `encrypt_as` and `decrypt_as`.
  - The plan builder and the chain: `plan::Plan`, `Plan::context`,
    `Plan::fields`, `Plan::value`, `build()`, `plan::pick`, `FieldRef`, `FieldsBuilder`,
    `FieldValues`, `Fields`, `Field`, `FieldSchema`, `ValuePlan`, `Typed`,
    `Stored`, `Laid`, `Runs`, `Opens`, `cipher.encrypt(&value)` with
    `.context`, `.with`, `.fields`, `.using`, `.extend` and `.keyset`,
    `cipher.query(op, value)` with `.on` and `.via`, `cipher.open(record)`,
    and `plan::all`. The `plan` module keeps `PlanError` and `IntoLabel`.
  - `target::Layout`, `target::JoinContext`, and tuples of targets such as
    `(StackCipherText, EqualityTerm)`.
  - `op::DefaultIndex`. Only the chain read it. A field's target type
    names the index that answers an operator (`op::Answers`), and a plan
    that is data reads `dynamic::Op::answered_by`.
  - The JSON targets no longer open to a `serde_json::Value`. They open to
    an `index::json::JsonPlaintext`, which is wiped when it is dropped.

  To upgrade:

  | Removed | Replacement |
  | --- | --- |
  | `keyset.encrypt_as(&value, context)` | `value.encrypt_into_with_context(&keyset, context)`. The plaintext is passed by value and must be `Zeroize`, so a `&str` becomes a `String`. |
  | `cipher.decrypt_as(stored, context)` | `P::decrypt_from_with_context(stored, &cipher, context)` |
  | `#[derive(EncryptFrom, DecryptInto)]` | `#[derive(EncryptTarget, DecryptSource)]`, with the same `#[stash(..)]` attributes. The plaintext type derives `Zeroize`. A `struct = ..` record seals every plaintext field or marks it `#[stash(passthrough)]`. |
  | `cipher.encrypt(&value).context("a/b")` | `keyset.encrypt_tree(&value, &Label::parse("a/b")?)` |
  | `cipher.encrypt(&value).context(c).with((Equality, Ore))` | `value.encrypt_into_with_context::<Encrypted<(EqualityTerm, OreTerm<u32>)>, _>(&keyset, c)` |
  | `Plan::context("users").fields()..build()` and `.using(&plan)` | A derived record, `#[stash(struct = User, scope = "users")]`. A program whose declaration is data parses it with `dynamic::Plan::from_frame` and runs `dynamic::Planned::new(&plan, value)`. |
  | `cipher.query(op::Eq, value).on(&plan)` | The field's reference: `EncryptedUser::EMAIL.eq(value).encrypt(&keyset)` |
  | `cipher.open(record).using(&plan)` | `P::decrypt_from(record, &keyset)` |
  | `plan::all((a, b))` | `a.zip(b)` on two `Pending` values, or `Pending::all`. Both wipe the plaintext a decrypt recovered if a later item fails. |
  | A hand-written `impl EncryptFrom<S> for T` | `impl EncryptTarget<S> for T` with `type ContextInput = RequiredContext<CallerContext>`, and `DecryptSource` in place of `DecryptInto` |

  A typed JSON query, `cipher.query(op::Contains, ..).on(&plan)` and
  `op::AtPath(..)`, is the document field's reference query: see "Typed JSON
  queries from a field reference", above.

  What has no replacement yet:
  - **Naming another index for a query** (`.via(index)`). A field reference
    answers through the index its field's type declares.
  - **A keyset chosen by name on a call** (`.keyset("tenant")`). Load the
    keyset first, with `cipher.keyset(..)`.

  Notes for a hand-written target and for two kinds of record:
  - `DecryptField` and `Decryptable` stay. A hand-written target that is a
    record field implements `DecryptField` through `DecryptSource`.
  - A record that is generic over a lifetime needs `'a: 'static`, because
    `EncryptTarget` requires `Self: 'static`.
  - A field whose type is a derived `plaintext = T` record has no field reference
    method, because the derive writes no `op::Answers` for the record.
    Implement `op::Answers` and `op::LabelledTarget` for the record by
    hand to query it.

- **`target::open` requires its plaintext to be `Zeroize`** (#1666). Its
  output is recovered plaintext, and a `Decryption::zip` or
  `Decryption::all` that holds it now wipes it when a later leaf fails. A
  `DecryptSource<P>` already requires `P: Zeroize`, so a hand-written
  target that calls `open` for its own plaintext type is unaffected. A
  caller that opens a type that is not `Zeroize` wraps it in one that is,
  or implements `Zeroize` for it.
- **The JSON index answers no typed operator through `Supports`** (#1459).
  `Json`'s `Supports` impls for `op::Contains`, `op::ContainedBy` and
  `op::AtPath`, `JsonDocument`'s `Answers` and `LabelledTarget` impls, the
  `Input` impls of a path and a value, and `json::AtPathTerms` are
  removed. Only the removed query chain reached them; a field reference's
  JSON queries replace them. The operator types stay: the dynamic `Op`
  enum is generated from them.

- **A set of terms holds one index for each operator.**
  `Encrypted<Terms>` and a derived `plaintext = T` record now refuse a set
  that names one index twice, such as `Encrypted<(EqualityTerm,
  EqualityTerm)>`, or two indexes that answer one operator, such as
  `Encrypted<(OreTerm<u32>, OpeTerm<u32>)>`. The refusal is
  `PlanError::DuplicateIndex` or `PlanError::IndexOverlap`, when the value
  is encrypted and before any key is requested. The refused fields still
  show in the record's `contexts()`. The plan builder refused
  these sets, a plan that is data still does, and a field reference has no method
  for an operator that two indexes answer. Used directly as a target,
  such a set was accepted before.
  - A tuple of terms now has two or three terms. There are three
    families of operators (equality, match and the orderings), and
    `OreTerm`, `OpeTerm` and `OreBlockTerm` all answer the orderings, so
    every tuple of four or five terms holds two that answer one operator.
    `TermSet`, `Answers` and `LabelledTarget` are no longer implemented
    for those tuples, so a field such as `Encrypted<(EqualityTerm,
    MatchTerms, OreTerm<String>, OpeTerm<String>)>` is a compile error
    rather than a refusal every time it is encrypted. To migrate, keep
    one ordering term. A tuple of four or five indexes passed to
    `indexed` is unchanged.

- **A data plan field that names an EQL type takes a scope and a
  binding** (#1658). `dynamic::TargetResolver` now receives them:
  `encrypt` and `decrypt` take `parts: &DeclaredContext` after the label,
  and `query` takes `scopes: &DeclaredContext`. A resolver runs the type
  under the label, then those parts (`parts.clone().under(label)`), as
  the lowering runs a field with outputs.
  - Such a plan was refused with `TargetError::Extended`, at build time
    for an extended plan and at `with_bindings` and a scoped call. That
    variant and its code `stack_encrypt::target_extended` are removed.
  - The EQL value stores the label's column alone. Whoever reads it
    supplies the scopes and the bindings again.
  - `Plan::contexts()` and `Planned::contexts()` show a target field
    under the same parts as a field with outputs.
  - A document field's JSON operators and reads run under the same
    parts. `dynamic::query_term` derives a JSON operand under the label,
    then the plan's scopes, so a query finds the documents sealed under
    the same scopes. `dynamic::json_open` derives its selector or read
    key under them too, and opens each entry under the plan's bindings
    as well.
  - `dynamic::json_open` and `check_json_open` take a plan with a
    binding, where they refused one (`Reason::BindInQuery`): the entries
    were sealed under it. A query still refuses a binding.

- **`target::legacy` is removed** (#1488). It held two traits,
  implemented for every type, that gave the structural API a second
  call syntax. Their names were the same as the owned traits'
  `EncryptInto` and `DecryptFrom`, but they borrowed the plaintext. Use
  the owned traits, which take the plaintext by value. The entry "The
  structural API is removed", above, has the upgrade table.

- **`context::ExpectedContext` is no longer part of the API** (#1488). It
  is the check that a `#[stash(context_field)]` record runs on decrypt:
  the stored context must equal the one the caller expects, if the caller
  names one. It is now hidden from the documentation and from the lists
  of implementors in compile errors. It stays public only so that code
  the derives emit, and the EQL types in `eql-bindings`, can name it.
  Code that names it still compiles, but the type is outside semver and
  may change in any release.
  - To upgrade, do not name the type. For a record whose context field
    has type `C` and whose plaintext has type `P`, pass the
    `NonEmpty<C>` you expect, or `()` for no check, and let `Into`
    convert it: `P::decrypt_from_with_context(record, &cipher, expected)`.
    For no check, `P::decrypt_from(record, &cipher)` also works.

- **A data plan refuses an order index on bytes** (#1577).
  `dynamic::admits` no longer admits `ore`, `ope` or `ore_block` on a
  `bytes` field, so `Plan::from_frame` refuses the declaration with
  `index_not_admitted`. Go reaches the same check through the guest.
  Before, the declaration was accepted, each row stored an order term
  that anyone who held two rows could compare, and every ordering query
  was refused as `operator_not_answered`.
  - To upgrade, remove the index from the plan. A row stored with the
    term still opens under the new plan: opening ignores a stored term,
    and an index-only field, that the plan does not declare. The stored
    terms stay in the database until the row is written again.
  - The dynamic path no longer derives an order term of bytes, as the
    typed path does not. `IndexSpec::defines` reports no order term for
    bytes, and `dynamic::term` refuses one.
  - The conformance corpus follows. In `record-declarations-v1` the
    cases `type-bytes-ore`, `type-bytes-ope` and `type-bytes-ore_block`
    are now refused. `record-values-v1` no longer has an `unanswered`
    list. In `record-query-refusals-v1` the bytes field declares
    equality alone, and the six `*-on-bytes-order-index` cases are
    renamed `*-on-bytes`.
  - `tests/fixtures/stored_rows_v1.json` is not changed. Its `every_kind`
    plan declares an order index on two bytes fields. The test now opens
    those rows under the plan with the indexes removed.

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

- **Every operator is declared once, and `op::Supports` has one method**
  (#1279, #1318). The `op` module lists each operator with its type, its
  arity and its wire name; the dynamic enum `Op` (`dynamic::OpSpec` until
  now; the old name is removed, so rename it to `Op`), each type's
  `Operator::OP` and `Op::name` are generated from that list, so `op::Eq`,
  `Op::Eq` and `"eq"` cannot drift apart. `Leaf` gains `AT`, the operator's path form.
  - `Supports::check`, `verifier` and `admit` are one
    `prepare(&self, input) -> Result<Self::Verifier, Error>`, called once
    per query, when the query is awaited and before any keyset is
    resolved. A match query is prepared once and keeps its tokens as the
    verifier. An index outside this crate implements `prepare` in place of
    the three. `Operator::OP` and `Leaf::AT` are new, with `None` defaults,
    so an operator outside this crate needs nothing more.
  - What a query is refused for is written once, in the `sem` module, for
    a typed query and the dynamic path alike. So a typed query now
    refuses an equality or order query of text with no normal form, and
    block ORE text over its limit, before the keyset is resolved
    (#1321); the dynamic path already did. `Supports<Eq, S> for Equality`
    and `Answers<Eq, S>` need `S: Clone` for that check.
  - `op::Matches` has no case parameter: `Case`, `CaseInsensitive`,
    `CaseSensitive`, `op::MatchCase` and `PlanError::MatchCase` are gone.
    Case is the match index's configuration alone, for the stored filter
    and the query. Write `op::Matches` where you wrote
    `op::Matches.case_sensitive()`; a `MatchConfig` needs no `MatchCase`.
  - `dynamic::term` prepares its probe as `query_term` does, and the
    stored-term derivation no longer carries a query flag.
- **A field declares at most one index per operator** (#1233).
  `(Ore, Ope)` and `(Ore, OreBlock)` are refused when the plan is built,
  as `PlanError::IndexOverlap` on the typed path and `overlapping_outputs`
  on the dynamic one, before any key is requested; two match indexes were
  already one index twice (`DuplicateIndex`). `(Equality, Ore)` answer
  different operators and are allowed. The rule is a declaration's.
  `Encrypted<(OreTerm, OpeTerm)>` as a target, and a derived
  `plaintext = T` record with those two fields, are refused the same way
  (see "A set of terms holds one index for each operator", above). The
  combinator `indexed(..)` composed by hand with two order indexes still
  runs, since no query reads the second term. Each index declares the operators it answers once (`Equality::OPERATORS`,
  `Ore::OPERATORS`, …; `IndexSpec::operators` and `IndexSpec::answers`
  read them), and `Op::answered_by` has no priority between order indexes.
  A field that stored both order terms wrote the OPE one for nothing, and
  it told anyone who read the column how its values order.

- **Every part of a context is a scope or a binding** (#1487). Search terms
  derive under the query context, the scopes. The data key and the AAD
  derive under the stored context, the scopes then the bindings. A record
  with no binding stores exactly the bytes it stored before: the frozen
  vectors do not change.
  - A derived record lists the parts its caller supplies:
    `#[stash(struct = User, scope = "users", scope(tenant: u64), bind(row: u128))]`.
    The caller passes `Scope::new(tenant)`, `Bind::new(row)`, or
    `Scope::new(tenant).bind(row)`. A part the record does not list does
    not compile. The record's `ContextInput` is `RequiredContext<Parts<..>>`.
  - A part stored in the row is listed as `scope(field = "tenant")` or
    `bind(field = "id")`, in a `passthrough` field. The engine reads it from
    the plaintext on encrypt and from the row on decrypt. A reader may pass
    it to check it, and a mismatch is `ContextMismatch` before any key is
    requested.
  - `CallerContext` holds the scopes and the bindings apart, with `query()`
    and `stored()`. `AeadContext` is the stored context. An empty `Scope`
    or `Bind` is refused before any key is requested
    (`PlanError::EmptyComponent`).
  - The dynamic record grammar has a plan-level `"bind"` key, a list of
    parts. A query on a plan with a binding is refused, `bind_in_query`,
    before any key is requested. `dynamic::record::Plan::with_bindings` and
    `bindings` carry it. The key is reserved, so a field named `bind` is
    refused (`bind`), and so is a grouped part, since a binding part is a
    scalar. An empty binding is refused (`empty_binding`), and so is an
    explicit empty list.
  - A typed query carries no binding either: `.extend(Bind::new(..))` does
    not compile, and a binding inside a `CallerContext` or `DeclaredContext`
    is `PlanError::BindInQuery` when the query is awaited, before any key.
  - `CallerContext` is no longer an `IntoContext`: a context with a binding
    is two contexts, so a leaf takes `query()` or `stored()` by name, and a
    PRF or AEAD API is never handed one whole. `AeadContext` nests a binding
    as `CallerContext::extend` does. A JSON document seals under the stored
    context and derives its selectors under the query context, so a bound
    document is found by a query under the scopes.
  - `Contexts` and `CallContexts` show a `query context:` line and a
    `stored context:` line for a field with a binding, and one `context:`
    line otherwise. `assert_context!` states both as
    `field = { query = [..], stored = [..] }`. The placeholders say `scope`
    and `bind`: a plan's optional extension is `{scope?: CallerContext}`,
    which `context::testing::caller_scope()` states. `testing::extension()` is
    renamed to `caller_scope()`.

- **`OpaqueDecode` no longer requires vitaminc's `Decrypt` trait.** If you
  only name types that implement `OpaqueDecode`, nothing changes, because
  the trait is sealed. If your generic code is bounded on `P: OpaqueDecode`
  and calls `P::sink()` or another `Decrypt` method, add a `P: Decrypt`
  bound. The change lets `OpaqueBlob<T>` implement `OpaqueDecode`: a blob
  opens as a bytes leaf and is decoded afterwards, so it cannot implement
  `Decrypt`.
- **The record attribute `context = ".."` is now `scope = ".."`**. The
  value is
  the record's name, the first scope of each field's context, and the
  stored data does not change. Write `#[stash(struct = User, scope =
  "users")]`. The old spelling is a compile error that names the new one.
  The Go `context=` tag is not renamed yet.
- Repeated plan-chain `.extend(..)` calls now append parts in order, matching
  Go's `Cipher.Extend`, instead of replacing earlier extensions.
  `.extend(())` adds nothing, and grouped `NonEmpty` parts retain their grouping.
  Records written using the previous replacement behavior must still be opened
  with the final extension alone. Queries using repeated extensions now derive
  different terms and silently miss those old rows: they return no error. Keep
  the final extension alone for both reads and queries of old data, or re-encrypt
  and re-index it under the appended context. This does not migrate stored data.
- **stack-encrypt requires the vitaminc 0.9 crates (vitaminc-protected
  0.9.1), clww-ore 0.7 and ore-rs 0.11.** If your crate names a vitaminc type that stack-encrypt takes
  or returns, move it to vitaminc 0.9 too. No sealed bytes, terms, or stored
  formats change. Two parts of this crate's API change:
  - The re-exported frame codec, `stack_encrypt::dynamic::frame`, now writes
    into a `vitaminc_protected::Buffer`, not a `Vec<u8>`. A `Buffer` wipes each
    allocation it outgrows. `serde::to_vec` returns a `Buffer`, and
    `FrameWriter` writes into one. `Buffer` is re-exported as
    `stack_encrypt::Buffer`. `ValueFrame::into_inner` still returns
    `Protected<Vec<u8>>`.
  - The frame readers take a `ProtectedRef<'_, [u8]>` in place of a
    `&[u8]`: `dynamic::context`, `Plan::from_frame`, `Plan::from_frame_with`,
    `ValueFrame::from_bytes`, `ValueFrame::check`, `IndexSpec::from_frame`,
    and `op::Stats::from_frame`. Pass a `Buffer` or a `ValueFrame` with
    `.as_protected_ref()`, and a `Protected<Vec<u8>>` with
    `.as_protected_ref().as_deref()`. Bytes that arrive as a plain `Vec<u8>`
    or `&[u8]` go into a `Protected` first. The `Protected` wipes them. So a caller
    never reads the bytes with `risky_ref` to pass them to a reader. This
    needs vitaminc-protected 0.9.1. `AsProtectedRef` and `ProtectedRef` are
    re-exported from the crate root, and `ValueFrame` now implements
    `AsProtectedRef<'_, [u8]>`.
  - `ValueFrame::of` no longer names a repeated map key outside a
    passthrough. `ValueFrame::of` returns `DecodeError::Source` in place of
    `DecodeError::DuplicateKey(key)`, and the source error is
    `FrameWriteError::DuplicateKey`.
    The vitaminc 0.9 writer does not copy the key out of the frame, because
    the key is plaintext. A record source still reports `Reason::RepeatedKey`
    for the field.

- **`kms` takes its keyset types from `zerokms-keyset`** (#1779). stack-kms
  now depends on `zerokms-keyset` 0.3.4, the `recipher` crate renamed. So
  the field of `kms::InvalidKeyMaterialError` is now `zerokms_keyset::Error`
  (was `recipher::errors::RecipherError`), and `kms::GenRandom` and
  `kms::Iv` come from `zerokms_keyset::key`. Code that reaches these
  through `kms::` and never names `recipher` needs no change, except a
  `match` on the error: `zerokms_keyset::Error` is `#[non_exhaustive]`, so
  it needs a `_` arm. To migrate code that names `recipher`, see the
  stack-kms CHANGELOG.

### Added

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
  `stack_encrypt::context::testing` also has `required`, `optional`, `extension`,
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
- **Owned records: `#[derive(EncryptTarget, DecryptSource)]`** (#1483). A
  struct now encrypts field by field into a record type that declares its
  own layout. The crate docs' "Records" section and the derive crate's
  "Owned records" section show each form. The `tests/ui` cases pin the
  forms that are refused, with the error at the field.
  - With `#[stash(struct = User, scope = "users")]`, each field's target
    is given the context `("users", "<field>")`: the record's name, then the
    field's name. `#[stash(from = ..)]`
    names another source field, and `identity = ".."` sets the second part
    of the context, as on the structural derive.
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
    it. A caller's scope or row binding will be declared on the record, with
    attributes that are not built yet.
  - Records nest. The outer field's context extends the contexts of the
    inner record's fields.
  - A `#[stash(plaintext = String)]` record can be searched, for example a
    `SealedValue` beside an `EqualityTerm`. It can be a field of a `struct`
    record.
  - A `context_field` record stores its context, and decrypts under an
    `ExpectedContext`.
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
- **A `SealedValue` decrypts into a `Protected`.** `OpaqueDecode` now covers
  every `Decrypt + Zeroize` type, not only the `FromScalar` ones. So
  `keyset.decrypt::<Protected<String>>(ct)` and
  `Protected::<i32>::decrypt_from_with_context(ct, &keyset, ctx)` work, and
  the `Protected` wipes the plaintext when it is dropped. A target that is
  not a scalar, such as `Vec<String>`, now compiles too. Opening refuses it
  with `Error::OpenedType`.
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
  - `SealedValue` implements `Decryptable` and `DecryptField`, so it can be a
    record field.
- **`DeclaredScopes`** is the input of a `struct` record, whose fields have
  their own contexts. The caller passes no context. A record that contains
  the record, or a plan, passes the field's context, which extends each of
  the inner record's contexts.
- **`ExpectedContext<T>` is a `ContextInput`.** If the caller leaves the
  context out, the record decrypts under the context it stores, unchecked.
  If the caller passes a `NonEmpty<T>`, the stored context must equal it.
  - `DeclaredScopes` and `ExpectedContext` convert from the structural
    contexts, `DeclaredContext` and `CallerContext`. So do the
    `RequiredContext` wrappers of the core contexts. This is how a record
    field is given its context.
- **Owned collections: `EncryptInto` encrypts a `Vec<S>` into a `Vec<T>`,
  and `DecryptFrom` decrypts it back** (#1482). `Vec<T>` implements
  `EncryptTarget<Vec<S>>` and `DecryptSource<Vec<P>>` for any owned element
  target. For example, `vec![29i32, 34].encrypt_into::<Vec<SealedValue>, _>(&keyset)`
  needs no caller context, and `Vec::<i32>::decrypt_from(ciphertexts, &keyset)`
  decrypts the result.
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
    call for each keyset to decrypt it. An empty collection makes no call. The key
    source can still split a logical batch into several requests to its
    provider.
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
  one `SealedValue`, and a `Vec<Vec<u8>>` encrypts into a `Vec<SealedValue>`.** So
  `keyset.encrypt(vec![1u8, 2, 3])` and
  `Vec::<u8>::decrypt_from(ciphertext, &keyset)` now compile. The structural
  API and the Go SDK already encrypted byte strings this way.
  - `OpaqueEncode` is now implemented for every owned `Zeroize` type whose
    borrow is a Vitamin C `plaintext::Scalar`. A `Scalar` is a type that
    Vitamin C encrypts as a single value. `OpaqueDecode` is implemented for
    every `Zeroize` type that implements `FromScalar`.
  - Before this change, both traits were implemented for a list of types
    kept by hand. That list did not include the byte strings that Vitamin C
    treats as single values.
  - Your own type becomes an `OpaqueEncode` type if its borrow implements
    `Scalar` and the type implements `Zeroize`.
  - `u8` alone, and a `Vec` of any type other than `u8`, still do not encrypt
    into one `SealedValue`.
- **`ValueFrame` implements `PartialEq`, comparing frames in constant time.**
  Two frames are equal when their bytes are. So `34u32` and `34u64` are not
  equal. Two maps with their keys in a different order are not equal either. Frames
  of different lengths are unequal at once. The frame is now held in an
  `Equatable<Protected<Vec<u8>>>`. Until vitaminc-protected implements
  `ConstantTimeEq` for `Vec<u8>` (cipherstash/vitaminc#602), the bytes are
  compared through `TimingSafeEq`.
- **`OpaqueBlob<T>` encrypts a whole value as one `SealedValue`** (#1484).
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
  - A `Vec<OpaqueBlob<T>>` encrypts into a `Vec<SealedValue>`, one ciphertext
    per element, with every key requested together. An
    `OpaqueBlob<Vec<T>>` is one ciphertext.
  - There is still no `Serialize` fallback. A struct passed to `encrypt`
    without the wrapper does not compile. An `OpaqueBlob` of a type that
    does not implement `Zeroize` does not compile either.
  - `OpaqueBlob::encode` and `OpaqueBlob::decode` give access to the
    encoding. `value::blob::HEADER` and `value::blob::VERSION` are the header bytes.
  - The `blob` module docs cover the supported types and schema changes.
    The docs also say what the ciphertext's length reveals: the encoded
    length plus a constant, because nothing is padded. Architecture
    decision record ADR-0011 records the decision.
- **A decrypted `OpaqueBlob<T>` is wiped when it is dropped.** The blob
  stores its value in a `Zeroizing<T>`. `into_inner` returns that
  `Zeroizing<T>`, so the value is still wiped on drop after it leaves the
  blob. `Zeroizing<T>` derefs to `T`. A decrypted scalar is still an ordinary owned value, and nothing
  wipes it on drop.
- **A blob refused part-way through reading wipes the fields it read**
  (#1676). A valid blob of another shape can be refused after some of its
  fields are read, for example when a later field is missing or has another
  type. Those fields used to be dropped unwiped, because serde holds them
  until the whole `T` is built. Decrypting now reads the blob in place
  into a `T::default()` held in a `Zeroizing<T>`, through serde's
  `Deserialize::deserialize_in_place`, and a refusal wipes that value. This
  covers the fields of most derived structs, the fields of a struct nested
  in one, and the elements of a `Vec` stored before the refusal.
  - Decrypting an `OpaqueBlob<T>` now needs `T: Default`. Add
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
- **The heap-hygiene tests cover blobs.** They check that encrypting a
  blob, decrypting one, and refusing one of another shape leave no
  plaintext on the heap. A new opt-in check, `watched_for_leaks`, also
  looks for marked blocks that were never freed. That check has its own
  negative control. A second negative control records the one known gap.
  A derived `Deserialize` might build some fields and then refuse a later
  field. It drops the fields it built without wiping them, because no `T`
  was built.

### Changed

- **A refused match option is named in the plan's refusal.** A record
  plan whose match index has a wrong option value was refused with the
  reason `unknown_output`. That reason names no option. The reason now
  names the option and says what it takes:
  - `match_tokenizer`: the tokenizer is not `"standard"` or
    `{"ngram": <length>}`, or the length is 0 or too large for the build to
    read. On wasm32 that includes a length of 2^32 or more.
  - `match_downcase`: `downcase` is not a boolean.
  - `match_short_words`: `short_words` is not a boolean, or is true beside
    the standard tokenizer or n-grams shorter than 3.
  - `match_k`: `k` is not an integer from 3 to 16.
  - `match_m`: `m` is not a power of two from 32 to 65536.

  `IndexSpec::from_frame` gives the same reasons. An options object with a
  key that is not an option is still `unknown_output`, as is an output that
  is not one. The error is still `Error::Plan`, with the code
  `stack_encrypt::dynamic_plan` and the field named. A binding that reads
  the reason sees the new names. `Reason` is `#[non_exhaustive]`, so the
  new values add no match arm a binding must write.

- **The `Debug` text of `OpaqueBlob<T>` and `JsonPlaintext` has changed.**
  Both types now derive vitaminc's `OpaqueDebug`, as the crate's other
  secret types do. The text starts with the type's full path and masks the
  value with `"***"`: `stack_encrypt::index::json::plaintext::JsonPlaintext("***")`,
  for example. The text was `OpaqueBlob(***)` and
  `JsonPlaintext(<redacted>)`. Neither text shows the value.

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
  refused with the new `Reason::Undefined` (`"undefined"`), where it was
  refused with `field_type`. It is not stored as a null, even on a field
  with `"null": "sql"` or `"sealed"`: that would hide a property name spelt
  wrong. A query of `undefined` is refused the same way. In a field that
  declares no type, and inside a container, `undefined` is kept as it is.

- **`dynamic::ValueKind` is defined in `recipher-aead`** (#1907). It is
  re-exported at the same path, with the same 21 variants and names, so
  code that names a kind does not change. What moved with it:
  - `ValueKind::holds` and `name` are unchanged.
  - `ValueKind::of(ty, &value)` gives the kind of a scalar, and
    `ValueKind::zero()` a scalar of a kind.
  - `ValueKind::sealed_null()` is now public, and returns
    `Option<SealedNull>` (`Plain` or `Typed(FixedType)`) in place of
    `Option<Option<FixedType>>`.
  - `ParseValueKindError` is `recipher-aead`'s, re-exported at the same
    path, with the same message.

  No name, stored byte or frame byte changes.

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
    together, in the order the first of them appears. Before, within one
    such group of rows, a row whose stored values the plan refused (a
    value of the wrong kind, or a context that is not the expected one)
    was reported ahead of an earlier row whose context was refused as it
    was opened. Across groups the order was already the order above, and
    does not change. This is so in a native build too. In a `wasm32` build
    the error comes after the yields of the chunks before that row, still
    with no key requested.
- **With `MatchOptions::short_words` on, a query asks for its short words
  only when its whole text is shorter than one n-gram** (#1398). Before
  this fix, "Mike Ng" did not find "Mike Nguyen". "san fr" did not find
  "San Francisco" either.

  An n-gram is a run of n characters in a row, such as "mik" in "Mike"
  under trigrams. A short word is a word shorter than one n-gram, such as
  "Ng" under trigrams. A stored value contains each short word as a
  whole-word token, beside its n-grams. Before this fix, a query also asked
  for each of its short words as a whole word. "Nguyen" contains "ng" only
  inside a longer word, so "Mike Ng" missed "Mike Nguyen".

  Now a query with an n-gram asks for its n-grams alone, as it does with
  the option off. A query shorter than one n-gram asks for its short
  words. Under trigrams, that is one short word: "Ng" finds "Ng" and "Mike
  Ng", and not "Nguyen". Under longer n-grams it can be several words,
  such as "Ng Wu" under 6-grams.
  - Stored values do not change. No stored filter moves, so nothing needs
    re-encrypting.
  - Every query path uses the one rule, so a query's filter and its verify
    agree. The paths are a field query (`Supports::prepare` and the term
    it derives), `dynamic::query_term`, `dynamic::term`, `dynamic::verify`,
    and `MatchQuery::verify`.
  - A field query derives its term through the new `Index::query_operation`
    (see Breaking). A match index returns the new `target::matching_query`.
    That function builds the query's filter. Every other index returns its
    `operation`. An index that wraps another forwards both methods.
  - A set of indexes derives a query's terms through the new
    `Indexes::query_operations`. The method calls each index's
    `query_operation`, as `Indexes::operations` calls each index's
    `operation`. One index, a tuple, and a `Vec` implement it.
  - `target::matching_query` refuses text that keeps no token, with
    `TermError::EmptyTermText`, because an empty filter would match every
    row. So when you call it on its own, it refuses the text that a field
    query's `prepare` refuses. `target::matching` still stores such text as
    the empty filter.
  - What the option reveals: one more token per short word, in every
    stored value that contains one. The token is unique to the word.
    Someone can tell the rows that contain "Ng" from the rows that contain
    "Nguyen", and count them. A query shorter than one n-gram shows the
    word tokens it asks for. A query with an n-gram sends no word token.
- **The JSON path grammar is its own crate, `stack-encrypt-jsonpath`**
  (#1687). `JsonPath`, `Segment` and `JsonPathError` moved there unchanged,
  so that the derive can parse a field's declared paths at compile time
  with the engine's own grammar. `stack_encrypt::index::json` re-exports all
  three at the same paths, and `JsonPathError` keeps its code, help and
  payload. The JSON text parser decodes strings with the same decoder as a
  path's quoted names, which also moved. No stored byte changes: the
  selector and token encodings of a path stay in this crate.
- **A data plan lowers to the combinators directly** (#1488, first part).
  `dynamic::planned::compose` and `opening` build each field's combinator
  from the parsed plan, and the dynamic entry points run them:
  `encrypt_with`, `decrypt_with`, `check_source`, `check_record`, and
  `Plan::contexts`. The checks a binding asks without a cipher share
  `check_names`, `check_stored` and `opening_base` with the lowering. The
  plan builder is no longer in the dynamic path. No stored byte changes:
  the record shape, the terms, and the contexts are the ones the
  builder's lowering produced, and the conformance vectors pin them.
- **`dynamic::record::encrypt_with` and `decrypt_with` build a `Planned`**
  (#1669). They were a second caller of the lowering beside `Planned`. Now
  each builds a `Planned` record or stored row and runs it, so a record is
  encrypted and opened only through `Planned`. `Plan::contexts()` still
  composes the plan itself, to read the contexts. Their signatures, their
  refusals and when they report them are unchanged: a refusal of the input
  still comes back before the pending exists, as a `dynamic::Error`.
  `decrypt_with`'s `expected` context is checked inside the `Planned`
  lowering. No stored byte changes.
- **The `MatchConfig` and `Match` documentation says how a field and its
  query agree** (#1671), where it said they agree "by construction". A
  query made from the field's reference answers through the field's own
  `Match<O>`, and a data plan's query reads the field's one match index. A
  filter derived directly with `match_terms` matches a stored one only
  under the field's configuration.
- **The context parameter of the cipher-directed methods is named
  `context`, not `aad`** (#1568): `KeysetCipher::encrypt_tree`,
  `KeysetCipher::decrypt_tree`, `StackCipher::decrypt`,
  `PendingStackCipherText::plan`, `seal`, and `into_pending`. A positional
  call does not change. The stored format does not change.
- `recipher-frame` is now always built, with its `serde` feature.
  Before, it was built only with the `dynamic` feature. The `dynamic`
  feature now adds no dependency.
- The rustdoc of `stack-encrypt` and `stack-encrypt-derive` states each
  rule itself. It no longer names design records or plans, since those are
  not published with the crates.

### Fixed

- **A dynamic declaration is read from a map, and a key has a value
  (#2243).** With the `dynamic` feature, `DynamicDeclaration` and
  `DynamicCiphertext` took two forms that the docs do not describe. Both
  are refused when the data is read, from JSON and from a frame.
  - **Breaking:** a null under a key is refused. `"partition": null` was
    read as no partition, so the value was encrypted with less context and
    no error. `"bind": null` and `"plaintext": null` were read the same
    way. Leave the key out instead.
  - **Breaking:** a list in place of a map is refused, such as
    `{ "ciphertext": [["users"]] }` and `"plaintext": ["string", true]`.
    JSON took the values in the order of the fields of a Rust struct. A
    frame with such a list was refused before too.
  - **Breaking:** `{ "passthrough": null }` is refused. The one form is
    `"passthrough"`.
  - **Breaking:** the tokenizer `{ "standard": null }` of a match index is
    refused. The one form is `"standard"`. A record plan takes both forms.
  - The path in an error from a frame has a position in place of the names
    `ciphertext` and `ngram`. An error under `partition` is at
    `{0}.partition`, where it was at `ciphertext.partition`. So `field()`
    on that error is `partition`, where it was `ciphertext`. It is `None`
    when the path has no other name. The message says what the reader
    expected, as before.

- **A JSON document of any depth is wiped without running out of stack.**
  The wipe of a document called itself once for each level of the
  document. The walk refuses a document deeper than 127 levels, and the
  call then wipes it. A `serde_json::Value` nested thousands of levels
  deep used up the stack in that wipe, and the process stopped.
  - The wipe now keeps the containers that it has not wiped yet on a stack
    of its own. So the call returns `TermError::JsonTooDeep`.
  - The fix holds when a `JsonDocument` is sealed, when the terms of a
    query are derived, and in `wipe_value`. No stored byte changes.

- **A JSON document that the walk refuses is refused before any key.** The
  walk of the JSON tree needs no key. It now runs before the keyset is
  loaded and before a data key is requested. Before, on a keyset that no
  call had loaded, the walk ran when the keyset arrived.
  - Sealing a `JsonDocument` loaded the index key and generated a data
    key, and then refused the document. Deriving its terms for a query
    loaded the index key first.
  - The refusals are `TermError::JsonTooDeep`, `TermError::JsonTooWide`,
    and `TermError::JsonOrderingAtPosition`. The refusal of an ordered
    leaf that has no order is one too.
  - No stored byte changes. A borrowed document is never copied now. The
    pending keeps the walked nodes until the keyset arrives, and wipes
    them.

- **`stack-encrypt-derive`: each name that a derive writes is a name that
  the record does not use.** A derive writes generic parameters, a
  lifetime, and bindings of its own. In 0.3.0 and earlier, each had a
  fixed name, such as `__P`, `__Ctx`, `__K`, `__S`, `__context`, and
  `__source`.
  - A record with a generic parameter of one of these names failed to
    compile (E0403).
  - A record with a const parameter, or a constant, of the name of a
    binding failed to compile too. The code of the derive named the
    constant in place of its own binding (E0530, E0308).
  - A type alias of one of these names in a field type named the
    parameter of the derive.
  - The path of `#[stash(crate = "..")]` named the parameter of the derive
    when the path started with one of these names. So
    `use stack_encrypt as __S;` with `#[stash(crate = "__S")]` failed to
    compile.
  - The derive checks each declared type of a JSON path with a function
    named `ordered` or `unordered`, and checks `query = ..` with one named
    `__query_field`. A declared type that named a constant of one of
    these names, as in `Number<{ ordered }>`, named the function in place
    of the constant (E0308). The checks of a declared type are now named
    `ordered_path` and `equality_path`, and a compile error about a
    declared type names them.

  Now a name that the record uses has a number after it, as in `__K1`.
  The lifetime of an encryption is `'__source1` when the record has a
  lifetime `'__source`. Before, an underscore went after it.

  A constant in scope at the derive that the record does not name can
  still take the place of a binding. Its name would start with `__`, or be
  a word in lower case such as `context`. The naming lints of Rust warn
  about a constant with such a name.

- **A query on an EQL type whose twin carries every term is refused for
  what any of its indexes refuses, before any key is requested** (#1668).
  `eql_v4.query_text_ord_ore` requires its `hm` and its `ob` together, so
  an `eq` query on a `TextOrdOre` field derives both. `dynamic::check_query`
  and `dynamic::query_term` checked the equality index alone, so `eq` of
  text that ends in NUL, or is too long for block ORE, passed a binding's
  boundary and was refused only while its term was derived, after the
  keyset's index key was loaded. Both now refuse it first, with
  `TermError::OreBlockTrailingNul` or `TermError::OreBlockTooLong`, as for
  an ordering.
  - `TargetDescriptor::query_carries_every_term` says which types do, set
    with `with_query_carrying_every_term()`. It is not on the wire. A
    descriptor without it is taken to carry the answering index's term
    alone, as before.

- **An empty `Vec` of indexes now wipes an owned plaintext when it
  refuses it** (#1398). `Indexes::operations` and
  `Indexes::query_operations` refuse an empty `Vec` with
  `PlanError::EmptyIndexes`. In `Owned` mode, that refusal dropped the
  plaintext without wiping it. Now the refusal releases the plaintext as
  an operation does. The refusal wipes an owned value, and leaves a
  borrowed value with the caller.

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
  - `Decryption::zip` and `Decryption::all` wipe in the same way. A
    hand-written `DecryptSource` that joined its leaves with them dropped
    the plaintext of the earlier leaves unwiped when a later leaf failed,
    because only the outer `Pending` was marked. Now `target::open` and
    every target's own opening mark the leaf they return. A description
    from `Decryption::ready` or `Decryption::map` is not marked.

- **A derived record wipes an owned plaintext when a caller's part is
  empty.** An empty scope or binding is refused where a field is given
  its context, before the field's own target runs. The plaintext of that
  field was then dropped without being wiped. The derive now emits the
  hidden `Encryption::under_field`, which wipes it. `Encryption::under`
  is unchanged: its plaintext need not be `Zeroize`.

- The docs of `dynamic::read` said the engine never calls it. `dynamic::query_term`
  does: it reads a query's input as the field's kind.
- **A refused context no longer drops a copy of the plaintext unwiped**
  (#1504). `target::ciphertext()` cloned a borrowed plaintext before it
  checked the context. When the context was too long for a ZeroKMS
  descriptor, the clone was dropped without being wiped. This affected
  every target with a `StackCipherText` or `Encrypted<Terms>` field.
  - `ciphertext()` now checks the context before it takes the plaintext.
    So a refused context makes no copy.
  - In `Owned` mode, a refused context still drops the value as it is,
    because `ciphertext()` does not require `Zeroize`. The owned forms of
    `StackCipherText` and `Encrypted<Terms>` wipe it instead.
  - `json_document()` now guards its copy of the document before it checks
    the context. So a refused context wipes that copy.
- **Copies of plaintext are no longer freed unwiped** (#1468). Each was
  made in a buffer that grew, or was dropped, with the plaintext still in
  it.
  - A match index folds its text to lower case. Text that is longer
    folded than it was, such as text holding `İ`, was folded in a buffer
    that grew. The tokens are the same as before.
  - A string literal or a quoted key with an escape in a JSON predicate
    (`$.name == "a\nb"`) was decoded through `serde_json`'s scratch
    buffer.
  - A quoted key with an escape in a `JsonPath` (`$["a\nb"]`) was decoded
    the same way.
  - A path or a predicate refused after a key was read (`$.secret[abc]`,
    `$.secret.x()`, an ordering at a wildcard such as `$.secret[*] < 5`)
    dropped that key unwiped, quoted or not.
  - A predicate's variable names, and the path and member text of a
    document operator's input (`eq_at`, `between_at`, `selector`,
    `children`, `subtree`, `element_match` and a read), were held in plain
    `String`s.
  - A JSON index document with a sealed root was parsed by `serde_json`
    when it was opened, so a string with an escape left a copy behind. It
    is now parsed by `index::json::parse_text`.
- **A JSON index document with a sealed root is sealed only if it will
  open** (#1468). `index::json::parse_text`, which now opens a sealed root,
  refuses a number that is neither a 64-bit integer nor a double. A
  `serde_json::Value` holds one only with `serde_json`'s
  `arbitrary_precision` feature. Such a document is now refused as
  `Error::Aead` before any key is requested. A sealed root that a build
  with that feature has already stored with such a number no longer
  opens.

## [0.3.0] - 2026-10-27

### Breaking

- **`KeysetCipher::encrypt` and `decrypt` are the owned scalar API.**
  `keyset.encrypt(value)` consumes an `OpaqueEncode` value (`bool`, the fixed-width
  integers except `u8`, `f32`, `f64`, `String`), wipes it, and returns one
  opaque `Ciphertext`; `keyset.decrypt::<T>(ciphertext)` opens it to an `OpaqueDecode` type.
  `encrypt_with_context` and `decrypt_with_context` bind a context. The
  previous structural forms, which take any `Encrypt` value and a context and
  return a `StackCipherText`, are renamed `encrypt_tree` and `decrypt_tree`.
  `Ciphertext`'s bytes are the unchanged `SealedValue` v1 envelope, so
  stored values open through either API.
  Nullable `Option<T>` values remain on `encrypt_tree` / `decrypt_tree` in this
  slice, including Vitamin C's padded-null encoding for fixed-width types.
- **The root `EncryptInto` and `DecryptFrom` are new owned conversion
  traits** over `EncryptTarget` / `DecryptSource`. The borrowed traits they
  replace, and that `#[derive(EncryptFrom, DecryptInto)]` types use, are
  `stack_encrypt::target::legacy::{EncryptInto, DecryptFrom}`; import one
  pair or the other, not both.
- **`OpSpec`, `Operand` and the query term's wire form grow for documents**
  (#1350). `OpSpec` gains twelve operators and `Operand` gains `Text` and
  `TextList`; a binding that matches on either adds the arms. The query
  term an `se_query_term`-style export writes has a sixth key,
  `encoding` (`bytes`, `eql`, `text`, `text_array`), and an operator entry
  a fifth, `input` (`value`, `pair`, `json`, `path_json`, `path_pair`,
  `path`, `path_bound`); a reader that checks every key reads the new
  ones. `TargetDescriptor` has a `leaf_query_sql_domain`, set with
  `with_leaf_query_sql_domain`.

- **`TargetResolver::encrypt` takes the field's target options** (#1349):
  `encrypt(name, options: Option<&TargetOptions>, keyset, label,
  plaintext)`. A resolver implemented outside this crate adds the
  parameter; one that resolves no document type ignores it.
- **`dynamic::ValueKind` gains `Json`, and `ValueKind::ALL` holds 21
  kinds** (#1349). The enum is not `#[non_exhaustive]`, so an exhaustive
  `match` on it, or a `[ValueKind; 20]` binding of `ALL`, stops compiling.
### Changed

- **`->` on a JSON index container with members is `Error::JsonNotALeaf`.**
  Every entry's ciphertext now commits to its children's ciphertexts (the
  cascade), so a container's entry does not open on its own, and `->`
  returns one entry. The client cannot tell a container from an altered
  entry before the open, so the error names both causes and claims
  neither; the Go guest maps it to `STATUS_ENCODING`, where a container was
  `OpenedType` before. Read a container with a subtree read
  (`KeysetCipher::json_subtree_key`). Decrypting a JSON document whose root
  is open loads the keyset it was sealed under, beside its data key; a load
  that fails is `Error::KeysetLoad` on those documents alone.
- **Awaiting a `Pending` needs an `IndexKeySource` as well as a
  `DataKeySource`.** A root-open JSON document's keyset is loaded through
  the cipher's own keyset path when the pending settles, so `IntoFuture for
  Pending`, `StackCipher::decrypt`, `KeysetCipher::encrypt` and the other
  settling entry points bound `K: DataKeySource + IndexKeySource`. Every
  `StackCipher` is built over a source that implements both
  (`StackCipherBuilder::init` requires it), so a concrete call site is
  unchanged; generic code written over `K: DataKeySource` alone adds the
  second bound.

### Fixed

- **A float in a JSON index document opens to the value that was sealed**
  (#1364). A number leaf is stored as its shortest round-trip text and
  parsed back when its entry or the sealed root opens, and serde_json's
  default float parser can land one unit in the last place off the `f64`
  that text names: `-926809.5051008083` opened as `-926809.5051008085`,
  through `JsonDocument`, `JsonNode` and `JsonSubtree` alike. The crate now
  builds serde_json with `float_roundtrip`, whose parser returns the
  nearest `f64`. The trade is slower float parsing and slightly more code.
  Cargo unifies features, so every serde_json parse in a program that links
  this crate (the caller's own included) uses that parser. Integers and
  short decimals were never affected, and the read side derives no term
  from the value it parses.

### Added

- **A match index can search words too short for its n-grams:
  `MatchOptions::short_words`** (#1309). Off by default. With it on, every
  word of the normalized, case-folded text that is at least 2 characters long
  and shorter than the n-gram length (two-letter words under the default
  3-grams) is one more token, the word itself, beside the n-grams of the whole
  text. So the surname "Ng" stores one token rather than the empty filter,
  and the query "Ng" is accepted and finds rows holding the word "Ng" or
  "Mike Ng", but not "Nguyen". A query's short words must be whole words of
  the row: "Mike Ng" does not find "Mike Nguyen" with the option on. A word
  is a run of characters between the separators `Tokenizer::Standard` splits
  on (space, comma, semicolon, colon, exclamation mark). The word token is
  PRF'd under its own domain (`stack-encrypt/sem/match/word/v1`), so it never
  sets the bits of an n-gram of the same characters. The option is part of
  the index's identity, as `k` is (`PlanError::IndexOptions`), is written as
  `"short_words": true` in a data plan's `{"match": {...}}` (and only when on,
  so other plans serialize as before), and is refused beside the standard
  tokenizer or an n-gram length under 3 (`TermError::InvalidOptions`). What
  it reveals: one more token per short word, under the same PRF, in the same
  filter, by the same containment rule, so no new class of leakage; the token
  is specific to the word, so clustering tokens across rows can tell "Ng"
  from "Nguyen", where before only their shared boundary trigram `" ng"` was
  visible. `MatchOptions` gains the public field, so a struct literal naming
  every field names it too. The `sem` module docs carry the match index's
  leakage in full.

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

- **A JSON document through a data plan** (#1349). A plan field may
  declare the new `json` value kind and name a target that stores a
  document, `JsonSearch`, with the JSON index's options:
  `"target": {"name": "JsonSearch", "options": {"sealed_root": true,
  "ordered": ["$.age"]}}`, or the bare name for the defaults. The plan
  resolves the options once when it is built (`FieldPlan::target_options`,
  `TargetOptions::Json`), so writes, queries and reads of the field run
  under one definition, and refuses options on a target that takes none
  (`Reason::TargetOptions`), a `json` field with no target
  (`Reason::JsonNeedsTarget`) and a sealed null on one. The document
  crosses as UTF-8 JSON text in a text or bytes leaf and opens back to
  its text in a bytes leaf (`dynamic::read_json`, `dynamic::json_frame`).
  `json::parse_text` is the one parser, the engine's own (held to
  serde_json's by a differential property test and the `fuzz:json-text`
  target), so no heap block it frees holds the document's strings or an
  array's buffer (a number or boolean in an object of twelve or more
  members can stay in a map node it frees; those are wiped best-effort):
  it refuses an object that names a member twice and an integer literal
  outside
  `i64::MIN ..= u64::MAX` (which serde_json would read as the nearest
  `f64`), as well as text that is not JSON, each with a code
  (`JsonTextError::code`) and a position, never a byte of the text.
  `json::to_text` sizes its buffer before it writes. `check_source` reads
  a document by these rules too, so a malformed one is refused before
  any key, as `encrypt` refuses it. A present `"options": null` is
  refused (`Reason::InvalidTarget`), not read as the defaults. `TargetError::Json` carries the code
  when a resolver refuses a document. `json::wipe_value` wipes a parsed
  document in place. `ValueKind::holds` says whether a value of one kind
  is a value of a declared one (`json` holds text and bytes).

- **A JSON index, `target::Json`** (`docs/plans/2026-10-17-json-tree-index.md`,
  ADR-0009). An `Index<serde_json::Value>` whose stored form,
  `json::JsonDocument`, is one entry per node under one data key per
  document: a path selector, the node's own ciphertext, a self tag and a
  parent tag by which the server finds the node a client-derived token
  names and walks beneath it, every token derivable from its node's path
  alone,
  a stored containment projection that agrees with `jsonb @>` across array
  elements, and, at the paths `JsonOptions::ordered` names, an ordering
  term on number and string leaves. It is what EQL v4's `json_tree` family
  stores. `target::json_document` seals one, `JsonDocument` is an
  `EncryptFrom<Value>` / `DecryptInto<Value>` target, and it answers
  `op::Contains`, `op::ContainedBy`, `op::AtPath(op::Eq)` (a scalar at a
  path) and the orderings at an ordered path; `KeysetCipher::json_selector`
  and `json_subtree_key` derive the extraction keys. What the server
  returns (`JsonNode` rows) opens only through what the client derived for
  the read, which checks that the rows are the ones it asked for: an
  entry's ciphertext is bound to its own selector and position, so any
  entry of the row would otherwise open. `JsonSelector::open(node)` builds
  a `JsonExtracted`, which refuses an entry that does not carry the
  selector (another path's, or the sealed root in place of a node) before
  any key is retrieved; `JsonSubtreeKey::open(rows)` builds a
  `JsonSubtree`, which refuses a row that is not where the read's rows
  must be: a node a token names without the path's selector or last step
  (its key, its position, or the root), a row without the selector of its
  parent's path and its own label (the key holds the keyset's index-key
  PRF and the column's context to derive it), a row that does not follow
  the one before it in the document or whose parent is not among the
  rows, a row whose self tag is not the one the client recomputes
  (unauthenticated, so a consistency check), an entry returned twice, and
  rows of two documents. Each refusal is the new `Error::JsonWrongEntry`.
  Not checked, by design: which row of the column
  an entry comes from (ADR 0010), which element a node at a selector sits
  under, and whether the database withheld rows. `JsonOptions::sealed_root`,
  on by default, makes the root entry the whole document and chains the
  top-level fields from nothing, so the root's token finds the root entry
  and nothing beneath it. A document is at most 127 levels deep. New
  `TermError` variants: `JsonPath`, `JsonTooDeep`, `JsonTooWide`,
  `JsonWildcardTooWide`, `JsonLeafNotOrdered`, `JsonPathNotOrdered`,
  `JsonOrderingAtPosition` and `JsonValueNotScalar`. `JsonTooWide` also
  refuses a subtree key for a path naming an array position, or a
  wildcard bound, past 2^31 - 1, PostgreSQL's `integer`: no stored
  document has an element there. `JsonOptions::ordering([..])` names the
  ordered paths, `JsonPath::covers` is the rule that matches them, and a
  path naming an array position is refused there and in an ordering
  query, since the comparison extracts by selector and reads a position as
  the wildcard. A data plan reads and writes the index (`"json"`, or
  `{"json": {"sealed_root": bool, "ordered": [path, …]}}`) and refuses to
  run it with `Reason::JsonIndexPending`. `JsonPath` implements `Serialize`
  and `Deserialize` as its text, read back through `JsonPath::parse`. A subtree key
  (`KeysetCipher::json_subtree_key`, or `json_subtree_key_with_bound`) is
  one token per concrete path its path names, in document order:
  exactly one for a path with no wildcard, `$` included, and for each
  wildcard level the positions below its bound (64 by default,
  `JsonSubtreeKey::DEFAULT_BOUND`) and a probe at the bound
  (`JsonSubtreeKey::tokens()`, `probes()`, `bound()`), which
  `json_tree_subtree(doc, tokens, budget)` takes. A read whose probe finds
  an element, an array longer than the bound, fails with the new
  `Error::JsonWildcardTruncated { bound }` rather than return part of the
  answer, and a read that would send more than 8,192 tokens is refused
  as `JsonWildcardTooWide`. The rows open as a `Value` (the node at the
  path, `{}`, `[]` and scalars included), an `Option<Value>` (`None` where
  the row has no node there) or a `Vec<Value>` (one value per concrete
  path reached). A read past its budget returns the sealed root in place
  of the rows; the key carries the path it was derived from
  (`JsonSubtreeKey::path`) and builds the rows' wrapper,
  `key.open(rows) -> JsonSubtree`, the wrapper's only constructor, and
  evaluates its concrete paths and probes over the whole document, so the
  rows open to the same answer either way, the truncation included, over
  `JsonPath::select`, which evaluates a path over a value. On the wire every field the SQL reads (`s`, the pairs
  of `q`, `x`, `p`, `op`, `h` and the tokens) is padded standard base64, and
  the ciphertext `c` is RFC 1924 base85 (`base85-simd`). The document's
  plaintext is held under `Protected` throughout, as the scalar paths hold
  theirs: each node's plaintext is encoded straight from the caller's value
  into a `Protected<Vec<u8>>` for the cipher, and what an entry opens to
  (a key, a scalar, a sealed root's document) stays wrapped until it is
  handed to the caller. The sealed-root fallback moves the nodes at the
  read's paths out of the whole document rather than copying them, so their
  plaintext exists once, and the rest of the document is wiped.

- **A layout chosen by value, `target::Layout`, and
  `Plan::value().encrypt_with_layout(layout)`.** `EncryptFrom` is a type's
  own layout, fixed where the type is written; a `Layout<S>` is a value
  with options that seals the same target under them and names the index
  a query answers through. `Json::new(options)` is one.
  `encrypt_with_layout` builds a `ValuePlan<S, plan::Laid<X, T>>` that
  seals under the layout and resolves every query through its index, so a
  query does not name the options again; `ValuePlan::specs` and
  `ValuePlan::layout` report them.
  `Error` gains `From<json::JsonPathError>`.

- **The order terms are serde types.** `OreTerm`, `OpeTerm` and
  `OreBlockTerm` serialize as the lowercase hex of their bytes in a
  human-readable format such as JSON, and as the raw bytes in a binary one,
  through `serdect`, whose hex is constant-time. Deserializing decodes
  through `from_bytes`, so it refuses what `from_bytes` refuses, and no
  error carries a byte of the term. EQL v4's bindings store them this way.

- **Dates, timestamps and decimals are ordered** (#1236). The new
  `value` module holds `Date`, `Timestamp` and `Decimal` (and their
  `RangeError`), moved here from eql-bindings, which re-exports them at
  `v4::plaintext`: wipeable, `Clone` plaintexts with no Rust standard type,
  with conversions to chrono's and rust_decimal's types behind the new
  `chrono` and `rust_decimal` features. Each is `sem::Orderable` and
  `op::Ordered`, so ORE, OPE and block ORE terms derive over it and `Lt`,
  `Lte`, `Gt`, `Gte` and `Between` answer it, at vitaminc-ore's `Date`,
  `Timestamp` and `Decimal` targets: a date by its day, a timestamp by the
  microsecond (floored, as its equality term is), a decimal by value
  whatever its scale, so `1.5` ties `1.50`. On the data-plan path a
  `decimal`, `date` or `timestamp` field admits `ore`, `ope` and
  `ore_block`, and its order terms are the typed path's. Block ORE puts a
  date through the 6-bit fixed-width engine and a timestamp or decimal
  through the chained one.

- **The vitaminc a binding speaks through is re-exported.** `dynamic::frame`
  is `vitaminc-aead-frame` (the transport frame and ciphertext codec, with
  its `serde` module), `dynamic::plaintext` is vitaminc-aead's value model,
  for implementing `Encrypt` on a binding's own values, and the crate root
  adds `DecodeError`, `Protected` and `Controlled`. A binding that takes
  these from stack-encrypt cannot resolve a second vitaminc, which would
  fail only at a `ValueFrame: Decrypt` bound. The Go guest now takes
  vitaminc only this way.

- **A data plan field says how it stores a null** (`dynamic` feature,
  #1298). A field spec takes `"null": "sealed"` or `"null": "sql"`
  (`dynamic::NullMode`, `FieldPlan::with_null`). `"sealed"` seals a null
  like a value, under the field's label, as vitaminc 0.8's typed null of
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
  2026-10-19). It derives ore-rs 0.9.0's 6-bit block ORE under its own key
  domain, over the same order keys as the CLLW indexes:
  `ore_rs::vitaminc::Bit6BlockOre` for targets of at most ten bytes (the
  integers from 16 to 64 bits and both floats) and `ChainedBlockOre` for
  text, bytes and the 128-bit integers, text padded to a power-of-two bucket
  of at least 16 bytes. As for ORE and OPE, a boolean and an 8-bit integer
  have no block ORE term. `sem::OreBlockTerm` is the term, the whole ciphertext; it carries
  a random nonce, so it compares by the scheme's comparator (`compare`,
  `PartialEq`, `PartialOrd`), never by its bytes, and
  `OreBlockTerm::from_bytes` checks a stored term's structure. The typed
  path reaches it with `.via(OreBlock)` and `target::ore_block()`, the
  dynamic path as the index `ore_block`, and `KeysetCipher::ore_block_term`
  derives one directly. A query is the full ciphertext too: EQL v4's
  comparator reads the right half of the operand a btree index passes
  second. Text whose fold is longer than 1023 bytes is refused with
  `TermError::OreBlockTooLong`, text whose fold ends in NUL with
  `TermError::OreBlockTrailingNul`, before any key is touched on the query
  path; `TermError::OreBlock` carries a scheme failure and
  `TermBytesError::MalformedOreBlockCiphertext` a malformed stored term. The
  CLLW `Ore` and `Ope` indexes are unchanged, byte for byte.

- **Every integer width, 128-bit integers, dates, timestamps and decimals
  as dynamic values** (`dynamic` feature; #1144, ADR-0002). They are
  vitaminc leaves in a `ValueFrame`, with no new `FfiValue` variant:
  `ValueKind` gains `Int8`, `Int16`, `Int128`, `UInt8`, `UInt16`,
  `UInt128`, `Decimal`, `Date` and `Timestamp` (named `int8`, `int16`,
  `int128`, `uint8`, `uint16`, `uint128`, `decimal`, `date`, `timestamp`
  in a plan's `type`), and the value model keeps each integer at its own
  width (8- and 16-bit integers are no longer widened to 32 bits). A
  timestamp is held at nanosecond precision. Equality applies to all of
  them, through vitaminc-normalize: one term per integer value at every
  width, decimals at any scale, timestamps to the microsecond. ORE and OPE
  apply to every integer width, each passed to cllw-ore as its own type.
  A decimal, a date and a timestamp take an order index too (see
  "Dates, timestamps and decimals are ordered"). `dynamic::not_admitted`
  says why a kind does not admit an index. `dynamic::read` converts between the new
  kinds where a value fits (an integer into any width that holds it, a
  whole integer into a decimal at scale 0). `tests/value_kinds.rs` and its
  fixture hold the record path, the data query path and the typed path to
  the same bytes, and the Go SDK reads the fixture too.
- **A target sealed under a context of its own can opt in to queries on
  its plan** (#1238). `op::LabelledTarget` says a target type's stored terms
  were derived under the context a plan's label names. A typed plan for such
  a type (`Plan::value::<S>().encrypt_into::<T>()`) answers the operators its
  `op::Answers` impls name, and needs only the indexes `T` declares, not a
  context the label converts into: an EQL v4 type, sealed under its column,
  is queried through its plan though it cannot be encrypted through it.
  A target type answers queries on its plan only when it implements this
  as well as `op::Answers`, whatever context it is sealed under; this
  crate's term targets implement both. A type sealed under a context no
  label names must not implement it, so its plan answers no query. Naming
  an index with `.via(..)` still needs a type sealed under the label itself.
  `op::QueryToken` carries the context the query's terms were derived under
  (`label`, `is_extended`), for a query term that records it, and
  `op::Supports::check_label` (defaulted to `Ok`) lets such an index refuse
  a context it cannot record when the query is awaited, before any keyset
  is resolved or term derived.
- **A binding queries by operator** (`dynamic` feature; ADR-0009, ADR-0007
  amended 2026-10-16). `dynamic::query_term(keyset, &plan, field, op,
  input, &resolver)` derives the query term for a field of a data plan, an
  operator (`dynamic::OpSpec`, named `eq`, `lt`, `lte`, `gt`, `gte`,
  `between` or `matches`) and its input, reading the input as the field's
  declared type first. The index that answers is the typed path's default
  (`OpSpec::answered_by`), and the term is the bytes the typed query chain
  derives for the same query. A field that names an EQL type answers through
  the type's query twin. An operator the field does not answer is refused
  as a mistyped value is, `dynamic::Error::Source` naming the field with
  `Reason::OperatorNotAnswered`; `check_query` refuses the same without a
  cipher. `dynamic::verify` checks a page of decrypted values against a
  probabilistic query and `dynamic::target_limit` sizes its fetch from the
  term's bytes and `Stats` (`Stats::from_frame` reads their wire form), by
  the code the typed `MatchQuery` runs, with the field's own match options;
  neither uses a key. The catalog entry of an EQL type
  (a serialized `TargetDescriptor`) lists the operators the engine answers for
  it, each with its fidelity (`dynamic::Fidelity`), arity and index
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
- **A query names an operator, not an index.**
  `cipher.query(op::Eq, "bob@example.com").on(&plan)` and
  `cipher.query(op::Matches, "ali").on(&plan)`: the operator comes first, as
  a value, and the plan named by `on` finds the index that answers it
  (ADR-0009). An index declares the operators it answers (`op::Supports`), a
  target type names the index that answers each one for it (`op::Answers`),
  and a plan that declares indexes uses the operator's default index
  (`op::DefaultIndex`); both name the index by its type, whose `Default` is
  the index. `.via(index)` before `.on(&plan)` names another index the plan
  declares, such as a match index with its own configuration.
  `op::Matches` is the case-insensitive operator, as a value;
  `op::Matches.case_sensitive()` is the other, and the case types are
  `op::CaseInsensitive` and `op::CaseSensitive`. What the plan's type shows
  is checked at compile time: a match query on an integer, an operator a
  target does not answer, and on a one-value plan an index it does not hold
  or a case-sensitive `Matches` against a case-folding index. On a field of
  a fields plan those are refused when the query is awaited, before any key
  is requested, as is a match configuration whose `op::MatchCase` disagrees
  with its options (`PlanError::MatchCase`).
- **A match query has its own type, `sem::MatchQuery`.** It is the filter over
  the query's value; test a stored filter against it with
  `MatchTerms::matches(&query)`. It comes only from a query chain:
  `op::Supports::query` takes an `op::QueryToken` that only this crate can
  make.
- **`Match` is a value.** `.with((Equality, Match))` declares the match index
  under the default configuration, as `Equality` declares equality;
  `Match::<MyConfig>::new()` is another configuration.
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
  `cipher.query(op::Between, &(18, 65)).on(&age_plan)`, inclusive at both
  ends. They are answered over the integer types, the floats and text
  (`op::Ordered`) by the `Ore` index by default and by `Ope` through
  `.via(Ope)`; an ordering on bytes does not compile. A comparison's query term is the index's own term
  for the value (`OreTerm`, `OpeTerm`); a range's is one `sem::RangeQuery`
  carrying both bounds' terms, read with `lo()` and `hi()`, so no statement
  can pair the low bound of one query with the high bound of another. A
  range whose low bound is above its high bound is not refused: as SQL's
  `BETWEEN`, it matches nothing.
  What a query takes is the operator's `op::Arity` (`op::One` or
  `op::Pair`), and `op::Input` relates the value given to the plaintext the
  plan is checked against (ADR-0009, decision 7).
- **The JSON operators are declared.** `op::Contains` and `op::ContainedBy`
  (`@>` and `<@`) and the accessor `op::AtPath<Op>`, `op::AtPath(op::Eq)`,
  which applies another operator at a JSON path and inherits its fidelity
  (`op::TermFor`): `AtPath<Eq>` and `AtPath<Lt>` are exact. The JSON index
  above answers them. `AtPath<Op>` takes a leaf
  operator (`op::Leaf`: `Eq`, `Lt`, `Lte`, `Gt`, `Gte`, `Between`,
  `Matches`), so `AtPath<Contains>` and a nested `AtPath<AtPath<_>>` do not
  compile, and its arity, `op::Pathed<A>`, carries the leaf's (`Pathed<One>`
  for `AtPath<Eq>`, `Pathed<Pair>` for `AtPath<Between>`), and its
  `op::Input` is the JSON index's `(path, value)` and `(path, (lo, hi))`
  (ADR-0009, decision 1).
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
  plan. `ErrorPayload` is re-exported from `stack-profile`. Codes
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
  or cannot produce, a `"type"` other than the type's plaintext kind, and
  an extended plan (an EQL value is stored under a table and a column, so
  a tenant part has no column) are refused when the plan is built
  (`Error::Target`, `TargetError`), so a guest's `se_plan_check` reports
  them. `dynamic::NoTargets` is the resolver of a build without EQL types
  and refuses every name; the bare `plan`, `encrypt` and `decrypt` run
  under it. `FieldPlan::with_target`, `FieldPlan::target()`,
  `Plan::new_with`.

### Breaking

- **`IndexSpec` has a sixth variant, `Json(JsonOptions)`** (the JSON index
  above), so a `match` over it needs an arm for it.

- **The order terms' `from_bytes` takes the buffer.** `OreTerm`, `OpeTerm`
  and `OreBlockTerm::from_bytes` take a `Vec<u8>` and keep it, copying
  nothing; each also implements `TryFrom<Vec<u8>>`. `TryFrom<&[u8]>`
  remains, and copies once. `OpeTerm` now refuses a term whose leading
  carry byte is not 0 or 1, which clww-ore's comparator already refuses
  (`TermBytesError::MalformedCllwCiphertext`).

- **stack-encrypt requires stack-kms 0.2 and stack-auth 0.44.** It
  re-exports `stack_kms::{diagnostic, ErrorPayload}` and stack-kms as
  `stack_encrypt::kms`, so a crate that names a stack-kms or stack-auth type
  stack-encrypt takes or returns moves to those versions with it.
- **stack-encrypt requires the vitaminc 0.8 crates, clww-ore 0.6 and
  ore-rs 0.10.** A crate that names a vitaminc type stack-encrypt takes or
  returns moves to 0.8 with it. What changes for a caller:
  - **Every order term changes.** cllw-ore is now `clww-ore`. Its
    keystream was fixed, and its schemes' names (`clww-ore`, `clww-ope`),
    which every term's salt binds, changed, so ORE and OPE terms written
    before do not compare with new ones. Block ORE goes through ore-rs's
    single `BlockOre` scheme, which keys its 6-bit and chained engines
    under a new label, so its terms change too. The wire formats, the key
    domains of this crate and every sealed ciphertext and equality term are
    unchanged: a stored row still opens, and its order terms are re-derived.
    `tests/fixtures/stored_rows_v1.json`'s order terms were re-frozen.
  - `sem::OreCllw8VariableV1` and `sem::OpeCllw8VariableV1` are renamed
    `OreClww8VariableV1` and `OpeClww8VariableV1`, as clww-ore names them.
  - **A sealed `None` of a fixed-width type is as long as a `Some`.**
    vitaminc 0.8 seals it as a typed null, padded to the type's leaf length,
    so absent values no longer show in the length of their ciphertexts. A
    reader on vitaminc 0.7 or older refuses a typed null, so upgrade
    readers before writers; every null written before still opens. The
    `dynamic` feature's sinks carry a typed null through the value model,
    and the frame a binding receives holds the plain null.
  - **A null has an equality term** (vitaminc-normalize 0.8, #1298), the
    one term every null of a context shares, on the typed path
    (`EqualityTerm` of a `None`) and the dynamic one (`IndexSpec::Equality`
    now defines a null). No other index has a term for a null.
  - **Block ORE's text ceiling is unchanged, but counted the new way.**
    `vitaminc-ore` puts the marker byte in front of text itself now, and
    ore-rs's 1024-byte ceiling counts it, so the fold is still at most 1023
    bytes.

- **`IndexSpec` has a fifth variant, `OreBlock`** (the block ORE index
  above). The enum is exhaustive on purpose, since a binding has to be
  taught each index, so a `match` over it needs an arm for `OreBlock`. The
  dynamic path answers an ordering through ORE, else block ORE, else OPE,
  whichever the field declares.
- **A target's query is handed the index that answers its operator**
  (`dynamic` feature). `TargetResolver::query` and `record::query` take an
  `&IndexSpec` after the type's name and the field respectively;
  `query_term` passes the index `OpSpec::answered_by` picks over the type's
  indexes. A type whose query carries every term may ignore it. One whose
  terms are optional derives that index's term alone, so EQL v4's
  `TextSearch` answers `=` and `<` on text too short to make a match term,
  and makes one only for `matches`. A resolver adds the parameter; a caller
  of `record::query` passes the index it queries through.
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

- **A dynamic plaintext is a frame, not a value tree** (`dynamic` feature;
  #1232, vitaminc ADR 0001). vitaminc 0.6 has no shared value type: a value
  describes itself once, and sinks consume it. `dynamic::ValueFrame` is now
  the engine's plaintext for a value whose type is known only at run time:
  one value as its transport frame, in the engine's value model (an 8- or
  16-bit integer read as the 32-bit integer of its sign, as before; a
  128-bit integer or a date refused, as before), in a `Protected` buffer
  wiped when it drops. It walks its own bytes into any sink (`Encrypt`) and
  is a decrypt target that writes what it opens straight into a frame
  (`Decrypt`). The plaintext paths walk frames:
  - `record::encrypt`, `encrypt_with` and `check_source` take the source as
    any `Encrypt` (a `ValueFrame`, a `vitaminc_aead::Frame`, or a Rust value
    a test spells), walk it once and write each field's value into a
    `ValueFrame` of its own, which is all the engine keeps of it. A value
    refused while the source is split names its field, with the reasons it
    had (`RepeatedKey`, `Unframeable`, `FieldType`; a value the value model
    does not hold is `FieldType` inside a passthrough subtree too).
  - Two refusals changed. The split is one walk of the source that stops
    at its first fault, so of several faults in one row, those the split
    finds (a repeated key, a value outside the model) are reported in
    source order rather than plan order: the walk does not copy the rest of
    a source it has already refused. And a passthrough value in a field
    that seals a ciphertext and derives a term is now `Source { reason:
    Passthrough }` whatever order the field lists its outputs in. It was
    `Term` when a term output came before `c` in the plan and `Source`
    otherwise, so the answer depended on how the outputs were spelled.
  - `record::decrypt` and `decrypt_with` resolve to one `ValueFrame` (the
    record, or the batch) instead of an `FfiValue`: each field opens into a
    frame, which is walked into its entry of the record's frame and wiped.
  - `read`, `query_term`, `check_query` and `verify` take their input as any
    `Encrypt`, and `read` returns a `ValueFrame`; `verify` takes the page of
    values as any iterator of sources (`ValueFrame::elements` splits a list
    a binding handed over).
  - `ValueFrame::check` checks frame bytes as `ValueFrame::from_bytes` does
    and hands them back as a `Frame` to walk in place, with no copy: the Go
    guest encrypts and checks a record source, and reads a query's input,
    that way, so the only copies of a source's plaintext are the per-field
    frames the split writes.
  - `IndexSpec` is an `Index` of `ValueFrame` (it was of `FfiValue`), so a
    Rust chain over dynamic fields names `ValueFrame` fields.
  - `TargetResolver::encrypt` and `query` take a `ValueFrame`, and
    `decrypt` resolves to one.

  `FfiValue` is gone (see the entry after next).
  Ciphertexts, terms and the cross-language fixtures are byte for byte what
  they were. The Go guest decodes plaintext as `ValueFrame`s and returns an
  opened record's frame as it is. Copies of an opened string that remain in
  the guest's memory after a decrypt were traced to the plaintext output of
  AES-256-GCM's keystream XOR, left in the unwiped stack temporaries of the
  RustCrypto crates behind vitaminc-encrypt's wasm32 backend (their number varies
  with the leaf's length), not to this crate, and
  `TestPlaintextDoesNotRemainInGuestMemoryAfterDecrypt` stays skipped with
  that reason (cipherstash/vitaminc#370). The heap is guarded separately:
  `tests/heap_hygiene.rs` runs the record encrypt (from a `ValueFrame` and
  from a raw frame), the record decrypt (with a nested field), `query_term`
  and `verify` under an allocator that fails the test on any freed block
  still holding plaintext.
- **Order terms encrypt through cllw-ore's vitaminc schemes, and text is
  ordered.** An ORE or OPE term is now cllw-ore 0.5.2-rc.1's
  `vitaminc::Ore`/`vitaminc::Ope` encryption of the value's `vitaminc-ore`
  order encoding: the engine passes the value through and names its type's
  target (`sem::Orderable`: integers at their own width, `f32`/`f64` as
  `F64`, text as `Text`, bytes as `Bytes`), and cllw-ore does the encoding.
  Text is ordered by the system ADR-0002's fold (Unicode 16 NFC with case
  and accents folded), so `Café`, `cafe`, `CAFÉ` and `cafe` with a
  combining accent are one term and tie, `alice` orders before `Zoe`, and
  `é` orders with `e`, not after `z`. Every order term changes bytes: the
  key labels move to `/v2`, the column salt binds the scheme and the
  target, and text and bytes go in behind cllw-ore's marker byte. An order
  term written by 0.1.0 or 0.2.0 (or by the Go module's v0.1.0-alpha.1)
  does not compare with one this release derives, and nothing refuses it:
  a `<`, `BETWEEN` or `ORDER BY` over a column holding the old terms
  silently misses or misplaces rows. Re-derive a column's ORE and OPE terms
  (encrypt its rows again) before querying it with this release. Every source type's term is one ciphertext type,
  `OreCllw8VariableV1` or `OpeCllw8VariableV1`; `OreTerm<T>` and
  `OpeTerm<T>` keep `T` to name the source, and `new`, `inner` and
  `into_inner`, `KeysetCipher::ore_term` and `ope_term` take or return those
  types. `sem::CllwOreEncrypt` and `sem::CllwOpeEncrypt` are no longer
  re-exported, and the term bounds are `sem::Orderable`: a sealed trait
  with one item, `const TARGET: OrderTarget`, the `vitaminc-ore` target a
  type's values are encoded as. The value goes to the scheme as the
  `vitaminc-aead` `Encrypt` source it is, by reference, and the engine
  holds the one copy in a `Zeroizing` and wipes it; so an order term's
  source is an owned `String` or `Vec<u8>`, and `&'static str`,
  `&'static [u8]`, `Zeroizing<String>` and `Zeroizing<Vec<u8>>` are no
  longer sources. Text holding a code point Unicode 16 does not assign has
  no order term (`TermError::Normalize`), on write and on query. The
  ordering operators are answered on text, on the typed path
  (`op::Ordered` for `String`) and on the data-plan path, so a binding
  generates them too.
- **A `u8` and an `i8` have no order term, as a `bool` has none.** An order
  term over 256 values ranks every row among 256, which a few known rows
  resolve to the values, the leak the crate already refuses for a boolean's
  two. `u8` and `i8` leave `op::Ordered` and `sem::Orderable`, so
  `OreTerm<u8>`, `OpeTerm<i8>` and an `Ore` or `Ope` index on either do not
  compile; `dynamic::admits` refuses ORE and OPE on `int8` and `uint8`
  (`Reason::IndexNotAdmitted`, as for a boolean), and a data plan naming
  one is refused when it is built. Both keep their equality term. The
  refusal is a compile error now, so `TermError::NoOrderTerm` (code
  `stack_encrypt::no_order_term`), which `bool` raised at run time, is
  gone. The `value_kinds.json` fixture's `i8` and `u8` fields carry
  equality alone, and the frozen `stored_rows_v1.json` loses its four
  8-bit order terms under the order-term exception; every other stored
  byte is as it was.
- **Floats are ordered.** An `f32` or `f64` is encoded at the `F64`
  target, whose encoding folds `-0.0` into `0.0` and every NaN into one
  value above `+Infinity`: Postgres's `float8` order. So the ordering
  operators are answered over `f32` and `f64` (`op::Ordered`) and over a
  data plan's `float32` and `float64` fields, which they were not. An `f32`
  is ordered as the `f64` it widens to: vitaminc widens it exactly, so an
  `f32` and its `f64` are one term. Float order terms change bytes with
  every other order term (above).

- **A binding's control data is read from its frame with serde, not
  decoded into an `FfiValue`** (`dynamic` feature). Each message is a typed
  value read straight from the frame bytes by `vitaminc_aead_frame::serde`,
  so no tree is built and every message refuses an unknown key, a repeated
  key or a wrong type the same way:
  - `dynamic::context` takes the context's frame bytes. An integer is read
    at the width the frame carries, and only `i32`, `i64`, `u32` and `u64`
    are contexts: an 8- or 16-bit integer, which was widened to 32 bits
    before, and a 128-bit one are `Reason::ContextKind`, as are bytes that
    are not one frame.
  - `record::plan` and `record::plan_with` take the plan's frame bytes.
    `IndexSpec::from_frame` replaces `IndexSpec::from_value`, and
    `Output::from_value` is gone. Each `Reason` a plan was refused with is
    unchanged, with two exceptions: a key, a field or a match option given
    twice is refused by the frame before the plan is read, as
    `Reason::NotAnObject` naming no field (it was `RepeatedKey` or
    `DuplicateField`), and so are bytes that are not one frame. An index's
    payload may be missing or null alike: `{"match": null}` is a bare
    `"match"`, and `{"eq": null}` a bare `"eq"`.
  - `Stats::from_frame` replaces `Stats::from_value`.
  - The engine's answers are `Serialize`, written to a frame by serde,
    byte for byte what the `FfiValue` encoders wrote (pinned in the tests):
    `QueryTerm`, `TargetDescriptor` and `IndexSpec` replace their
    `to_value`, `OperatorEntry::new` replaces `operator_to_value`, and
    `Limit::rows` replaces `limit_to_value` (`None` writes null).

- **`dynamic::FfiValue` is removed** (`dynamic` feature, #1252). Nothing
  takes a value tree any more: a plaintext is a `ValueFrame`, and control
  data is read from its frame by serde (above). Gone with it are
  `Utf8String`, the tree's sink types (`ValueSink`, `ValueSeq`, `ValueMap`,
  `Put`, `Root`, `Element`, `Entry`), `ValueKind::holds` and
  `FfiValue::kind`. `ValueKind` and `ParseValueKindError` are unchanged and
  still exported from `dynamic`, as is `FromFrameError`, now the error of
  `ValueFrame::from_bytes` and `ValueFrame::check` alone. A value a test or
  a caller spelled as an `FfiValue` is a Rust value instead
  (`ValueFrame::of(34u32)`, `ValueFrame::of(&map)`), or the frame bytes a
  binding sends. Stored records, terms and the frozen fixtures are byte for
  byte what they were.

- **A match value with no tokens is stored as the empty filter, so
  `KeysetCipher::match_terms` is no longer a query.** In 0.2.0 the same call
  served write time and query time, and refused text that cuts no token
  under the match index's tokenizer (empty or separator-only text, or text
  shorter than the n-gram length) with `TermError::EmptyTermText`. Now it
  derives the stored filter only, and returns the empty filter (`bf: []`)
  for such text with no error. **Do not send the output of `match_terms` as
  a query:** EQL treats an empty filter as contained by every stored filter,
  and its query domains do not refuse one, so that query returns every row
  with no error anywhere. A query comes from `cipher.query(op::Matches, ..)`,
  which still refuses such text with `TermError::EmptyTermText`, when the
  query is awaited, before a term exists and before any keyset is loaded
  (`op::Supports::check` now takes the query's value); `dynamic::term`
  refuses it for a match kind the same way. The stored side is the change a
  caller sees: one two-letter name no longer fails a whole row, the value
  seals and opens as any other, and the `dynamic` record path stores it the
  same way. Storing the empty filter tells a reader of the database that the
  value is empty, separator-only or shorter than the n-gram length
  (ADR-0009).
- **stack-encrypt requires the vitaminc 0.6 crates.** They are the first
  release of vitaminc ADR 0001, which the entries below build on. A crate
  that names a vitaminc type stack-encrypt takes or returns (`Encrypt`,
  `Decrypt`, `Protected`) moves to 0.6 with it.
- **Equality terms derive through `vitaminc-normalize`, so `TextEq` compares
  text in Unicode 16 NFC.** An equality term is the PRF over the value's
  normalized bytes under vitaminc's domain for its kind: `café` written with
  a precomposed `é` and with `e` and a combining accent is one term, every
  integer width of one number is one term (`34u32` and `34i64` match), both
  float widths of one number are one term, and a date, timestamp, decimal
  or uuid derives in a domain of its own. `KeysetCipher::equality_term`,
  `target::equality`, the `Equality` index and `op::Eq` take an `Encrypt`
  that is one scalar where they took a `PrfValue`. A boolean, a null or a
  container has no equality term (`TermError::NoEqualityTerm`); a `bool`
  satisfies the new bound, so equality on one now fails when the term is
  derived where it used to fail to compile. Text holding a code point
  unassigned in Unicode 16 (an emoji newer than it, say) is refused
  (`TermError::Normalize`), when it is written to an equality or match
  column as well as when it is queried: the whole record's encrypt fails.
  Match text is tokenized in the same normal form, and refused the same
  way. Every equality and match term changes
  bytes (the domains move to `/v2`); ORE and OPE terms do not. No stored
  term existed to keep; the record fixture is regenerated. Text order
  terms are encoded in the same normal form, folded further (see "Order
  terms encrypt through cllw-ore's vitaminc schemes" above), so equality
  and ordering agree on two forms of `café`.
- **`dynamic::Value` and `dynamic::Scalar` are gone.** A field lowered from
  data holds an `FfiValue`, which is now `Clone` (a deep copy into fresh
  `Protected` payloads, as `Value`'s was) and reads as a context label.
  `dynamic::term` takes any `Encrypt` (an `&FfiValue`, a transport frame
  walked in place, a Rust value) and derives at the one scalar it holds;
  `IndexSpec::defines(value)` replaces `IndexSpec::supports(&scalar)`, and
  `IndexSpec` is an `Index<FfiValue>`.
- **A boolean has no order term**, on the typed path and through a plan or
  `dynamic::term`: with two values, an ORE or OPE term would tell anyone
  holding the column which rows are `true`. An ORE or OPE term of a `bool`
  (`KeysetCipher::ore_term`, the `Ore` and `Ope` indexes) is refused with
  the new `TermError::NoOrderTerm`, before any key is minted, where cllw-ore
  used to order one. `dynamic::admits` now refuses ORE and OPE on `bool`, and
  admits equality on `float32` and `float64`, which vitaminc gives an
  equality domain. A 128-bit integer has an equality term and no order
  term.

- **Values describe themselves with vitaminc's new `Encrypt` and read back
  with `Decrypt` (vitaminc ADR 0001).** `KeysetCipher::encrypt`,
  `StackCipher::decrypt` and every target take the new `Encrypt`, a source
  that describes its value to a sink, where they took the old
  visitor-driven `Encrypt`, and `Decrypt` where they took
  `Decrypt<'static>`; derive both with `vitaminc_aead::{Encrypt, Decrypt}`
  (`stack_encrypt::{Encrypt, Decrypt}` re-exports them). The name is the
  same and the trait is not: a hand-written impl of the old one does not
  compile against the new one. `Decipher`, `Element` and `Cipher` are no
  longer re-exported, and `StackDecipher` and `BoxedPassthrough` are gone.
  A pending tree is planned rather than driven:
  `PendingStackCipherText::plan(value, aad)`, then `seal` or
  `into_pending` as before. The key fetch is unchanged: one batched
  `generate_keys` per assembly to seal, one `retrieve_keys` per keyset to
  open.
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
- **`dynamic::FfiValue` and `dynamic::ValueKind` are this crate's own**,
  with the same variants and kind names, since vitaminc no longer has a
  value tree. A value crosses a binding's boundary as a transport frame
  (`FfiValue::to_frame`, `FfiValue::from_frame`), and is read through its
  `Decrypt` sink: an 8- or 16-bit integer in a frame reads as the 32-bit
  variant of its sign, and a scalar no variant holds is refused.

- **`StackCipher::query_index` is gone**, with `QueryIndexBuilder` and
  `QueryIndex`. Every query names an operator now that the orderings have
  arrived:
  - `query_index(Ore, &v)` over an integer is `query(op::Lt, &v)` (or any
    ordering; the term is the same `OreTerm`).
  - `query_index(Match, text)` is `query(op::Matches, text)`, which is not
    the same call. It returns a `MatchQuery`, not the stored `MatchTerms`;
    it refuses text that cuts no token (`TermError::EmptyTermText`); and it
    compiles only for a configuration that implements `op::MatchCase`. A
    configuration without one needs that one-line impl to be queried.
  - `query_index(Ore, text)` and `query_index(Ope, text)` are
    `query(op::Lt, text)` and `query(op::Lt, text).via(Ope)` (or any
    ordering), whose term is the text's folded order term (see "Order terms
    encrypt through cllw-ore's vitaminc schemes" above).
- **`op::Supports`, `op::Answers` and `op::DefaultIndex` are keyed by the
  query's input**, `Supports<Op, In>` with `In: Input<Op::Arity>`, in
  place of the plaintext; for every operator but `Between` the input is
  the plaintext, so `Supports<Eq, S>` reads as before. `Supports::check`
  takes the input and returns `Error`, and `Supports::query` takes the
  input's terms (`In::Terms<Self::Term>`: one term, or a pair for a
  range). `plan::Resolves::resolve` takes the index and the call's context
  and returns the index and the label.
- **The query chain starts with the operator.** `cipher.query(op, v)`
  replaces `cipher.query(v)`: `cipher.query(op::Eq, v).on(&plan)` replaces
  `cipher.query(v).using(&plan).equality()`, and `on` replaces `using` for
  queries only (a write still runs `using` a plan). An index's own term, for
  an index no operator answers yet (`Ore`, `Ope`), is
  `cipher.query_index(Ore, v).on(&plan)`, which goes when the ordering
  operators arrive. `QueryUsing` is gone; the chain's types are `QueryBuilder`, `QueryVia`,
  `QueryIndexBuilder`, `QueryIndex` and `QueryOp`, and the plan shapes
  implement `plan::Chooses` and `plan::Resolves`.
- **`Match::default()` is `Match`.** The match index under the default
  configuration is the value `Match`, and `Default` is now implemented for
  every `Match<O>`, so `Match::default()` no longer infers the configuration.

- **Update pattern matches for `dynamic::Error`.** `Context`, `Plan`,
  `Source`, and `Record` now carry
  `{ field: Option<String>, reason: Reason }`; `Term` also gains
  `field: Option<String>`. For example, replace `Error::Plan` with
  `Error::Plan { .. }`. Messages include the reason and the field when
  known. Extra input fields are reported as `UnknownField` after the
  plan's declared fields are checked, replacing the earlier field-count
  check.
- **Key-management errors pass through directly.** `Error::Kms` now uses
  the underlying `stack_kms::Error` message, code, and help. The
  `ZeroKMS data-key operation failed:` prefix is removed, and `source()`
  returns the underlying error's own cause. ZeroKMS is CipherStash's
  key-management service.
- **Error messages omit potentially sensitive values.**
  `Error::ContextMismatch` reports the stored context's length and number
  of parts instead of its contents. `sem::TermError::Prf` omits the
  underlying pseudorandom-function implementation's message, and
  `sem::TermBytesError::MatchPositionOutOfRange` omits the position read
  from search-index bytes, and `LabelError::Reserved` names the segment
  but not the reserved character, since a `context_field` label is record
  data. These details remain available on the Rust
  error values for callers in the same process, including the `stored`
  field on `ContextMismatch`. A one-value plan's
  `PlanError::DuplicateIndex`, `IndexNotDeclared` and `IndexOptions` name
  `the value` where they used to quote the plan's or the call's context;
  the caller already holds that context.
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

- **A target description carries a source mode.** `Encryption` gains a
  last type parameter, `M: SourceMode = Borrowed`, saying how it is handed
  its plaintext. Code that names `Encryption<'s, S, T, K, Ctx>` still
  compiles and means the borrowed mode it always ran in.
- `ciphertext`, `equality`, `matching`, `ore` and `ope` gain a source-mode
  type parameter, `M`. A turbofish must name it: `ciphertext::<S, K, M>()`,
  and in `matching` it comes before `O` (`matching::<S, K, M, O>()`). A call
  whose result type does not fix the mode must name it; `Borrowed` is the
  old behaviour. In return `ciphertext`, `equality`, `ore` and `ope` no
  longer ask `S: Clone` themselves: only borrowed mode does.
- `sem::MatchTerm` is renamed `MatchTerms`: a match index produces a set of
  terms, not one. `MatchTerm` remains as a deprecated alias.
- `TermBytesError::OddMatchTermLength` is renamed `OddMatchTermsLength`. An
  enum variant cannot be aliased, so a `match` that names it must change.
- `dynamic::TermKind` is gone; `target::IndexSpec` is the one data form of
  an index. `Output::Term`, `Error::Term`'s `kind`, `Scalar::of` and
  `dynamic::term` take an `IndexSpec` (the last two by reference), and
  `Output` is no longer `Copy`. A plan's wire form is unchanged: a bare
  `"match"` still means the default options.
- **`dynamic::record` is a lowering into the plan builder, not a second
  executor** (ADR-0007). `record::encrypt` and `record::decrypt` are no
  longer `async`: each checks and converts its input with no cipher
  (`Error::Source`, `Error::Term`, `Error::Record`, as before) and returns
  the plan's `Pending`, whose failure is the crate's `Error`; a typed field
  that opens to another kind is now `Error::Plan(PlanError::FieldType)` on
  the await rather than `dynamic::Error::Record`. `dynamic::term` asks
  `K: 'static`. The stored record shape (`"c"` and the term keys per field)
  is unchanged, with one addition below.
- **A data plan field's `"context"` must be the field's label** — a list of
  at least two plain segments (`["users", "age"]`), optionally extended by
  scalar parts nested to the left (`[["users", "age"], 7]`) — and every
  field of one plan must share the label's prefix and the extension, which
  become the plan's one context and its `.extend(..)`. A bare text part
  (`"users/age"`), an integer, bytes or a one-segment label is refused
  (`Error::Plan`): a fields plan cannot seal a field outside the record
  context, and the derive lost that in the same release. Two sealed or
  indexed fields under one label are refused for the same reason the
  builder refuses them (`PlanError::SharedIdentity`). A record a Go program
  wrote with a `label=` tag is unaffected; one written with a `context=`
  tag is not readable through a plan.
- **Every data plan field seals the tagged `FfiValue` leaf, whatever its
  `"type"`**, as every field did before; the type admits indexes and checks
  kinds and changes no bytes, so a row written without a type opens under a
  plan that declares the kind it was sealed as, and a binding that starts
  sending `"type"` re-encrypts nothing stored as that kind. A Rust `u32` or `String` field under the same label
  derives the same terms as the data field but a different leaf, and the
  two leaves cannot be told apart by inspection (a bare string that begins
  with U+000A is a valid tagged string), so the lowering does not choose an
  encoding from the type and a Rust record whose rows a binding must open
  declares `dynamic::Value` fields, which are the same declaration as a data
  plan's. One leaf encoding for both authors, or the encoding bound into
  the leaf's context so the wrong reader fails closed, is a change to the
  Rust chain's bytes, tracked in #1118.
- `dynamic::Output` gains `Passthrough` (the wire key `"passthrough"`). The
  enum is exhaustive on purpose, so a match over it must name the variant.
- `target::DeclaredContext` holds several extension parts: `with(part)`
  appends one, and `under` nests them to the left as `NonEmpty::with` does.
  One part behaves exactly as before.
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
  under the same context as before (an equality term is the same bytes), so
  stored data still opens and its terms still match; what changes is the
  record's shape, one field where it held two.
- **The plan API listed under Added changes shape before its first
  release** (none of this is in 0.2.0; it matters only to code built
  against the unreleased tree). `Plan::fields()` now starts a fields plan,
  so a built plan's field iterator is `Plan::field_plans()`. A one-value
  plan is `ValuePlan<S, Indexed<X>>` (from `with`) or
  `ValuePlan<S, Typed<T>>` (from `encrypt_into`), in place of
  `ValuePlan<S, X>`. `Plan::label` and `ValuePlan::label` return
  `Option<&Label>` (`None` for a plan whose context comes from the call or
  a context field), as `FieldPlan::label` does. `Runs::pending`,
  `Opens::decryption`, `Plan::encryption`, `Plan::decryption` and
  `ValuePlan::encryption` take the context the call names (an
  `Option<Label>`) beside the extension, and `Runs::check` /
  `Opens::check` take it too. The field verbs take a `FieldRef` (a name or
  a picker) in place of `&str`; a name still works as before.
- **`stack-encrypt-derive`: every field type of a `struct = ..` record
  implements `DecryptField<F, CallerContext>`** for the plaintext field `F`
  it is derived from, even when the record derives `EncryptFrom` alone: the
  record's plan seals and opens each field. 0.2.0 asked only
  `EncryptFrom<F>`. Every target in this crate and every record deriving
  `DecryptInto` qualifies; a borrowed plaintext field (`&'static str`) does
  not, since nothing opens into a `&str`: derive from an owned field.
- **`stack-encrypt-derive`: a record that declares one index twice compiles
  and fails when encrypted**, with `Error::Plan(PlanError::DuplicateIndex)`
  before any key request: two outputs of one index on a `plaintext` record
  (two `EqualityTerm`s), or a field type that declares one twice. 0.2.0 wrote
  the same term twice.

### Added

- **A data plan can take its context from a field of the record**, as a
  Rust chain's `FieldsBuilder::context_field` and the derive's
  `#[stash(context_field)]` do: a plan-level `"context_field": "<name>"`
  key beside the field specs (`dynamic::record::plan`,
  `Plan::with_context_field`). The named field's value in each record (a
  label such as `"tenants/acme"`) is the context every other field is
  sealed under, and the field is carried as a passthrough of type
  `"string"`, so the record stores its own context. Under a context field
  each field's `"context"` is its identity alone, a one-segment label,
  extended as before; without the key the two-segment and shared-prefix
  rules hold and every existing plan seals the same bytes.
  `record::decrypt` and `record::check_record` take the context the caller
  expects (an `Option<Label>`, the chain's `open(record).context(expected)`)
  and refuse a record whose stored context differs with
  `Error::ContextMismatch` before any key is requested. `Plan::label` is
  now an `Option<&Label>` (`None` under a context field) and
  `Plan::context_field` names the field. `dynamic::Value` implements
  `IntoLabel`, and `LabelError` gains `NotText` for a context read from a
  value that is not a string.
- `KeysetCipher::run`: run a description held in a variable over a value,
  under a context, without an `EncryptFrom` declaration.
- `target::{SourceMode, ConsumeSource, ShareSource, Borrowed, Owned}`. In
  `Owned` mode a description is handed the plaintext by value, so a single
  operation consumes it with no copy and a plaintext that is not `Clone`
  (a zeroizing FFI value) can be sealed or indexed. The traits are sealed.
- Indexes as types: `target::{Index, Indexes, Equality, Match, Ore, Ope}`,
  `indexed`, `Encrypted`, `Select` / `At` / `Whole`. A match index on an
  integer does not compile, and an index set is one index or a tuple of two
  to five, never `()`. `Index::spec` lowers an index to its `IndexSpec`.
- `target::passthrough`: a field carried unsealed and unauthenticated.
- `KeysetCipher::run_decryption` and `StackCipher::run_decryption`: run a
  `Decryption` held in a variable.
- A dynamic plan's match index can carry options, as
  `{"match": {"tokenizer", "downcase", "k", "m"}}`.
- A dynamic plan field may be carried through: `"outputs": ["passthrough"]`
  stores the value as it is under the `"passthrough"` key, unsealed and
  unauthenticated, and it comes back from `decrypt`.
- `dynamic::Value`: an `FfiValue` as a plan field's plaintext, `Clone` by
  deep copy into fresh `Protected` payloads, so the borrowed engine can
  consume it. `dynamic::TermBytes`: a term as its frozen bytes.
- `IndexSpec` implements `Index<Value>`, with `TermBytes` as its term, so
  an index named as data runs through `indexed()` like an index named as a
  type, from a data plan or from a Rust chain over `Value` fields. `Vec<I>`
  implements
  `Indexes<S>` for any `I: Index<S>`: an index set sized at run time, whose
  terms are a `Vec`; an empty one is refused when it runs
  (`PlanError::EmptyIndexes`).
- `tests/fixtures/record_lowering.json`: records a Rust chain over `Value`
  fields and the data-plan lowering each sealed under one declaration, with
  their term bytes, under a deterministic key source;
  `tests/record_lowering.rs` opens each with the other. The fixture is the
  proof that the two are one engine (ADR-0007), and a Go test can read it
  later.
- A dynamic plan field may declare its type, as `"type": "<kind>"`. The
  vocabulary is vitaminc's `ValueKind` (re-exported as
  `dynamic::ValueKind`), not a new enum, so this crate now needs vitaminc
  0.5.1. A declared type refuses an index it is not defined for
  (`dynamic::admits`) and a value of another kind, on encrypt and on
  decrypt. `dynamic::read` reads a query value as a kind;
  `FieldPlan::with_type` and `field_type` set and read the declaration.
- The `plan` module, the chained plan builder: `cipher.encrypt(&value)`,
  `cipher.query(&value)` and `cipher.open(record)`, each finished by
  `.await`, with `.keyset(..)` and `.extend(..)` on every chain. A value is
  sealed under a context as one tree (`.context(c)`), with indexes beside
  it (`.with(indexes)`), or field by field (`.fields()` then `encrypt`,
  `encrypt_index`, `index`, `passthrough` and `identity`). Every chain lowers
  to the combinators in `target` and produces the same bytes they do.
- Saved plans: `Plan::context(c).fields()...build()` (a fields plan,
  `Plan<S, K>`) and `Plan::context(c).with(indexes).build()` (a one-value
  plan, `ValuePlan<S, X>`), run with `.using(&plan)` over a value, a slice
  or a `Vec`, queried through `Plan::field(name)` (a `FieldPlan`) or the
  `ValuePlan` itself, and opened with `cipher.open(record).using(&plan)`.
  `FieldValues` is a fields plan's record; `Fields`, `Field` and
  `FieldSchema` describe a value's fields; `FieldKind` says what a field
  does.
- `all((..))`: two to four chains settled in one ZeroKMS request per
  request kind, under one keyset. Chains from different ciphers are
  refused; an opening that names no keyset still reads any keyset.
- `PlanError`, carried in the new `Error::Plan`: every way a plan, or the
  value, record or query it runs with, is refused. A chain is checked
  (`Operation::check`) before it loads a keyset it names.
- A passthrough field's name may be any text: it is under no label, so
  `FieldPlan::label` is `None` for one.
- `IntoLabel` for `&String`, and `KeysetChoice` from a `&String`.
- `target::TermSet`: a term type, or a tuple of two to five, names the
  indexes that derive it (`MatchTerms<O>` names `Match<O>`, options
  included).
- `Encrypted<Terms>` is a target: it implements `EncryptFrom<S>`
  (described as `indexed(Terms::INDEXES)`), `Decryptable` and
  `DecryptField`, so a derived record can hold a ciphertext and its terms
  in one field.
- `stack-encrypt-derive`: `#[stash(identity = "..")]` on a field of a
  `struct = ..` derive keys it under that segment in place of the plaintext
  field's name, the plan builder's `.identity(segment)`.
- Two plan starts, each with an optional `.context(c)`: `Plan::fields()`
  (field by field) and `Plan::value::<S>()` (one value, then `.with(indexes)`
  or `.encrypt_into::<T>()`). `Plan::context(c).fields()` / `.with(..)` keep
  working.
- A plan's context comes from exactly one place: the plan, the call that
  runs it (`cipher.encrypt(&v).context(c).using(&plan)`, and `.context(c)`
  on `cipher.query(..)` and `cipher.open(..)`), or a field of the value
  (`FieldsBuilder::context_field`, carried as a passthrough and checked on
  open against the context the caller expects). Two is
  `PlanError::TwoContextSources`; none is `PlanError::NoContext`, raised
  before any key is requested. `Plan::context_field()` names the field.
- `encrypt_into::<T, _>(field)` on a fields plan, and
  `Plan::value::<S>().encrypt_into::<T>()`: the field or value is laid out by
  the target `T`'s own `EncryptFrom`, under `<context>/<identity>`, and
  answers the queries `T` declares. A field is a target or data verbs, never
  both (`PlanError::TargetWithVerbs`).
  `Plan::value::<S>().encrypt_into::<T>()` builds for a target of any
  context (`plan::ValueLayout`); running it through `.using(..)` or
  `ValuePlan::encryption` asks that a `CallerContext` converts into the
  target's context (`plan::ValueShape`).
- `EncryptFrom::indexes()`: the indexes a target's terms answer, as data
  (empty by default; terms, `Encrypted<Terms>` and tuples name theirs).
- A tuple of two to five targets is a target (`EncryptFrom`, `Decryptable`,
  `DecryptInto`, `DecryptField`): each element derived from the one
  plaintext under one context, opened through the element that holds a
  ciphertext. A tuple of terms alone is no field to open a record through.
- Pickers: every field verb takes a `FieldRef`, a name or a name with an
  accessor (`plan::pick("email", |u: &User| &u.email)`), which reads the
  field directly and needs no `Fields` impl or turbofish.
- `FieldPlan::identity()`; a pinned identity lets a field name that is not a
  plain segment (`"0"`, `"2fa_secret"`) be sealed and queried.
- `PlanError::IndexOptions`: a query asked for an index the field declares
  with other match options.
- **`stack-encrypt-derive`: `#[derive(EncryptFrom)]` emits the record's
  plan**, `Record::plan()`, and its `encryption()` runs it: a `struct = ..`
  record a fields plan of `encrypt_into` fields, a `plaintext = T` record
  `Plan::value::<T>().encrypt_into::<(A, B, ..)>()` over its outputs. The
  bytes are the same as before. `DecryptInto` is unchanged.
- `Plan::value::<S>().context_field::<C>()` (`plan::ContextFieldStart`,
  `plan::Stored`): a one-value plan whose output is `(C, T)`, the call's
  context carried out beside the target, run through
  `ValuePlan::encryption_with_context` and
  `ValuePlan::decryption_with_context` (checked against an
  `ExpectedContext` before any key request). A `Typed` plan gains
  `encryption_with_context::<K, C>()`, run under a context of any type the
  target accepts.
- `target::JoinContext` (sealed): the context a tuple of targets takes,
  the one every element accepts. A tuple of ciphertexts takes an
  `AeadContext`; a ciphertext beside a term takes a `CallerContext`.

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
