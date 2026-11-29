# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This crate holds the derive macros of `stack-encrypt`, and releases with it.
`stack-encrypt` re-exports the macros, so use them from there. The
`stack-encrypt` CHANGELOG describes the traits the macros implement. Its
`[0.1.0]` and `[0.2.0]` sections record this crate's changes before 0.3.0.

## [0.3.0]

### Breaking

- **`#[derive(EncryptFrom)]` and `#[derive(DecryptInto)]` are removed.**
  Derive `EncryptTarget` and `DecryptSource` instead, the owned record
  declarations. The record takes the plaintext by value and wipes it. The
  plaintext type must implement `Zeroize`. A `struct = ..` record must
  name every field of its plaintext, as a sealed field or as a
  `#[stash(passthrough)]` field. The `stack-encrypt` CHANGELOG has the
  upgrade table, under "The structural API is removed".
- **The record attribute `context = ".."` is now `scope = ".."`.** The
  value is the record's name and the first scope of each field's context.
  The stored data does not change. Write
  `#[stash(struct = User, scope = "users")]`. The old spelling is a
  compile error that names the new one.
- **A field-level `#[stash(context = "..")]` is removed.** On a
  `plaintext = T` record, remove it: all outputs of the record share the
  caller's context. On a field of a `struct = ..` record, write
  `#[stash(identity = "..")]`. It keys the field under
  `("<scope>", "<identity>")`. Either way the field moves to a different
  context from the one 0.2.0 used. Data written by 0.2.0 does not decrypt
  under it. Its terms do not match new query terms either, so re-encrypt
  that data.
- **`#[stash(nested)]` is removed.** A field whose type is a record is an
  ordinary field, keyed under `("<scope>", "<field>")`, and its own fields
  sit under that. That is a different context from the one 0.2.0 used, so
  re-encrypt that data.
- **A plaintext field of a `struct = ..` record has one output.** 0.2.0
  accepted several fields `from` one plaintext field. Write one field of
  type `Encrypted<Terms>` instead, such as
  `email: Encrypted<EqualityTerm>`. Its ciphertext and terms are derived
  under the same context as before, so stored data still opens and its
  terms still match.
- **A record that declares one index twice is refused when it is
  encrypted**, with `PlanError::DuplicateIndex`, before any key is
  requested. 0.2.0 wrote the same term twice.

### Added

- **Field references.** `#[derive(EncryptTarget)]` on a `struct = ..`
  record emits one field reference per field, as an associated constant
  named after the field in upper case, such as `EncryptedUser::EMAIL`. A
  field reference has one method for each operator its field's indexes
  answer, and builds a query under the field's own context and options.
  `#[stash(query = T)]` states the type a field's queries take.
- **Scopes and bindings.** A record lists the parts of its context that
  the caller supplies, with `scope(name: T)` and `bind(name: T)`. A part
  stored in a passthrough field of the row is listed with
  `scope(field = "..")` or `bind(field = "..")`.
- **Typed JSON paths.** The attribute `#[stash(json(..))]` on a JSON
  document field takes `ordered`, `paths`, `names`, and `sealed_root`. It
  names the JSON index's options and the type of the values at each path. The
  derive parses each path at compile time with the grammar of
  `stack-encrypt-jsonpath`, the crate this one now depends on. It
  generates the field's typed query methods, and the lookups that
  `stack_encrypt::predicate!` checks a predicate against.
- **`#[stash(identity = "..")]`** on a field of a `struct = ..` record
  keys it under that segment in place of the field's name.
- **`contexts()`** on every derived record lists the context of each
  field, with a placeholder for each part the caller supplies, before any
  key is requested.
- **`DecryptSource<Protected<P>>`.** The decrypt derive also implements
  it for each plaintext type the record names. So
  `Protected::<User>::decrypt_from(record, &cipher)` returns the plaintext
  inside a `Protected`. The `Protected` wipes it when it is dropped.
- **A field type that stores its own context** can be a field of a
  `struct = ..` record. An EQL type is one. A record with
  `#[stash(context_field)]` is another.
- **Records nest.** A `plaintext = T` record can have a `struct = ..`
  record as a field. A `#[derive(DecryptSource)]` record can be a field of
  another record.
