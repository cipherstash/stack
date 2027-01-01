//! Derive the declarations of encrypted records.
//!
//! Derive `EncryptTarget<P>` and `DecryptSource<P>` on the struct that holds
//! the encrypted form of a plaintext `P`. Then:
//!
//! - `value.encrypt_into(&keyset)` takes the plaintext by value, encrypts
//!   it, and wipes it;
//! - `Protected::<P>::decrypt_from(record, &cipher)` decrypts the record into
//!   a `Protected`, which wipes the plaintext when it is dropped.
//!
//! The generated code describes the encryption. Stack Encrypt runs it. The
//! generated code is never given a cipher.
//!
//! ```
//! use stack_encrypt::target::{DecryptSource, EncryptTarget};
//! use stack_encrypt::{nonempty, Controlled, DecryptFrom, EncryptInto, Protected, StackCipher, StackCipherText};
//! use stack_encrypt::index::EqualityTerm;
//!
//! #[derive(EncryptTarget, DecryptSource)]
//! #[stash(plaintext = String)]
//! struct TextEq {
//!     #[stash(context_field)]
//!     identifier: &'static str,
//!     c: StackCipherText,
//!     hm: EqualityTerm,
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! // The output type selects a ciphertext and an equality term. The context
//! // is stored in `identifier`. The value is moved in, and wiped once it is
//! // sealed.
//! let value = String::from("alice@example.com");
//! let encrypted: TextEq = value.encrypt_into_with_context(&keyset, nonempty!("users/email")).await?;
//! // Passing the expected context refuses a value stored under any other
//! // context, before any key is requested.
//! let opened = Protected::<String>::decrypt_from_with_context(encrypted, &cipher, nonempty!("users/email")).await?;
//! # assert_eq!(opened.risky_ref(), "alice@example.com");
//! # Ok::<(), Box<dyn std::error::Error>> (())
//! # }).unwrap();
//! ```
//!
//! For a `plaintext` record without a context field, every field uses the
//! caller's context: a field takes no literal context of its own. A record
//! made only of ciphertexts can declare `context_type = AeadContext` and
//! accept a context type that implements `IntoAad` alone, as the ciphertext
//! leaf itself does.
//! `struct = User, scope = "users"` selects plaintext fields
//! and binds each under the pair `("users", "<field>")`, which renders
//! `users/<field>` as its ZeroKMS descriptor; `identity = ".."` on a field keys
//! it under `users/<identity>` instead.
//!
//! # Scopes and bindings
//!
//! A `struct` record lists the parts of its context that are not declared,
//! each a scope or a binding. A scope is a part a query supplies too, such
//! as a tenant. A binding ties a ciphertext to one row, such as a row ID. A
//! query does not know it, so a bound row is still found by a query under
//! the scopes.
//!
//! - `scope(tenant: u64)`: the caller passes the scope on every call, as
//!   `Scope::new(tenant)`.
//! - `bind(row: u128)`: the caller passes the binding on every call, as
//!   `Bind::new(row)`, or `Scope::new(tenant).bind(row)` with a scope.
//! - `scope(field = "tenant")` and `bind(field = "id")`: the part is stored
//!   in the row, in the `#[stash(passthrough)]` field derived from that
//!   plaintext field. Encrypt reads it from the plaintext. Decrypt reads it
//!   from the row, and checks it against a part the reader passes.
//!
//! A part the record does not list does not compile. The record's
//! `ContextInput` is `RequiredContext<Parts<..>>` when the caller supplies
//! a part, and the caller's value converts into it.
//!
//! A part stored in the row is a passthrough field, which is not
//! authenticated. It protects the row only when it is the identity the
//! database enforces, such as the primary key: a writer who copies the
//! row's `id` and ciphertext together gets a record that opens and reports
//! that `id`. A reader that has the row's identity passes it as well, as
//! `Scope::new(42u64).bind(9u128)` does below. A mismatch is refused before
//! any key is requested.
//!
//! ```
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::context::{Bind, Scope};
//! use stack_encrypt::target::{DecryptSource, EncryptTarget};
//! use stack_encrypt::{DecryptFrom, EncryptInto, Encrypted, StackCipher};
//! use zeroize::Zeroize;
//!
//! #[derive(Zeroize)]
//! struct User { tenant: u64, email: String }
//!
//! #[derive(EncryptTarget, DecryptSource)]
//! #[stash(struct = User, scope = "users", scope(field = "tenant"), bind(row: u128))]
//! struct EncryptedUser {
//!     #[stash(passthrough)]
//!     tenant: u64,
//!     email: Encrypted<EqualityTerm>,
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! let user = User { tenant: 42, email: "ada@example.com".into() };
//! // The tenant comes from the plaintext. The row ID comes from the caller.
//! let stored: EncryptedUser = user.encrypt_into_with_context(&keyset, Bind::new(9u128)).await?;
//! assert_eq!(stored.tenant, 42);
//! // The row ID must be passed. The tenant may be passed, to check it.
//! let back = User::decrypt_from_with_context(stored, &keyset, Scope::new(42u64).bind(9u128)).await?;
//! assert_eq!(back.email, "ada@example.com");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```
//!
//! The storage envelope itself adds no
//! cryptographic map-entry context. Vitamin C still binds keys inside plaintext
//! maps and preserves authenticated absence and empty-container markers.
//!
//! # Field references
//!
//! A `struct` record also emits one field reference per derived field, as an
//! associated constant named after the field in upper case:
//! `EncryptedUser::EMAIL` for a field `email` (`EncryptedDoc::TYPE` for
//! `r#type`). A field reference is the value a typed query of the field starts
//! from. It has one method per operator the field's indexes answer,
//! checked at compile time: one index (`Encrypted<EqualityTerm>`), several
//! (`Encrypted<(EqualityTerm, MatchTerms)>`, each operator answered by the
//! one index that answers it), or a nullable field of either
//! (`Option<Encrypted<EqualityTerm>>`).
//!
//! To query a field of a record that is itself a field, call `field` on
//! the outer field's reference:
//! `EncryptedAccount::ADDRESS.field(EncryptedAddress::STREET)`. A nullable
//! record field, `Option<EncryptedAddress>`, has the same method. If the
//! inner record lists a scope, the query needs each record's scope,
//! outermost first.
//!
//! `#[stash(json(ordered = { "$.age": u32 }))]` on a field whose type stores
//! a JSON document names the JSON index's options: the paths whose numbers
//! and strings carry an ordering term, each with the type of its values,
//! and `sealed_root = false` to turn the sealed root off. The field is
//! sealed under them, and its field reference's JSON queries (`contains`,
//! `at`, `elements`, `predicate`, `children`) derive under them. The derive
//! parses each path at compile time and gives it a typed method:
//! `PROFILE.at().age().gt(30)`. Without it the field takes the default
//! options, which order no path.
//!
//! `#[stash(query = String)]` on a field states the type its queries take,
//! so each of its field reference's methods takes that type alone. The derive checks
//! it against the plaintext struct's field, which is that type or an
//! `Option` of it. Without it, an equality field reference takes any type its index
//! accepts, since the derive does not see the plaintext struct's field
//! types otherwise. On a field whose field reference has no operator method, such
//! as a record field or a `StackCipherText`, it does nothing beyond that
//! check. A record that lists a caller scope
//! gives its field references that scope's type, and the query takes it with
//! `.scope(..)`, once; a record with none gives a query that is ready at
//! once. No binding can be given. The query ends with `.encrypt(&keyset)`
//! and derives under the context the derive sealed the field under, so it
//! is the stored term. See `stack_encrypt::FieldReference`. The constant's name is
//! the field's in upper case, so a record cannot define another constant
//! of that name; a tuple field has no name, so no field reference.
//!
//! Ciphertext and term operations compose before awaiting, preserving batched
//! key requests. Terms alone need only their respective PRF or ordering trait.
//! A record of terms alone, such as a query value, derives `EncryptTarget`
//! alone.
//!
//! # What the derives emit
//!
//! `#[derive(EncryptTarget)]` composes the declarations of the record's
//! fields, from the combinators in `stack_encrypt::target`:
//!
//! - A `struct = User, scope = "users"` record runs each field's own target
//!   over the plaintext field it is derived from, under the field's
//!   context: `("users", "<field>")`, or `("users", "<identity>")` where
//!   `identity = ".."` names another segment.
//! - A `plaintext = T` record runs every field's target over the whole
//!   value, under the one context the caller supplies. With a
//!   `#[stash(context_field)]`, the record stores that context. Its
//!   `EncryptTarget::indexes()` is the fields' indexes.
//!
//! `#[derive(DecryptSource)]` opens a `plaintext = T` record through its one
//! decryptable field, or the one `#[stash(decrypt)]` names, under the
//! record's context. It opens each field of a `struct` record through the
//! field type's `DecryptField`, under `<scope>/<identity>`, extended by the
//! record's scopes and bindings. So every field type of a `struct` record
//! that derives `DecryptSource` implements `DecryptField<F, CallerContext>`
//! for the plaintext field `F` it is derived from. Every target in
//! `stack_encrypt` does, and so does every record that derives
//! `DecryptSource`. A field whose type does not is refused at compile time,
//! at the field.
//!
//! The derive sees field types by name, not the indexes they declare. So
//! one mistake is refused when the record runs, before any key is
//! requested, and not at compile time: two indexes that answer one
//! operator. A `plaintext` record with two fields of one index
//! (`EqualityTerm` twice), and a field whose type declares one index twice
//! (`Encrypted<(EqualityTerm, EqualityTerm)>`), fail with
//! `Error::Plan(PlanError::DuplicateIndex { .. })`. An ORE term beside an
//! OPE term fails with `PlanError::IndexOverlap`.
//!
//! # A field in your own storage format
//!
//! A record's fields need not be the core types. A field type that stores
//! encrypted output in its own shape declares the core operation that produces
//! it and finishes the declaration with `.transcode()`: the cipher runs the
//! operation and then hands its native output, leaf by leaf, to a
//! `Visitor` (in `stack_encrypt::sealed`) the field type
//! names. The visitor implements only the shapes the field stores; the trait's
//! defaults refuse every other shape with `Error::UnsupportedShape`. Nothing
//! is serialised, re-encrypted, or gathered into an intermediate tree on the
//! way, so the bytes the visitor stores are the bytes the canonical path opens.
//!
//! ```
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::sealed::{Transcode, Visitor};
//! use stack_encrypt::target::{self, EncryptTarget};
//! use stack_encrypt::context::{CallerContext, RequiredContext};
//! use stack_encrypt::{
//!     CipherText, Controlled, Decryptable, EncryptInto, Encryption, Error, Encrypt, EncryptRef,
//!     Protected, SealedValue, StackCipher, nonempty,
//! };
//! use zeroize::Zeroize;
//!
//! /// A column that stores one sealed leaf as bytes.
//! struct LeafBytes(Vec<u8>);
//!
//! struct LeafBytesVisitor;
//! impl Visitor for LeafBytesVisitor {
//!     type Value = LeafBytes;
//!     // The one shape this column stores. A sequence or a map would reach a
//!     // default method and be refused, never flattened.
//!     fn sealed(self, leaf: SealedValue) -> Result<LeafBytes, Error> {
//!         Ok(LeafBytes(leaf.to_bytes()))
//!     }
//! }
//! impl Transcode for LeafBytes {
//!     type Visitor = LeafBytesVisitor;
//!     fn visitor() -> LeafBytesVisitor {
//!         LeafBytesVisitor
//!     }
//! }
//! // Whether the field holds recoverable ciphertext. The derive asks every
//! // field, so that a record can itself be a field of another record.
//! impl Decryptable for LeafBytes {
//!     const DECRYPTABLE: bool = true;
//! }
//! // The declaration: the canonical ciphertext operation, read into this type.
//! // It seals under the AEAD half of the context the record threads to it.
//! impl<S: Encrypt + EncryptRef + Zeroize> EncryptTarget<S> for LeafBytes {
//!     type ContextInput = RequiredContext<CallerContext>;
//!     fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
//!     where
//!         S: 's,
//!     {
//!         target::ciphertext().accepting().transcode()
//!     }
//! }
//!
//! // The record uses it like any core field type.
//! #[derive(EncryptTarget)]
//! #[stash(plaintext = String)]
//! struct TextEq {
//!     #[stash(context_field)]
//!     identifier: &'static str,
//!     c: LeafBytes,
//!     hm: EqualityTerm,
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! let value = String::from("alice@example.com");
//! let context = nonempty!("users/email");
//! let encrypted: TextEq = value.encrypt_into_with_context(&keyset, context.clone()).await?;
//!
//! // What the column holds is the leaf itself: the canonical path opens it.
//! let leaf = SealedValue::from_bytes(&encrypted.c.0)?;
//! // Opened into `Protected`, so the plaintext is wiped when it drops.
//! let opened: Protected<String> = cipher.decrypt(CipherText::Single(leaf), context).await?;
//! assert_eq!(opened.risky_ref(), "alice@example.com");
//! # Ok::<(), Box<dyn std::error::Error>> (())
//! # }).unwrap();
//! ```
//!
//! To decrypt the plaintext through the record, the field type also
//! implements `DecryptSource` and `DecryptField`, and the record derives
//! `DecryptSource`. The crate's `transcode` integration test shows the full
//! set.
//!
//! # A stored struct
//!
//! A stored struct is the form that a program writes for one encrypted
//! value, such as an email in one column of a row. It names its error with
//! `#[stash(error = Type)]`: `TranscodeError` from
//! `stack_encrypt::output::stored`, or a type of its own that implements
//! `VisitorError`. A struct with `error` gets the typed half of the
//! derives. `#[derive(EncryptTarget)]` alone writes both ways of it:
//!
//! - the visitor `NameVisitor<T>`, and a `Transcode` impl.
//!   `output.transcode::<Name>()` builds the struct from the typed output
//!   of a declaration, of each plaintext that the struct lists.
//! - an `IntoOutput` impl. `name.into_output()` gives the output back, for
//!   `decrypt_typed`.
//!
//! The type of each field says which encrypted component it stores, as a
//! field type tells serde how to read it. An encrypted component is one of
//! the things an output has: the sealed value, the path, one term, or one
//! label. A field needs no attribute for
//! its component. `SealedValue` stores the sealed value, `Path` the labelled
//! path, `EqualityTerm` an equality term, `MatchTerms<C>` the match terms
//! under the options of `C`, and `TenantId<V>` the tenant.
//!
//! A field type implements `stack_encrypt::output::stored::EncryptedFrom` for
//! each plaintext. A crate that stores a component in a form of its own
//! implements it for its own type. A field that stores no component takes a
//! default. A version field is one: `#[stash(default = Self::VERSION)]`.
//!
//! `#[derive(DecryptSource)]` writes nothing of the typed half. On a stored
//! struct with the typed half only, it does not compile. The error says to
//! derive `EncryptTarget` alone.
//!
//! A stored struct with `#[stash(path = ..)]` also gets its declaration:
//! one `Declared<T>` impl for each plaintext. The derive builds the
//! declaration from the attributes `path`, `partition(..)`, and `bind(..)`
//! on the struct, and from the encrypted components of the fields. The
//! declaration of `EmailRow` below has an equality index for `hm`. It has
//! the labelled path `emails`, and a labelled tenant that the caller
//! gives.
//!
//! `path` takes one segment. A stored struct with a `path` is a value of
//! its own, with no parent in its context. A value under a parent is a
//! field of a record, and the record states the segment of the parent.
//!
//! A stored struct with a field marked `#[stash(context_field)]` also gets
//! the older half, as an EQL type does. Then the older target and a
//! declaration both build it. The older half reads the struct without
//! `error`, `path`, `partition`, and `bind`, and the typed half ignores
//! `context_field` and `default`. With no `context_field`, a stored struct
//! gets the typed half only.
//!
//! A struct with both halves derives both names. `EncryptTarget` writes the
//! encrypt code of the older half, and both ways of the typed half.
//! `DecryptSource` writes the decrypt code of the older half.
//!
//! Use a stored struct when a declaration encrypts one value and a program
//! stores its components in fields of its own.
//! [Stored structs](#stored-structs) lists the attributes.
//!
//! `keyset.encrypt_stored(plaintext)` encrypts under that declaration, into
//! the struct that the `let` names. `cipher.decrypt_stored(row)` opens the
//! struct again. Each call takes the value of each partition and bind that
//! the caller gives. A call that lacks one does not compile.
//!
//! ```
//! use stack_encrypt::context::TenantId;
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::output::stored::TranscodeError;
//! use stack_encrypt::output::Path;
//! use stack_encrypt::target::EncryptTarget;
//! use stack_encrypt::{SealedValue, StackCipher};
//!
//! /// An email as a row stores it: its version, its path, its sealed value,
//! /// its tenant, and its equality term.
//! #[derive(EncryptTarget)]
//! #[stash(plaintext = String, error = TranscodeError)]
//! #[stash(path = "emails", partition(label, TenantId<u64>))]
//! struct EmailRow {
//!     #[stash(default = Self::VERSION)]
//!     version: u8,
//!     path: Path,
//!     sealed: SealedValue,
//!     tenant: TenantId<u64>,
//!     hm: EqualityTerm,
//! }
//!
//! impl EmailRow {
//!     /// The version of each stored email.
//!     const VERSION: u8 = 1;
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let row: EmailRow = cipher
//!     .default_keyset()
//!     .encrypt_stored(String::from("ada@example.com"))
//!     .with_partition(TenantId(42u64))
//!     .await?;
//! assert_eq!(row.tenant, TenantId(42), "the row should store the tenant");
//! assert_eq!(row.version, EmailRow::VERSION, "the row should have the version");
//!
//! // Later, the program reads the row back and opens it.
//! let opened: String = cipher.decrypt_stored(row).expect(TenantId(42u64)).await?;
//! assert_eq!(opened, "ada@example.com", "the row should open to the email");
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```
//!
#![doc = include_str!("../docs/attributes.md")]
#![doc(html_favicon_url = "https://cipherstash.com/favicon.ico")]
#![deny(unsafe_code)]
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::mem_forget,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::dbg_macro,
    clippy::todo,
    clippy::unimplemented
)]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::expect_used))]
#![cfg_attr(test, allow(clippy::panic))]

use proc_macro::TokenStream;
use stored::Halves;
use syn::{parse_macro_input, DeriveInput};

mod attrs;
mod declared;
mod json_paths;
mod names;
// The copy of `names` in `recipher-derive`, for the test that runs the same
// inputs through both copies.
mod owned_decrypt;
mod owned_encrypt;
mod predicate;
mod query;
#[cfg(test)]
#[path = "../../recipher-derive/src/names.rs"]
mod recipher_names;
mod record;
mod shape;
mod stored;

/// Derive the owned `EncryptTarget` declaration for a record struct. See
/// the [crate documentation](crate) for what the derive emits. The attributes
/// it accepts are reproduced below.
///
/// On a stored struct, a struct with `#[stash(error = Type)]`, the derive
/// writes both ways of the typed half. See
/// [A stored struct](crate#a-stored-struct).
#[doc = include_str!("../docs/attributes.md")]
#[proc_macro_derive(EncryptTarget, attributes(stash))]
pub fn derive_encrypt_target(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    encrypt_target(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derive the owned `DecryptSource<Plaintext>` declaration for a record
/// struct, with one impl for each `plaintext` type. The derive also
/// implements `DecryptField`, so the record can be a field of another
/// record.
///
/// The derive also implements `DecryptSource<Protected<Plaintext>>` for each
/// listed plaintext, so `Protected::<User>::decrypt_from(record, &cipher)`
/// returns a value that is wiped when it is dropped. A bare `User` is not.
/// See [Owned records](crate#owned-records).
///
/// The derive writes nothing of the typed half of a stored struct.
/// `EncryptTarget` writes both ways of it. On a stored struct with no field
/// marked `#[stash(context_field)]`, the derive does not compile. See
/// [A stored struct](crate#a-stored-struct).
#[doc = include_str!("../docs/attributes.md")]
#[proc_macro_derive(DecryptSource, attributes(stash))]
pub fn derive_decrypt_source(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    decrypt_source(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derive the code of a query struct: the operand of a query, such as the
/// value that SQL compares a column with.
///
/// A query struct stores the terms of the query, and may store its path. It
/// has no sealed value and no label, because a query is never decrypted. The
/// derive writes its visitor and its `Transcode` impl. It writes no way
/// back.
///
/// `#[stash(plaintext = String)]` states a plaintext of the query: the type
/// of the value that the call takes. A struct states one or more. A range
/// takes a pair, such as `plaintext = (u32, u32)`.
/// `#[stash(satisfies(op::Eq = Email))]` names the operator and the stored
/// type that the struct is the query struct of. See
/// [Query structs](crate#query-structs) for the attributes.
///
/// Here a program finds the users of the tenant 42 with an email.
/// `EmailQuery` is the operand that it compares the column of the email
/// with. The stored type of the field, `Email`, names `EmailQuery` for
/// `op::Eq`. So the `let` of the query names no type.
///
/// ```
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::output::stored::TranscodeError;
/// use stack_encrypt::output::Path;
/// use stack_encrypt::target::{EncryptTarget, QueryTarget};
/// use stack_encrypt::{op, Decrypt, Encrypt, SealedValue, StackCipher};
///
/// #[derive(Encrypt, Decrypt, zeroize::Zeroize)]
/// struct User {
///     id: u64,
///     email: String,
/// }
///
/// /// An email as a field of a record stores it.
/// #[derive(EncryptTarget)]
/// #[stash(plaintext = String, error = TranscodeError)]
/// struct Email {
///     path: Path,
///     sealed: SealedValue,
///     tenant: TenantId<u64>,
///     hash: EqualityTerm,
/// }
///
/// /// A user as a stored record of `users`. The caller gives the tenant.
/// #[derive(EncryptTarget)]
/// #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
/// struct EncryptedUser {
///     #[stash(passthrough)]
///     id: u64,
///     email: Email,
/// }
///
/// /// The operand of `=` on an email: its version, its path, and its
/// /// equality term.
/// #[derive(QueryTarget)]
/// #[stash(plaintext = String, satisfies(op::Eq = Email))]
/// struct EmailQuery {
///     #[stash(default = Self::VERSION)]
///     version: u8,
///     path: Path,
///     hash: EqualityTerm,
/// }
///
/// impl EmailQuery {
///     /// The version of each operand of an email.
///     const VERSION: u8 = 1;
/// }
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let ada = User { id: 7, email: "ada@example.com".into() };
/// let stored: EncryptedUser = keyset.encrypt_stored(ada).with_partition(TenantId(42u64)).await?;
///
/// let operand = keyset
///     .encrypt_with(EncryptedUser::EMAIL.query::<op::Eq>(), "ada@example.com")
///     .with_partition(TenantId(42u64))
///     .await?;
/// assert_eq!(operand.hash, stored.email.hash, "the operand should find the stored email");
/// assert_eq!(operand.path, stored.email.path, "the operand should have the path of the field");
/// assert_eq!(operand.version, EmailQuery::VERSION, "the operand should have its version");
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// A program that needs the terms alone, with no query struct, writes
/// `EncryptedUser::EMAIL.query::<op::Eq>().encrypt(value, &keyset).typed()`.
/// That call returns an `EncryptedQuery`.
///
/// A struct can derive both the older `EncryptTarget` and `QueryTarget`, as
/// the query types of EQL do. Both read `plaintext = T`, so one `plaintext`
/// serves both. The derive ignores `context_field` on a field, a key of
/// the older `EncryptTarget`. A derive cannot see the other derives of the
/// struct. So it cannot refuse `context_field` on a struct that derives
/// `QueryTarget` alone. There it does nothing.
#[doc = include_str!("../docs/attributes.md")]
#[proc_macro_derive(QueryTarget, attributes(stash))]
pub fn derive_query_target(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    query::query_target(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// The code of `#[derive(EncryptTarget)]`: the encrypt code of the older
/// half, and both ways of the typed half, for each half that `input` gets.
fn encrypt_target(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    match Halves::of(&input)? {
        Halves::Older => owned_encrypt::derive(query::without_satisfies(&input)),
        Halves::Typed => stored::encrypt_target(&input),
        Halves::Record => record::encrypt_target(&input),
        Halves::Both => {
            // The typed half first: its refusal of a key that a field took
            // before, such as `ciphertext`, says what to do.
            let typed = stored::encrypt_target(&input)?;
            let mut code = owned_encrypt::derive(stored::older_half(&input))?;
            code.extend(typed);
            Ok(code)
        }
    }
}

/// The code of `#[derive(DecryptSource)]`: the decrypt code of the older
/// half, for a struct that gets it.
///
/// `EncryptTarget` writes both ways of the typed half. So a stored struct
/// with the typed half only gets nothing from this derive, and the derive
/// refuses it. A struct that the typed half refuses gets that refusal
/// first, so the advice to derive `EncryptTarget` alone does not lead to a
/// second refusal.
fn decrypt_source(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    match Halves::of(&input)? {
        Halves::Older => owned_decrypt::derive(input),
        Halves::Typed => {
            stored::Stored::parse(&input)?;
            Err(stored::decrypt_source_refusal(&input))
        }
        Halves::Record => {
            record::StoredRecord::parse(&input)?;
            Err(record::decrypt_source_refusal(&input))
        }
        Halves::Both => {
            stored::Stored::parse(&input)?;
            owned_decrypt::derive(stored::older_half(&input))
        }
    }
}

/// `stack_encrypt::predicate!`, given the path `stack-encrypt` is reached by:
/// `predicate_with_crate!($crate; reference, "text", variables…)`. Called
/// by that macro, which passes its `$crate`, and by nothing else.
#[doc(hidden)]
#[proc_macro]
pub fn predicate_with_crate(input: TokenStream) -> TokenStream {
    predicate::expand(input.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    /// An EQL type with the attributes of both halves, as `eql-codegen`
    /// writes it.
    fn with_both_halves() -> DeriveInput {
        parse_quote! {
            #[stash(plaintext = String)]
            #[stash(plaintext = Option<String>)]
            #[stash(error = crate::encryption::OutputError)]
            #[derive(Clone, Debug)]
            pub struct TextEq {
                #[stash(default)]
                pub v: SchemaVersion,
                #[stash(context_field)]
                pub i: Identifier,
                pub c: Ciphertext,
                pub hm: Hmac256,
                #[stash(default)]
                #[serde(default, skip_serializing_if = "Labels::is_empty")]
                pub l: Labels,
            }
        }
    }

    /// The same struct without `error`: the EQL type as it is written for
    /// the older half alone.
    fn older_half_only() -> DeriveInput {
        parse_quote! {
            #[stash(plaintext = String)]
            #[stash(plaintext = Option<String>)]
            #[derive(Clone, Debug)]
            pub struct TextEq {
                #[stash(default)]
                pub v: SchemaVersion,
                #[stash(context_field)]
                pub i: Identifier,
                pub c: Ciphertext,
                pub hm: Hmac256,
                #[stash(default)]
                #[serde(default, skip_serializing_if = "Labels::is_empty")]
                pub l: Labels,
            }
        }
    }

    /// `text` with no spaces, so a fragment does not depend on how the
    /// tokens are spaced: `> >` is printed as `>>` after a group. The tests
    /// of `stored` use it too.
    pub(super) fn squeezed(text: &str) -> String {
        text.replace(' ', "")
    }

    /// True when the code `code` names `item` of `stack_encrypt`'s private
    /// module, such as `IntoOutput`.
    fn names_private(code: &proc_macro2::TokenStream, item: &str) -> bool {
        squeezed(&code.to_string()).contains(&format!("::stack_encrypt::__private::{item}<"))
    }

    mod given_a_struct_with_both_halves {
        use super::*;

        #[test]
        fn encrypt_target_writes_the_older_half_of_the_struct_without_the_typed_attributes() {
            let older = owned_encrypt::derive(older_half_only())
                .unwrap_or_else(|error| panic!("the older half should take the struct: {error}"));
            let typed = stored::encrypt_target(&with_both_halves())
                .unwrap_or_else(|error| panic!("the typed half should take the struct: {error}"));
            let mut expected = older;
            expected.extend(typed);

            let both = encrypt_target(with_both_halves())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert_eq!(
                both.to_string(),
                expected.to_string(),
                "the code should be the older half of the struct without `error`, \
                 token for token, then the typed half"
            );
        }

        #[test]
        fn encrypt_target_writes_both_ways_of_the_typed_half() {
            let both = encrypt_target(with_both_halves())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert!(
                names_private(&both, "Transcode"),
                "EncryptTarget should write the way in: {both}"
            );
            assert!(
                names_private(&both, "IntoOutput"),
                "EncryptTarget should write the way back: {both}"
            );
        }

        #[test]
        fn decrypt_source_writes_the_older_half_of_the_struct_without_the_typed_attributes() {
            let older = owned_decrypt::derive(older_half_only())
                .unwrap_or_else(|error| panic!("the older half should take the struct: {error}"));

            let both = decrypt_source(with_both_halves())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert_eq!(
                both.to_string(),
                older.to_string(),
                "the code should be the older half of the struct without `error`, \
                 token for token, and nothing else"
            );
            assert!(
                !names_private(&both, "IntoOutput") && !names_private(&both, "Transcode"),
                "DecryptSource should write nothing of the typed half: {both}"
            );
        }
    }

    mod given_a_struct_with_the_typed_half_only {
        use super::*;

        fn email() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                pub struct Email {
                    i: Path,
                    c: SealedValue,
                    hm: EqualityTerm,
                }
            }
        }

        #[test]
        fn encrypt_target_writes_both_ways_of_the_typed_half() {
            let code = encrypt_target(email())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert!(
                names_private(&code, "Transcode"),
                "EncryptTarget should write the way in: {code}"
            );
            assert!(
                names_private(&code, "IntoOutput"),
                "EncryptTarget should write the way back: {code}"
            );
        }

        #[test]
        fn decrypt_source_is_refused_and_told_to_derive_encrypt_target_alone() {
            let refusal = match decrypt_source(email()) {
                Ok(code) => panic!("DecryptSource should refuse the struct, not write: {code}"),
                Err(error) => error.to_string(),
            };

            assert!(
                refusal.contains("`DecryptSource` writes nothing for the stored struct `Email`"),
                "the refusal should say that DecryptSource writes nothing: {refusal}"
            );
            assert!(
                refusal.contains("`#[derive(EncryptTarget)]` writes both ways of a stored struct"),
                "the refusal should say that EncryptTarget writes both ways: {refusal}"
            );
            assert!(
                refusal.contains("Remove `DecryptSource`, and derive `EncryptTarget` alone"),
                "the refusal should say what to do: {refusal}"
            );
        }

        #[test]
        fn decrypt_source_gives_the_refusal_of_the_typed_half_first() {
            let tuple: DeriveInput = parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                pub struct Email(SealedValue);
            };

            let refusal = match decrypt_source(tuple) {
                Ok(code) => panic!("DecryptSource should refuse the struct, not write: {code}"),
                Err(error) => error.to_string(),
            };

            assert!(
                refusal.contains("the stored struct `Email` has fields with no names"),
                "the refusal of the typed half should come before the advice to derive \
                 EncryptTarget alone: {refusal}"
            );
        }
    }

    mod given_a_struct_with_no_ciphertext_field {
        use super::*;

        fn text_eq() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String)]
                struct TextEq {
                    #[stash(context_field)]
                    identifier: &'static str,
                    c: StackCipherText,
                    hm: EqualityTerm,
                }
            }
        }

        #[test]
        fn encrypt_target_writes_the_older_encrypt_code_alone() {
            let older = owned_encrypt::derive(text_eq())
                .unwrap_or_else(|error| panic!("the older half should take the struct: {error}"));

            let code = encrypt_target(text_eq())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert_eq!(
                code.to_string(),
                older.to_string(),
                "EncryptTarget should write the older encrypt code, token for token"
            );
        }

        #[test]
        fn decrypt_source_writes_the_older_decrypt_code_alone() {
            let older = owned_decrypt::derive(text_eq())
                .unwrap_or_else(|error| panic!("the older half should take the struct: {error}"));

            let code = decrypt_source(text_eq())
                .unwrap_or_else(|error| panic!("the derive should take the struct: {error}"));

            assert_eq!(
                code.to_string(),
                older.to_string(),
                "DecryptSource should write the older decrypt code, token for token"
            );
        }
    }
}
