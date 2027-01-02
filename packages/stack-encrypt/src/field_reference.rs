//! Field references: the value a typed query of a record field starts from.
//!
//! `#[derive(EncryptTarget)]` on a `struct = ..` record emits one field reference
//! per derived field, as an associated constant named after the field in
//! upper case: `EncryptedUser::EMAIL` for a field `email`. A field reference names
//! the field, the context the derive sealed it under (the record's scope,
//! then the field's identity), the field's target type, whose [`Answers`]
//! impls say which operators the field's indexes answer, and the scope the
//! record's caller supplies, if it lists one. So a query from a field reference uses
//! the declaration the derive wrote, and never a plan written by hand
//! beside it: the query term and the stored term come from one source.
//!
//! A field reference has one method per operator the field's indexes answer, checked
//! at compile time through [`Answers`]: a field of `Encrypted<EqualityTerm>`
//! has [`eq`](FieldReference::eq) and no `gt`, and the error names the index. A
//! field of several indexes, `Encrypted<(EqualityTerm, MatchTerms)>`, has
//! a method for each operator one of its indexes answers. A nullable field,
//! `Option<Encrypted<EqualityTerm>>`, has the methods a present value has.
//!
//! A record can list a scope. A scope is a value, such as a tenant ID,
//! that separates one group of rows from another. A record lists a scope
//! in one of two ways:
//!
//! - `scope(tenant: u64)`: the caller passes the scope when it encrypts.
//! - `scope(field = "tenant")`: each row stores the scope in a field.
//!
//! A query cannot read a row, so you pass the scope to the query in both
//! cases. Call [`scope`](FieldQuery::scope) once, with a value of the
//! scope's type. Until you do, the query has no
//! [`encrypt`](FieldQuery::encrypt) method. A query on a record that
//! lists no scope needs none, so you can encrypt it at once.
//!
//! A binding, such as a row ID, is not part of any query context. The
//! query type therefore has no `bind` method.
//!
//! `encrypt` ends the query. The method returns the query term that the
//! field's index sends for the operator ([`Supports::Query`]).
//!
//! ```
//! use stack_encrypt::index::{EqualityTerm, OreTerm};
//! use stack_encrypt::target::EncryptTarget;
//! use stack_encrypt::context::Scope;
//! use stack_encrypt::{EncryptInto, Encrypted, StackCipher};
//! use zeroize::Zeroize;
//!
//! #[derive(Clone, Zeroize)]
//! struct User {
//!     email: String,
//!     age: u32,
//! }
//!
//! #[derive(EncryptTarget)]
//! #[stash(struct = User, scope = "users", scope(tenant: u64))]
//! struct EncryptedUser {
//!     email: Encrypted<EqualityTerm>,
//!     age: Encrypted<OreTerm<u32>>,
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! let user = User { email: "ada@example.com".into(), age: 36 };
//! let stored: EncryptedUser = user.encrypt_into_with_context(&keyset, Scope::new(42u64)).await?;
//!
//! // The query from the field reference, under the same scope, is the stored term.
//! let by_email = EncryptedUser::EMAIL
//!     .eq("ada@example.com")
//!     .scope(Scope::new(42u64))
//!     .encrypt(&keyset)
//!     .await?;
//! assert_eq!(by_email, stored.email.terms);
//! let adults = EncryptedUser::AGE
//!     .between(18u32, 36)
//!     .scope(Scope::new(42u64))
//!     .encrypt(&keyset)
//!     .await?;
//! assert_eq!(adults.hi(), &stored.age.terms);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```
//!
//! These do not compile: `EncryptedUser::EMAIL.gt("x")`, since
//! `Encrypted<EqualityTerm>` answers no ordering
//! (`tests/ui/field_reference_operator_not_answered.rs`); `.encrypt(&keyset)` with
//! no scope, `.scope(Scope::new("42"))` for a `u64` tenant, and a second
//! `.scope(..)` (`tests/ui/field_query_needs_its_scope.rs`); and
//! `.bind(..)` on the query (`tests/ui/field_query_has_no_bind.rs`).
//!
//! # A field that stores a JSON document
//!
//! A field whose type stores a JSON document, such as
//! [`JsonDocument`](crate::index::json::JsonDocument), has the JSON queries in
//! place of the operator methods: [`contains`](FieldReference::contains),
//! [`contained_by`](FieldReference::contained_by), [`at`](FieldReference::at) with a
//! comparison, [`elements`](FieldReference::elements), [`predicate`](FieldReference::predicate)
//! and [`children`](FieldReference::children). The field's `#[stash(json(..))]`
//! names the paths its documents order, and the field queries under the
//! same options. See [`json`].
//!
//! # A field that is a record
//!
//! The type of a field can be another record, for example
//! `address: EncryptedAddress`. To query a field of the inner record,
//! start from the outer field's reference and call [`field`](FieldReference::field):
//!
//! ```text
//! EncryptedAccount::ADDRESS.field(EncryptedAddress::STREET).eq("Main St")
//! ```
//!
//! `field` returns a field reference of the inner field. The derive seals each
//! inner field under a context with these parts, in this order:
//!
//! 1. the inner field's own label, `addresses/street`
//! 2. the outer field's label, `accounts/address`
//! 3. the outer record's scope, if the outer record lists one
//!
//! A query from the returned field reference uses the same context, so the query
//! term matches the stored term. Call [`contexts`](FieldReference::contexts) on
//! the returned field reference to read that context.
//!
//! `field` accepts only a field reference of the record that is the field's type.
//! A field reference of any other record does not compile
//! (`tests/ui/field_reference_of_another_record.rs`).
//!
//! For a record nested three deep, call `field` once for each level:
//! `Outer::ACCOUNT.field(EncryptedAccount::ADDRESS).field(EncryptedAddress::STREET)`.
//!
//! A nullable record field, `address: Option<EncryptedAddress>`, has the
//! same `field` method ([`Holds`]). A row whose field is `None` stores no
//! term, so no query matches that row.
//!
//! ## An inner record that lists a scope
//!
//! The inner record can list a scope too, for example
//! `scope(field = "tenant")`. The derive puts that scope into the context
//! after the inner field's label and before the outer field's label.
//!
//! The query then needs one scope for each record that lists one. Start
//! with the outermost record's scope, and chain
//! [`Scope::scope`] for each record further in. Pass the result to
//! [`scope`](FieldQuery::scope):
//!
//! ```text
//! EncryptedCompany::OFFICE
//!     .field(EncryptedOffice::STREET)
//!     .eq("1 Main St")
//!     .scope(Scope::new(company_tenant).scope(office_tenant))
//! ```
//!
//! If only one of the records lists a scope, pass that scope alone:
//! `.scope(Scope::new(tenant))`. [`JoinScope`] works out the type that
//! `scope` accepts.
//!
//! These mistakes do not compile
//! (`tests/ui/field_reference_nested_query_needs_each_scope.rs`):
//!
//! - leaving out a scope
//! - passing a scope of the wrong type
//! - passing two scopes of different types in the wrong order
//!
//! Two scopes of the same type in the wrong order do compile. The query
//! then derives a term that matches no row.
//!
//! # The type a query takes
//!
//! An equality field reference takes a value of any type that the equality index
//! accepts: `EMAIL.eq(42u64)` compiles on a text field and matches
//! nothing, because the derive sees the record's field types and not the
//! plaintext struct's. A field states its type with
//! `#[stash(query = String)]`. Then each of its field reference's methods takes that
//! type alone ([`Takes`]), and the derive checks it against the plaintext
//! struct's field, which is that type or an `Option` of it. An order field reference
//! fixes the type without the attribute, since `OreTerm<S>` names it.
//!
//! A nullable field's reference without the attribute also takes an `Option`,
//! since the equality index accepts one. `NICK.eq(None::<String>)`
//! compiles and derives a term that no stored row holds: a `None` field
//! stores no term, and a field query is never `IS NULL`. Mark the field
//! `#[stash(query = String)]` to refuse it.
use std::marker::PhantomData;

use stack_kms::MaybeSend;
use zeroize::Zeroize;

pub mod json;

use crate::context::display::Contexts;
use crate::context::{DeclaredContext, NoScope, Scope, Scopes};
use crate::index::json::FieldOptions;
use crate::op::{
    Answers, Between, Eq, Gt, Gte, Input, LabelledTarget, Lt, Lte, Matches, Operator, QueryToken,
    Supports,
};
use crate::Pending;
use crate::{KeysetCipher, Label, NonEmpty};

/// A field of a derived record, as a value that a query starts from.
///
/// A field reference records the field's name and the context the derive sealed the
/// field under. The type parameters are:
///
/// - `W`: where the field is. [`Root<R>`] is a field of the record `R`,
///   and every field reference the derive emits has it. [`Nested<W>`] is a field of
///   a record that is itself a field, and [`field`](Self::field) returns
///   it.
/// - `T`: the field's target type.
/// - `C`: the scopes that a query from this field reference needs.
/// - `P`: the value type that a query from this field reference accepts. `P` is
///   [`TakesAny`], or [`Takes<String>`] for a field marked
///   `#[stash(query = String)]`.
/// - `D`: the paths a field that stores a JSON document declares, which
///   [`at`](Self::at) and [`elements`](Self::elements) reach. The derive
///   generates one type per field whose `#[stash(json(ordered = {..}))]`
///   names paths ([`json::DocumentPaths`]). Every other field has
///   [`json::TextPaths`].
///
/// `C` is one of these:
///
/// - [`NoScope`], for a record that lists no scope.
/// - `Scope<u64>`, for a record that lists `scope(tenant: u64)`, or
///   `scope(field = "tenant")` where the field is a `u64`.
/// - [`Scopes`], which lists two or more scopes with the outermost
///   record's first. `field` returns a field reference with `Scopes` when more
///   than one record lists a scope ([`JoinScope`]).
///
/// See the [module docs](self).
pub struct FieldReference<W, T, C = NoScope, P = TakesAny, D = json::TextPaths> {
    name: &'static str,
    scope: &'static str,
    identity: &'static str,
    contexts: fn() -> Contexts,
    /// The JSON index's options of a field that stores a document, which
    /// its JSON queries derive under: the ones the field's
    /// `#[stash(json(..))]` names, or `None` for the options its type
    /// seals under ([`JsonQueries::default_options`](crate::index::json::JsonQueries::default_options)).
    json: Option<FieldOptions>,
    place: W,
    target: FieldTags<T, C, P, D>,
}

/// The types a field reference is tagged with, and holds none of: the field's
/// target, its record's caller scope, its query type and its declared paths.
type FieldTags<T, C, P, D> = PhantomData<fn() -> (T, C, P, D)>;

impl<W: Copy, T, C, P, D> Clone for FieldReference<W, T, C, P, D> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<W: Copy, T, C, P, D> Copy for FieldReference<W, T, C, P, D> {}
impl<W: Place, T, C, P, D> std::fmt::Debug for FieldReference<W, T, C, P, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldReference")
            .field("name", &self.name)
            .field("scope", &self.scope)
            .field("identity", &self.identity)
            .field("within", &labels(&holders(&self.place)))
            .finish_non_exhaustive()
    }
}

impl<R, T, C, P, D> FieldReference<Root<R>, T, C, P, D> {
    /// A field reference for the field `name` of the record `R`, sealed under
    /// `scope` then `identity` by the record whose `contexts` function this
    /// is. For generated code: the derive emits the call with the segments
    /// it has checked to be plain, and a record's field references are its
    /// associated constants. A field reference built by hand states nothing about
    /// any stored value, and [`label`](Self::label) panics on a segment
    /// that is not plain.
    #[doc(hidden)]
    pub const fn new(
        name: &'static str,
        scope: &'static str,
        identity: &'static str,
        contexts: fn() -> Contexts,
    ) -> Self {
        Self {
            name,
            scope,
            identity,
            contexts,
            json: None,
            place: Root(PhantomData),
            target: PhantomData,
        }
    }

    /// This field reference with the JSON options its field is sealed under, which
    /// the field's `#[stash(json(..))]` names. For generated code.
    #[doc(hidden)]
    pub const fn with_json_options(mut self, options: FieldOptions) -> Self {
        self.json = Some(options);
        self
    }
}

impl<W: Place, T, C, P, D> FieldReference<W, T, C, P, D> {
    /// The field's name in its record, as `contexts()` names it.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The field's own context, before any part the caller supplies: the
    /// record's scope, then the field's identity, `users/email`. A field
    /// of a nested record is then extended by the outer fields' contexts,
    /// which [`contexts`](Self::contexts) shows.
    pub fn label(&self) -> Label {
        label(self.scope, self.identity)
    }

    /// The contexts the field is sealed and indexed under, with a
    /// placeholder for each part the caller supplies: the outermost
    /// record's [`contexts()`](Contexts), narrowed to this field. One
    /// unnamed context for a field that is a value; one per inner field for
    /// a field that is itself a record. No key is requested.
    pub fn contexts(&self) -> Contexts {
        self.place.narrow((self.contexts)()).narrowed(self.name)
    }

    /// Returns the field reference of a field of the record that is this field's
    /// type: `EncryptedAccount::ADDRESS.field(EncryptedAddress::STREET)`.
    ///
    /// This field's type is a record `R`, or `Option<R>` ([`Holds`]).
    /// `inner` must be a field reference of `R`. A field reference of another record does
    /// not compile.
    ///
    /// A query from the returned field reference uses the context that the derive
    /// sealed the inner field under. The parts are, in order:
    ///
    /// 1. the inner field's label
    /// 2. the inner record's scope, if the inner record lists one
    /// 3. this field's context
    /// 4. the outer record's scope, if the outer record lists one
    ///
    /// The query needs each scope that the two records list
    /// ([`JoinScope`]). If both records list a scope, call
    /// `.scope(Scope::new(outer).scope(inner))`. If one record lists a
    /// scope, call `.scope(Scope::new(value))`.
    ///
    /// The returned field reference has the query type of `inner`, and the
    /// paths `inner` declares, so a document field of a nested record has
    /// its typed JSON queries.
    pub fn field<R, U, C2, Q, E>(
        self,
        inner: FieldReference<Root<R>, U, C2, Q, E>,
    ) -> FieldReference<Nested<W>, U, C::Joined, Q, E>
    where
        T: Holds<R>,
        C: JoinScope<C2>,
        C2: ScopeInput,
    {
        FieldReference {
            name: inner.name,
            scope: inner.scope,
            identity: inner.identity,
            contexts: self.contexts,
            json: inner.json,
            place: Nested {
                name: self.name,
                scope: self.scope,
                identity: self.identity,
                scoped: C2::COUNT > 0,
                outer: self.place,
            },
            target: PhantomData,
        }
    }

    fn query<Op, In>(self, value: In, wipe: fn(In)) -> FieldQuery<T, Op, In, C::Start>
    where
        Op: Operator,
        In: Input<Op::Arity>,
        C: ScopeInput,
    {
        self.held_query(value, wipe)
    }

    /// A query from this field reference holding `value`, which `wipe` wipes when
    /// the query is derived, refused or dropped.
    fn held_query<Op, In>(self, value: In, wipe: fn(In)) -> FieldQuery<T, Op, In, C::Start>
    where
        C: ScopeInput,
    {
        let holders = holders(&self.place);
        let nested = holders.iter().filter(|holder| holder.scoped).count();
        FieldQuery {
            label: self.label(),
            // One record lists each scope the field reference needs.
            // `holders` covers the records that are fields. If the field reference
            // needs one more scope than those records list, the outermost
            // record lists that scope.
            root_scoped: C::COUNT > nested,
            holders,
            value: Some(value),
            wipe,
            scopes: Vec::new(),
            marker: PhantomData,
        }
    }
}

/// The label of a field the derive emitted a field reference for: its record's
/// scope, then its identity.
fn label(scope: &'static str, identity: &'static str) -> Label {
    Label::new([scope, identity]).unwrap_or_else(|_| {
        unreachable!("the derive refused a scope or identity that is not a plain segment")
    })
}

/// One record field between the outermost record and a marked field.
///
/// A `Holder` records the label of that record field. A `Holder` also
/// records whether the record that is the field's type lists a scope.
/// Hidden: only [`Place`] uses it.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct Holder {
    label: Label,
    scoped: bool,
}

/// Returns the record fields between the outermost record and the field
/// at `place`, outermost first. The list is empty for a field of the
/// outermost record.
fn holders(place: &impl Place) -> Vec<Holder> {
    let mut holders = Vec::new();
    place.push_holders(&mut holders);
    holders
}

/// Returns the label of each record field in `holders`, in the same order.
fn labels(holders: &[Holder]) -> Vec<&Label> {
    holders.iter().map(|holder| &holder.label).collect()
}

/// Implemented by a field type that contains the record `R`.
///
/// The types are `R` itself, and `Option<R>` for a nullable record field.
/// [`FieldReference::field`] on a field of either type accepts a field reference of `R`.
/// Sealed.
#[diagnostic::on_unimplemented(
    message = "`field` on a field of type `{Self}` does not accept a field reference of `{R}`",
    label = "this is a field reference of `{R}`",
    note = "for a field of type `EncryptedAddress` or `Option<EncryptedAddress>`, pass a field reference such as `EncryptedAddress::STREET`"
)]
pub trait Holds<R>: holds_sealed::Sealed<R> {}
mod holds_sealed {
    pub trait Sealed<R> {}
}
impl<R> holds_sealed::Sealed<R> for R {}
impl<R> Holds<R> for R {}
impl<R> holds_sealed::Sealed<R> for Option<R> {}
impl<R> Holds<R> for Option<R> {}

/// Works out which scopes a query needs after a call to [`FieldReference::field`].
///
/// `Self` is the scope type of the outer field reference. `Inner` is the scope type
/// of the inner record's field reference. [`Joined`](Self::Joined) is the scope
/// type of the field reference that `field` returns:
///
/// - If the inner record lists no scope, `Joined` is the outer field reference's
///   scope type.
/// - If only the inner record lists a scope, `Joined` is that scope.
/// - If both list a scope, `Joined` is [`Scopes`] with the outer scopes
///   first: `Scopes<Scope<A>, Scope<B>>`.
///
/// Sealed.
#[diagnostic::on_unimplemented(
    message = "`field` does not accept a field reference whose scope type is `{Inner}`",
    label = "`field` accepts a field reference whose scope type is `NoScope` or one `Scope<T>`"
)]
pub trait JoinScope<Inner>: join_sealed::Sealed<Inner> {
    /// The scope type of the field reference that `field` returns.
    type Joined: ScopeInput;
}
mod join_sealed {
    pub trait Sealed<Inner> {}
}
impl<C: ScopeInput> join_sealed::Sealed<NoScope> for C {}
impl<C: ScopeInput> JoinScope<NoScope> for C {
    type Joined = C;
}
impl<B> join_sealed::Sealed<Scope<B>> for NoScope {}
impl<B> JoinScope<Scope<B>> for NoScope {
    type Joined = Scope<B>;
}
impl<A, B> join_sealed::Sealed<Scope<B>> for Scope<A> {}
impl<A, B> JoinScope<Scope<B>> for Scope<A> {
    type Joined = Scopes<Scope<A>, Scope<B>>;
}
impl<O, I, B> join_sealed::Sealed<Scope<B>> for Scopes<O, I> where Scopes<O, I>: ScopeInput {}
impl<O, I, B> JoinScope<Scope<B>> for Scopes<O, I>
where
    Scopes<O, I>: ScopeInput,
{
    type Joined = Scopes<Scopes<O, I>, Scope<B>>;
}

/// Where a marked field sits: [`Root`] for a field of the record the
/// derive emitted the field reference for, [`Nested`] for one that
/// [`FieldReference::field`] reached through a record field. Sealed.
pub trait Place: Copy + place_sealed::Sealed {
    /// The outermost record's contexts, narrowed to the record that holds
    /// the field.
    fn narrow(&self, contexts: Contexts) -> Contexts;
    /// Appends the record fields between the outermost record and this
    /// field to `holders`, outermost first. Appends nothing for a field of
    /// the outermost record.
    #[doc(hidden)]
    fn push_holders(&self, holders: &mut Vec<Holder>);
}
mod place_sealed {
    pub trait Sealed {}
}

/// A field of the record `R` itself: where every field reference the derive emits
/// sits. [`FieldReference::field`] checks a field reference's record through it.
pub struct Root<R>(PhantomData<fn() -> R>);
impl<R> Clone for Root<R> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<R> Copy for Root<R> {}
impl<R> place_sealed::Sealed for Root<R> {}
impl<R> Place for Root<R> {
    fn narrow(&self, contexts: Contexts) -> Contexts {
        contexts
    }
    fn push_holders(&self, _: &mut Vec<Holder>) {}
}

/// A field of a record that is itself the field named here, which sits at
/// `W`: what [`FieldReference::field`] makes.
#[derive(Clone, Copy)]
pub struct Nested<W> {
    name: &'static str,
    scope: &'static str,
    identity: &'static str,
    /// Whether the record that is this field's type lists a scope.
    scoped: bool,
    outer: W,
}
impl<W> place_sealed::Sealed for Nested<W> {}
impl<W: Place> Place for Nested<W> {
    fn narrow(&self, contexts: Contexts) -> Contexts {
        self.outer.narrow(contexts).narrowed(self.name)
    }
    fn push_holders(&self, holders: &mut Vec<Holder>) {
        self.outer.push_holders(holders);
        holders.push(Holder {
            label: label(self.scope, self.identity),
            scoped: self.scoped,
        });
    }
}

/// The type a field reference's queries take: [`TakesAny`], any type the field's
/// index accepts, or [`Takes<V>`], `V` alone. A field marked
/// `#[stash(query = V)]` is `Takes<V>`. Sealed, for every `V`.
pub trait QueryValue<V>: value_sealed::Sealed<V> {}
mod value_sealed {
    pub trait Sealed<V> {}
}

/// A field reference whose queries take any type the field's index accepts: the
/// default, where the record does not state the field's query type.
#[derive(Debug)]
pub enum TakesAny {}
impl<V> value_sealed::Sealed<V> for TakesAny {}
impl<V> QueryValue<V> for TakesAny {}

/// A field reference whose queries take `V` alone: a field marked
/// `#[stash(query = V)]`. A query value is copied from its borrowed form,
/// so a field reference of `Takes<String>` accepts `"ada"` as well as a `&String`.
///
/// A value of another type is refused at compile time. Since `V` is the one
/// type the field reference accepts, the compiler reports it as a mismatch of the
/// value's query form: "type mismatch resolving `<u64 as QueryInput>::Value
/// == String`".
pub struct Takes<V>(PhantomData<fn() -> V>);
impl<V> value_sealed::Sealed<V> for Takes<V> {}
impl<V> QueryValue<V> for Takes<V> {}

/// A plaintext field whose queries take `V`: `V` itself, or `Option<V>`
/// for a nullable field. The derive checks a field's `#[stash(query = V)]`
/// against the plaintext struct's field with it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the plaintext field is `{Self}`, which `query = {V}` does not name",
    label = "the plaintext field's type",
    note = "`#[stash(query = T)]` names the plaintext field's type, or the type inside its `Option`"
)]
pub trait QueryField<V> {}
impl<V> QueryField<V> for V {}
impl<V> QueryField<V> for Option<V> {}

/// Wipe one owned query value.
fn wipe_one<S: Zeroize>(mut value: S) {
    value.zeroize();
}

/// Wipe both bounds of a range.
fn wipe_pair<S: Zeroize>((mut lo, mut hi): (S, S)) {
    lo.zeroize();
    hi.zeroize();
}

/// What a field reference's operator methods take: an owned scalar, moved into the
/// query, or a borrowed text or byte string, copied into it. A number is
/// given by value, `AGE.between(18, 65)`, and a string literal as it is,
/// `EMAIL.eq("ada@example.com")`. The query holds the owned value and
/// wipes it when it is derived, refused or dropped. The scalars are the
/// ones the indexes accept: the booleans, the integers, the floats, text,
/// bytes, the [`value`](crate::value) types, and an `Option` of each.
///
/// A [`NonEmpty`] of text or of bytes is taken too, owned or borrowed. The
/// query stores the value inside. So the term is the term of that value.
pub trait QueryInput {
    /// The owned value the query holds.
    type Value: Zeroize + 'static;
    /// The value, owned.
    fn into_value(self) -> Self::Value;
}
macro_rules! owned_query_inputs {
    ($($ty:ty),+ $(,)?) => {$(
        impl QueryInput for $ty {
            type Value = $ty;
            fn into_value(self) -> $ty {
                self
            }
        }
    )+};
}
owned_query_inputs!(
    bool,
    u8,
    u16,
    u32,
    u64,
    u128,
    i8,
    i16,
    i32,
    i64,
    i128,
    f32,
    f64,
    String,
    Vec<u8>,
);
#[cfg(feature = "jiff")]
owned_query_inputs!(crate::value::Date, crate::value::Timestamp);
#[cfg(feature = "rust_decimal")]
owned_query_inputs!(crate::value::Decimal);
impl<V: QueryInput> QueryInput for Option<V> {
    type Value = Option<V::Value>;
    fn into_value(self) -> Self::Value {
        self.map(V::into_value)
    }
}
/// A pair of two values, such as the two bounds of a range. Each is
/// moved or copied in as a value alone.
impl<A: QueryInput, B: QueryInput> QueryInput for (A, B) {
    type Value = (A::Value, B::Value);
    fn into_value(self) -> Self::Value {
        (self.0.into_value(), self.1.into_value())
    }
}
impl QueryInput for &str {
    type Value = String;
    fn into_value(self) -> String {
        self.to_owned()
    }
}
impl QueryInput for &String {
    type Value = String;
    fn into_value(self) -> String {
        self.clone()
    }
}
impl QueryInput for NonEmpty<String> {
    type Value = String;
    fn into_value(self) -> String {
        self.into_inner()
    }
}
impl QueryInput for &NonEmpty<String> {
    type Value = String;
    fn into_value(self) -> String {
        self.get().clone()
    }
}
impl QueryInput for &[u8] {
    type Value = Vec<u8>;
    fn into_value(self) -> Vec<u8> {
        self.to_vec()
    }
}
impl QueryInput for &Vec<u8> {
    type Value = Vec<u8>;
    fn into_value(self) -> Vec<u8> {
        self.clone()
    }
}
impl QueryInput for NonEmpty<Vec<u8>> {
    type Value = Vec<u8>;
    fn into_value(self) -> Vec<u8> {
        self.into_inner()
    }
}
impl QueryInput for &NonEmpty<Vec<u8>> {
    type Value = Vec<u8>;
    fn into_value(self) -> Vec<u8> {
        self.get().clone()
    }
}

/// One method per operator. Each exists only where the field's target type
/// answers the operator ([`Answers`]), so a missing one is a compile error
/// that names the field's indexes, and only for the field's query type
/// ([`QueryValue`]). The value is moved or copied into the query
/// ([`QueryInput`]), and wiped when the query is derived, refused or
/// dropped.
macro_rules! operator_methods {
    ($($(#[$doc:meta])* $method:ident => $op:ident;)+) => {$(
        impl<W: Place, T, C: ScopeInput, P, D> FieldReference<W, T, C, P, D> {
            $(#[$doc])*
            pub fn $method<Q>(self, value: Q) -> FieldQuery<T, $op, Q::Value, C::Start>
            where
                Q: QueryInput,
                P: QueryValue<Q::Value>,
                T: Answers<$op, Q::Value> + LabelledTarget,
            {
                self.query(value.into_value(), wipe_one)
            }
        }
    )+};
}
operator_methods! {
    /// Rows whose value equals `value` ([`op::Eq`](struct@Eq)).
    eq => Eq;
    /// Rows whose value is below `value` ([`op::Lt`](Lt)).
    lt => Lt;
    /// Rows whose value is at or below `value` ([`op::Lte`](Lte)).
    lte => Lte;
    /// Rows whose value is above `value` ([`op::Gt`](Gt)).
    gt => Gt;
    /// Rows whose value is at or above `value` ([`op::Gte`](Gte)).
    gte => Gte;
    /// Rows whose text holds `value`, as the field's match index cuts both
    /// ([`op::Matches`](struct@Matches)). The query term is probabilistic:
    /// verify each decrypted row with it.
    matches => Matches;
}

impl<W: Place, T, C: ScopeInput, P, D> FieldReference<W, T, C, P, D> {
    /// Rows whose value is between `lo` and `hi`, inclusive
    /// ([`op::Between`](Between)): one term carrying both bounds, derived
    /// under one context.
    pub fn between<Q>(self, lo: Q, hi: Q) -> BetweenQuery<T, Q::Value, C::Start>
    where
        Q: QueryInput,
        P: QueryValue<Q::Value>,
        T: Answers<Between, (Q::Value, Q::Value)> + LabelledTarget,
    {
        self.query((lo.into_value(), hi.into_value()), wipe_pair)
    }
}

/// A query for [`Between`] from a [`FieldReference`]: the input is the two bounds,
/// low then high, of one type.
pub type BetweenQuery<T, In, S = Ready> = FieldQuery<T, Between, (In, In), S>;

/// The types a query is tagged with, and holds none of: its target, its
/// operator and its state.
type Tags<T, Op, S> = PhantomData<fn() -> (T, Op, S)>;

/// Implemented by each scope type a field reference can have. The scope type
/// decides which state a query from the field reference starts in.
///
/// The types are [`NoScope`], [`Scope<U>`], and [`Scopes`].
/// [`FieldReference::field`] returns a field reference with `Scopes` when more than one
/// record lists a scope ([`JoinScope`]). Sealed.
pub trait ScopeInput: scope_sealed::Sealed {
    /// The state a query starts in: [`Ready`] if the query needs no
    /// scope, and [`Needs<Self>`] if the query needs one or more.
    type Start;
    /// The number of scopes the query needs.
    #[doc(hidden)]
    const COUNT: usize;
}
mod scope_sealed {
    pub trait Sealed {}
}
impl scope_sealed::Sealed for NoScope {}
impl ScopeInput for NoScope {
    type Start = Ready;
    const COUNT: usize = 0;
}
impl<U> scope_sealed::Sealed for Scope<U> {}
impl<U> ScopeInput for Scope<U> {
    type Start = Needs<Scope<U>>;
    const COUNT: usize = 1;
}
impl<O: ScopeInput, U> scope_sealed::Sealed for Scopes<O, Scope<U>> {}
impl<O: ScopeInput, U> ScopeInput for Scopes<O, Scope<U>> {
    type Start = Needs<Self>;
    const COUNT: usize = O::COUNT + 1;
}

/// Implemented by each value that [`scope`](FieldQuery::scope) accepts.
///
/// The values are one [`Scope<U>`], and [`Scopes`], which lists two or
/// more scopes with the outermost record's scope first. Sealed.
pub trait GivenScopes: given_sealed::Sealed {
    /// Appends each scope to `scopes`, outermost record first.
    #[doc(hidden)]
    fn push_scopes(self, scopes: &mut Vec<DeclaredContext>);
}
mod given_sealed {
    pub trait Sealed {}
}
impl<U> given_sealed::Sealed for Scope<U> where Scope<U>: Into<DeclaredContext> {}
impl<U> GivenScopes for Scope<U>
where
    Scope<U>: Into<DeclaredContext>,
{
    fn push_scopes(self, scopes: &mut Vec<DeclaredContext>) {
        scopes.push(self.into());
    }
}
impl<O, I> given_sealed::Sealed for Scopes<O, I> {}
impl<O: GivenScopes, I: GivenScopes> GivenScopes for Scopes<O, I> {
    fn push_scopes(self, scopes: &mut Vec<DeclaredContext>) {
        let (outer, inner) = self.into_parts();
        outer.push_scopes(scopes);
        inner.push_scopes(scopes);
    }
}

/// The state of a query that needs the scopes `C` and does not have them
/// yet. Call [`scope`](FieldQuery::scope) to pass them. The query is then
/// [`Ready`].
///
/// `C` is one [`Scope<U>`], or [`Scopes`] when more than one record
/// lists a scope.
pub struct Needs<C>(PhantomData<fn() -> C>);

/// The state of a query that you can encrypt. Either the query needs no
/// scope, or you have passed the scopes it needs.
pub struct Ready;

/// A query from a [`FieldReference`], for the operator `Op` with the input `In`, in
/// the state `S`: [`Needs`] its scope, or [`Ready`] for the keyset. It has
/// no `bind` method: a binding is in no query context. The value is wiped
/// when the query is derived, refused or dropped.
pub struct FieldQuery<T, Op, In, S = Ready> {
    label: Label,
    /// The record fields between the outermost record and the queried
    /// field, outermost first.
    holders: Vec<Holder>,
    /// Whether the outermost record lists a scope.
    root_scoped: bool,
    value: Option<In>,
    wipe: fn(In),
    /// The scopes passed to `scope`: one for each record that lists a
    /// scope, outermost first.
    scopes: Vec<DeclaredContext>,
    marker: Tags<T, Op, S>,
}

impl<T, Op, In, S> Drop for FieldQuery<T, Op, In, S> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            (self.wipe)(value);
        }
    }
}

impl<T, Op, In, S> std::fmt::Debug for FieldQuery<T, Op, In, S> {
    /// Names the query, its label and the fields that hold it; the value
    /// is plaintext.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldQuery")
            .field("label", &self.label)
            .field("within", &labels(&self.holders))
            .finish_non_exhaustive()
    }
}

impl<T, Op, In, C> FieldQuery<T, Op, In, Needs<C>>
where
    C: GivenScopes,
{
    /// Passes the scopes the query needs, and makes the query [`Ready`].
    ///
    /// For one record that lists a scope, pass the value the record was
    /// encrypted with, such as `Scope::new(tenant)`. The value has the
    /// type the record lists. When more than one record lists a scope,
    /// chain [`Scope::scope`] for each record, outermost record first:
    /// `Scope::new(company_tenant).scope(office_tenant)`.
    ///
    /// You can call `scope` once: a [`Ready`] query has no `scope`
    /// method. An empty scope compiles, and
    /// [`encrypt`](FieldQuery::encrypt) returns an error for it.
    pub fn scope(mut self, scope: C) -> FieldQuery<T, Op, In, Ready> {
        let mut scopes = Vec::new();
        scope.push_scopes(&mut scopes);
        FieldQuery {
            label: self.label.clone(),
            holders: std::mem::take(&mut self.holders),
            root_scoped: self.root_scoped,
            value: self.value.take(),
            wipe: self.wipe,
            scopes,
            marker: PhantomData,
        }
    }
}

impl<T, Op, In, S> FieldQuery<T, Op, In, S> {
    /// Builds the context parts that extend the field's own label. The
    /// result is the context the derive seals a nested record's fields
    /// under.
    ///
    /// The build starts with the outermost record's scope, or with no
    /// parts if that record lists none. Then, for each record field
    /// between the outermost record and the queried field, outermost
    /// first:
    ///
    /// 1. The parts so far extend that record field's label.
    /// 2. If the record that is the field's type lists a scope, that scope
    ///    goes before the result.
    ///
    /// For a field of a field under one outer scope, the query context is
    /// `(addresses/street) / ((accounts/address) / tenant)`.
    fn extension(&mut self) -> DeclaredContext {
        // The types guarantee one scope for each record that lists one.
        // With a wrong count, the query would derive a term that no row
        // stores. The query would return no error.
        debug_assert_eq!(
            self.scopes.len(),
            usize::from(self.root_scoped)
                + self.holders.iter().filter(|holder| holder.scoped).count(),
            "a query must have one scope for each record that lists a scope",
        );
        let mut given = std::mem::take(&mut self.scopes).into_iter();
        let mut next = |scoped: bool| match scoped {
            true => given.next().unwrap_or_default(),
            false => DeclaredContext::default(),
        };
        let root = next(self.root_scoped);
        self.holders.drain(..).fold(root, |outer, holder| {
            let mut context = next(holder.scoped);
            context.append(DeclaredContext::from(
                outer.under(NonEmpty::from(holder.label)),
            ));
            context
        })
    }
}

impl<T, Op, In> FieldQuery<T, Op, In, Ready>
where
    Op: Operator,
    In: Input<Op::Arity>,
    T: Answers<Op, In>,
{
    /// Derives the query term under `keyset`. The term is the one that the
    /// field's index sends for the operator. The context of the term is
    /// the field reference's label, extended by the outer fields' contexts and the
    /// scopes.
    ///
    /// The query is prepared ([`Supports::prepare`]) before any key is
    /// requested. A refused query therefore requests no key. The value of
    /// a refused query is wiped.
    pub fn encrypt<'a, K: 'static>(
        mut self,
        keyset: &'a KeysetCipher<'_, K>,
    ) -> Pending<'a, <T::Via as Supports<Op, In>>::Query, K>
    where
        <T::Via as crate::target::Index<In::Plaintext>>::Term: MaybeSend,
        In::Terms<<T::Via as crate::target::Index<In::Plaintext>>::Term>: MaybeSend,
        <T::Via as Supports<Op, In>>::Query: MaybeSend + 'static,
    {
        let Some(value) = self.value.take() else {
            unreachable!("a query holds its value until it is encrypted or dropped")
        };
        let index = T::Via::default();
        let scopes = self.extension();
        let extended = scopes.is_extended();
        let verifier = match index
            .check_label(&self.label, extended)
            .and_then(|()| index.prepare(&value))
        {
            Ok(verifier) => verifier,
            Err(error) => {
                (self.wipe)(value);
                return Pending::failed(keyset, error);
            }
        };
        let token = QueryToken::new(self.label.clone(), extended);
        value
            .derive(&index, keyset, self.label.clone(), scopes)
            .map(move |terms| T::Via::query(verifier, terms, token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A query value that counts how many times it was wiped.
    struct Spy(Arc<AtomicUsize>);

    impl Zeroize for Spy {
        fn zeroize(&mut self) {
            let _ = self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn query<In>(value: In, wipe: fn(In)) -> FieldQuery<(), (), In> {
        FieldQuery {
            label: Label::parse("users/age").expect("a label"),
            holders: Vec::new(),
            root_scoped: false,
            value: Some(value),
            wipe,
            scopes: Vec::new(),
            marker: PhantomData,
        }
    }

    /// A query dropped before it is derived wipes the value it copied.
    #[test]
    fn a_dropped_query_wipes_its_value() {
        let wipes = Arc::new(AtomicUsize::new(0));
        let query = query(Spy(Arc::clone(&wipes)), wipe_one::<Spy>);
        assert_eq!(wipes.load(Ordering::SeqCst), 0, "held, not wiped");
        drop(query);
        assert_eq!(wipes.load(Ordering::SeqCst), 1, "wiped once on drop");
    }

    /// A range query wipes both of its bounds.
    #[test]
    fn a_dropped_range_query_wipes_both_bounds() {
        let lo = Arc::new(AtomicUsize::new(0));
        let hi = Arc::new(AtomicUsize::new(0));
        let query = query(
            (Spy(Arc::clone(&lo)), Spy(Arc::clone(&hi))),
            wipe_pair::<Spy>,
        );
        drop(query);
        assert_eq!(lo.load(Ordering::SeqCst), 1);
        assert_eq!(hi.load(Ordering::SeqCst), 1);
    }

    /// A query whose value was taken, as deriving it does, wipes nothing
    /// twice: the taken value is the derivation's to wipe.
    #[test]
    fn a_taken_value_is_not_wiped_by_the_drop() {
        let wipes = Arc::new(AtomicUsize::new(0));
        let mut query = query(Spy(Arc::clone(&wipes)), wipe_one::<Spy>);
        let taken = query.value.take().expect("the value");
        drop(query);
        assert_eq!(wipes.load(Ordering::SeqCst), 0, "nothing left to wipe");
        drop(taken);
    }

    /// An owned scalar is the query's as it is, for each scalar the
    /// indexes accept; a borrowed text or byte string is copied into an
    /// owned one.
    #[test]
    fn a_query_input_is_owned_or_copied_in() {
        macro_rules! owned_as_it_is {
            ($($value:expr),+ $(,)?) => {$(
                assert_eq!($value.into_value(), $value);
                assert_eq!(Some($value).into_value(), Some($value));
            )+};
        }
        owned_as_it_is!(
            true,
            7u8,
            7u16,
            7u32,
            7u64,
            7u128,
            -7i8,
            -7i16,
            -7i32,
            -7i64,
            -7i128,
            0.5f32,
            0.5f64,
            String::from("ada"),
            b"ada".to_vec(),
        );

        assert_eq!("ada".into_value(), String::from("ada"));
        assert_eq!((&String::from("ada")).into_value(), String::from("ada"));
        assert_eq!(b"ada"[..].into_value(), b"ada".to_vec());
        assert_eq!((&b"ada".to_vec()).into_value(), b"ada".to_vec());
    }

    /// A date, a timestamp and a decimal are the query's as they are.
    #[cfg(all(feature = "jiff", feature = "rust_decimal"))]
    #[test]
    fn a_date_a_timestamp_and_a_decimal_are_owned_query_inputs() {
        use crate::value::{Date, Decimal, Timestamp};
        let day = jiff::civil::date(1970, 1, 8);
        assert_eq!(Date::new(day).into_value().to_jiff(), day);
        let instant = jiff::Timestamp::new(7, 9).unwrap();
        let held = Timestamp::new(instant).unwrap();
        assert_eq!(held.into_value().to_jiff(), instant);
        let number = rust_decimal::Decimal::new(75, 1);
        assert_eq!(Decimal::new(number).into_value().to_decimal(), number);
    }
}
