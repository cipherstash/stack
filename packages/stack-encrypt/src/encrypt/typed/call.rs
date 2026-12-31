//! The [`TypedEncryptCall`]: one call of `encrypt` that returns the typed
//! output, before it is awaited.

use std::future::IntoFuture;
use std::marker::PhantomData;

use recipher_aead::output::HNil;

use super::{EnclosingContext, EncryptOutputFold};
use crate::context::{GivenValues, OuterContext};
use crate::encrypt::EncryptFold;
use crate::kms::MaybeSend;
use crate::{Error, KeysetCipher, Pending};

/// The given values of a typed call that the caller has not given.
///
/// `VALUES` is the list of the types of those values, the one declared last
/// first. In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the
/// declaration has one given bind. So
/// [`typed`](crate::encrypt::EncryptCall::typed) returns a call whose binds are
/// `NotGiven<(UniqueId<u64>, ())>`.
///
/// [`with_partition`](TypedEncryptCall::with_partition) and
/// [`with_bind`](TypedEncryptCall::with_bind) take the values, and put
/// them in the place of the `NotGiven`. A call with a `NotGiven` cannot be
/// awaited, so a value that the caller forgets is a compile error.
pub struct NotGiven<VALUES>(PhantomData<fn() -> VALUES>);

/// A list of the types of the given values of a declaration, and what a
/// typed call starts with for it.
///
/// The start is `()` for a declaration with no given value. The start is
/// [`NotGiven`] for a declaration with one or more. In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the given
/// partitions are `()` and start as `()`. The given binds are
/// `(UniqueId<u64>, ())` and start as `NotGiven<(UniqueId<u64>, ())>`.
///
/// [`typed`](crate::encrypt::EncryptCall::typed) starts its call with it.
/// So a declaration with no given value can be awaited at once.
pub trait StartsAs {
    /// What the typed call starts with.
    type Start;

    /// The start of the call.
    fn start() -> Self::Start;
}

impl StartsAs for () {
    type Start = ();

    fn start() {}
}

impl<FIRST, REST> StartsAs for (FIRST, REST) {
    type Start = NotGiven<(FIRST, REST)>;

    fn start() -> Self::Start {
        NotGiven(PhantomData)
    }
}

/// One call of [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt)
/// that returns the typed output, before it is awaited.
/// [`EncryptCall::typed`](crate::encrypt::EncryptCall::typed) makes it.
///
/// The value has been walked. Nothing is sent. The call waits for the
/// values of the [`given`](crate::context::given()) components of the
/// declaration, as an [`EncryptCall`](crate::encrypt::EncryptCall) does.
/// The call keeps each value as its own type. A given value that is a
/// label is in the output with that type.
///
/// # A typed call, step by step
///
/// The docs of the typed route follow one example. The declaration seals
/// an email under the path `users`, the labelled tenant 42, and a labelled
/// unique ID that the caller gives. The call encrypts `"ada@example.com"`,
/// and gives the unique ID 7:
///
/// ```
/// use stack_encrypt::context::{given, label, TenantId, UniqueId};
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::output::{Encrypted, HList, HNil};
/// use stack_encrypt::{segment, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
/// let email: Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]> = ciphertext()
///     .of::<String>()
///     .path(segment!("users"))
///     .partition(label(TenantId(42u64)))
///     .bind(label(given::<UniqueId<u64>>()))
///     .encrypt(String::from("ada@example.com"), &keyset)
///     .typed()
///     .with_bind(UniqueId(7u64))
///     .await?;
///
/// assert_eq!(
///     email.label::<TenantId<u64>, _>(),
///     &TenantId(42),
///     "the output should have the labelled tenant"
/// );
/// assert_eq!(
///     email.label::<UniqueId<u64>, _>(),
///     &UniqueId(7),
///     "the output should have the unique ID that the caller gave"
/// );
/// assert!(
///     email.path().segments().is_empty(),
///     "the output should not store a segment that is not a label"
/// );
/// # Ok::<(), stack_encrypt::Error>(())
/// # }).unwrap();
/// ```
///
/// 1. [`typed`](crate::encrypt::EncryptCall::typed) returns a
///    `TypedEncryptCall`. The declaration has one given bind, so the binds
///    of the call are [`NotGiven<(UniqueId<u64>, ())>`](NotGiven). The call
///    cannot be awaited until the caller gives the value.
/// 2. `with_bind(UniqueId(7))` gives the value. The binds of the call are
///    now `(UniqueId<u64>, ())`, with the value 7 in it.
/// 3. Awaiting the call folds the declaration from the outside in. The
///    bind is the outermost adapter, because `.bind(..)` was called last.
///    Each adapter is given an [`EnclosingContext`]. It has the context,
///    the labelled path segments, and the labels so far. It also has the
///    given values that no adapter has taken.
///    - The bind takes `UniqueId(7)` from the given values. It adds the
///      unique ID to the context, and its label to the labels.
///    - The partition adds the tenant 42 to the context, and its label
///      before the label of the bind.
///    - The path adds `users` to the context. The segment is not a label,
///      so the output does not store it.
///    - The ciphertext seals the email under the context.
/// 4. The result is an
///    `Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]>`:
///    the sealed email, an empty stored path, no term, and the two labels
///    in the order of the declaration.
///
/// A record returns an [`UnderContext`](crate::output::UnderContext)
/// around a [`Map`](crate::output::Map) with an entry for each field. A
/// sequence returns a `Vec` with the output of each element.
/// A typed call of a declaration with a ciphertext that states no plaintext
/// does not compile. A ciphertext with indexes has a term for each index.
/// See [`output`](crate::output).
///
/// # Given values
///
/// `PARTITIONS` and `BINDS` are the given partitions and the given binds.
/// Each one is:
///
/// - `()` when the declaration has none;
/// - a [`NotGiven`] before the caller gives them;
/// - the list of the values after.
///
/// In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), `typed()`
/// returns a call with `PARTITIONS = ()` and
/// `BINDS = NotGiven<(UniqueId<u64>, ())>`. After `with_bind(UniqueId(7))`,
/// `BINDS` is `(UniqueId<u64>, ())`. A call can be awaited when neither is a
/// `NotGiven`.
///
/// The call is a type of its own, beside `EncryptCall`, because its output
/// is a typed output, and not a [`StackCipherText`](crate::StackCipherText).
#[must_use = "a `TypedEncryptCall` does nothing until it is awaited, or until its `Pending` is"]
pub struct TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptFold,
{
    declaration: DECLARATION,
    /// What the walk staged, or why the walk refused the value.
    staged: Result<DECLARATION::StagedPlaintext, Error>,
    cipher: &'a KeysetCipher<'a, K>,
    /// The context that the fold starts with. It is empty for a static
    /// declaration, whose given values are in `partitions` and `binds`. A
    /// dynamic declaration has its given values here.
    outer: OuterContext,
    /// The given partitions.
    partitions: PARTITIONS,
    /// The given binds.
    binds: BINDS,
}

impl<'a, DECLARATION, K, PARTITIONS, BINDS> TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptFold,
{
    /// A call with the given values `partitions` and `binds`.
    pub(crate) fn new(
        declaration: DECLARATION,
        staged: Result<DECLARATION::StagedPlaintext, Error>,
        cipher: &'a KeysetCipher<'a, K>,
        partitions: PARTITIONS,
        binds: BINDS,
    ) -> Self {
        Self {
            declaration,
            staged,
            cipher,
            outer: OuterContext::empty(),
            partitions,
            binds,
        }
    }

    /// This call with the context that its fold starts with changed by
    /// `change`.
    pub(crate) fn with_outer(self, change: impl FnOnce(OuterContext) -> OuterContext) -> Self {
        Self {
            outer: change(self.outer),
            ..self
        }
    }
}

impl<'a, DECLARATION, K, VALUES, BINDS>
    TypedEncryptCall<'a, DECLARATION, K, NotGiven<VALUES>, BINDS>
where
    DECLARATION: EncryptFold,
{
    /// This call with the values of the given partitions of the
    /// declaration: one value, or a tuple of them in the order of the
    /// declaration.
    ///
    /// A value of another type does not compile. A labelled partition is in
    /// the output as the value given here.
    pub fn with_partition<V>(self, values: V) -> TypedEncryptCall<'a, DECLARATION, K, VALUES, BINDS>
    where
        V: GivenValues<VALUES>,
    {
        TypedEncryptCall::new(
            self.declaration,
            self.staged,
            self.cipher,
            values.into_typed_list(),
            self.binds,
        )
        .with_outer(|_| self.outer)
    }
}

impl<'a, DECLARATION, K, PARTITIONS, VALUES>
    TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, NotGiven<VALUES>>
where
    DECLARATION: EncryptFold,
{
    /// This call with the values of the given binds of the declaration: one
    /// value, or a tuple of them in the order of the declaration.
    ///
    /// A value of another type does not compile. A labelled bind is in the
    /// output as the value given here. In the example of
    /// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step),
    /// `with_bind(UniqueId(7))` gives the unique ID that the output stores.
    pub fn with_bind<V>(self, values: V) -> TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, VALUES>
    where
        V: GivenValues<VALUES>,
    {
        TypedEncryptCall::new(
            self.declaration,
            self.staged,
            self.cipher,
            self.partitions,
            values.into_typed_list(),
        )
        .with_outer(|_| self.outer)
    }
}

impl<'a, DECLARATION, K, PARTITIONS, BINDS> TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptOutputFold<HNil, HNil, (PARTITIONS, BINDS)>,
    DECLARATION::Output: MaybeSend + 'a,
    K: 'static,
{
    /// This call as a [`Pending`] of the typed output, to merge with other
    /// calls.
    ///
    /// The declaration is folded now, and makes its key request. Nothing is
    /// sent until the `Pending` is awaited. The key descriptor and the AAD
    /// are the ones that [`EncryptCall::pending`](crate::encrypt::EncryptCall::pending)
    /// uses for the same declaration and values.
    pub fn pending(self) -> Pending<'a, DECLARATION::Output, K> {
        match self.staged {
            Ok(staged) => self.declaration.fold_encrypt_output(
                staged,
                self.cipher,
                EnclosingContext::of_the_call(self.outer, self.partitions, self.binds),
            ),
            Err(error) => Pending::failed(self.cipher, error),
        }
    }
}

/// A call that has every value is awaited as its [`Pending`].
impl<'a, DECLARATION, K, PARTITIONS, BINDS> IntoFuture
    for TypedEncryptCall<'a, DECLARATION, K, PARTITIONS, BINDS>
where
    DECLARATION: EncryptOutputFold<HNil, HNil, (PARTITIONS, BINDS)>,
    DECLARATION::Output: MaybeSend + 'a,
    K: 'static,
    Pending<'a, DECLARATION::Output, K>: IntoFuture,
{
    type Output = <Pending<'a, DECLARATION::Output, K> as IntoFuture>::Output;
    type IntoFuture = <Pending<'a, DECLARATION::Output, K> as IntoFuture>::IntoFuture;

    fn into_future(self) -> Self::IntoFuture {
        self.pending().into_future()
    }
}
