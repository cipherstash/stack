//! The [`Declaration`] trait.

use crate::__private::PrivateTrait;
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use crate::context::OuterContext;
use crate::context::{AtMostFour, IntoBind, IntoPartition, IntoPath, PartOf};
use crate::encrypt::adapters::{
    Bind, IndexDeclaration, IndexPlaintext, Indexed, OneIndexForEachOperator, Partition, Path,
    TakesAnIndex,
};
use crate::encrypt::{
    BindDeclaration, PartitionDeclaration, PathDeclaration, PathLabelling, Queries,
};
use crate::op::Operator;

/// How one value is encrypted, and how it is decrypted.
///
/// See the [module docs](crate::encrypt) for the components of a declaration
/// and the order they run in.
///
/// This trait has what both directions share. Each direction has two
/// traits of its own:
///
/// | Direction | The steps | The call |
/// |---|---|---|
/// | Encryption | [`EncryptFold`](super::EncryptFold): each operation and adapter | [`EncryptionDeclaration`](super::EncryptionDeclaration): a declaration that can encrypt |
/// | Decryption | [`DecryptFold`](crate::decrypt::DecryptFold): each operation and adapter with an output to open | [`DecryptionDeclaration`](crate::decrypt::DecryptionDeclaration): a declaration that can decrypt |
///
/// A declaration with an index serves a third call: the query. The
/// [`query`](Self::query) of a declaration is a declaration too, of the
/// term that a query sends ([`Queries`]). So one declaration says how a value is encrypted,
/// how it is decrypted, and how it is found.
///
/// A declaration is `Copy` when every value in it is `Copy`. So one
/// declaration can make many calls:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher};
///
/// fn seal<K>(keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let email = ciphertext().path(segment!("users")).path(segment!("email"));
///
///     let ada = email.encrypt("ada@example.com", keyset);
///     let grace = email.encrypt("grace@example.com", keyset);
/// #   let _ = (ada, grace);
/// }
/// ```
///
/// A value with memory of its own, such as a `NonEmpty<String>`, is
/// `Clone` and not `Copy`. A declaration with one is `Clone` too. Clone it
/// for each call but the last:
///
/// ```
/// use stack_encrypt::context::TenantId;
/// use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::{segment, KeysetCipher, NonEmpty};
///
/// fn seal<K>(tenant: NonEmpty<String>, keyset: &KeysetCipher<'_, K>)
/// where
///     K: 'static,
/// {
///     let email = ciphertext()
///         .path(segment!("users"))
///         .partition(TenantId(tenant));
///
///     let ada = email.clone().encrypt("ada@example.com", keyset);
///     let grace = email.encrypt("grace@example.com", keyset);
/// #   let _ = (ada, grace);
/// }
/// ```
///
/// Only this crate implements this trait, and the traits that need it. So
/// every declaration is made of the operations and the adapters here.
/// Code outside this crate cannot say that a type can encrypt or decrypt:
///
/// ```compile_fail
/// use stack_encrypt::encrypt::Declaration;
///
/// struct Mine;
///
/// impl Declaration for Mine {}
/// ```
pub trait Declaration: Sized + PrivateTrait {
    /// The types of the partitions that the caller gives at each call: a
    /// list with the partition that was declared last first. `()` when the
    /// caller gives none.
    ///
    /// [`with_partition`](crate::encrypt::EncryptCall::with_partition) takes the
    /// values for this list.
    ///
    /// The list has at most four types. So code that is generic over the
    /// declaration can add a partition with a value in it, and needs no
    /// bound of its own:
    ///
    /// ```
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::adapters::Partition;
    /// use stack_encrypt::encrypt::PartitionDeclaration;
    ///
    /// fn for_the_tenant_7<D>(declaration: D) -> Partition<D, TenantId<u64>>
    /// where
    ///     D: PartitionDeclaration,
    /// {
    ///     declaration.partition(TenantId(7u64))
    /// }
    /// ```
    ///
    /// Code that adds a [`given`](crate::context::given()) partition to
    /// any declaration says that the longer list still has at most four:
    ///
    /// ```
    /// use stack_encrypt::context::{given, AtMostFour, Given, TenantId};
    /// use stack_encrypt::encrypt::adapters::Partition;
    /// use stack_encrypt::encrypt::PartitionDeclaration;
    ///
    /// fn for_a_tenant<D>(declaration: D) -> Partition<D, Given<TenantId<u64>>>
    /// where
    ///     D: PartitionDeclaration,
    ///     (TenantId<u64>, D::GivenPartitions): AtMostFour,
    /// {
    ///     declaration.partition(given::<TenantId<u64>>())
    /// }
    /// ```
    type GivenPartitions: AtMostFour;

    /// The types of the binds that the caller gives at each call, as
    /// [`GivenPartitions`](Self::GivenPartitions) is for the partitions.
    type GivenBinds: AtMostFour;

    /// This declaration with `path` as the next path of its context.
    ///
    /// A path says what the value is, such as `users` or `email`. It is in
    /// the context of a ciphertext and in the context of a term. See
    /// [`segment!`](crate::segment) for the text that a segment of a path
    /// can be, and for how the key descriptor prints it.
    ///
    /// The paths go first, in the order of the calls:
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// // The context is `(users, email)`.
    /// let email = ciphertext().path(segment!("users")).path(segment!("email"));
    /// # let _ = email;
    /// ```
    ///
    /// A path cannot follow a partition or a bind:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(TenantId(42u64))
    ///     .path(segment!("email"));
    /// ```
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::UniqueId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .bind(UniqueId(42u64))
    ///     .path(segment!("email"));
    /// ```
    ///
    /// A declaration that keeps the value in the clear has no context, so
    /// it takes no path:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{passthrough, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let id = passthrough().path(segment!("users"));
    /// ```
    fn path<P>(self, path: P) -> Path<Self, P>
    where
        Self: PathDeclaration + PathLabelling<P>,
        P: IntoPath,
    {
        Path(self, path)
    }

    /// This declaration with `partition` after its paths.
    ///
    /// A partition is a value that splits data into groups: the ID of a
    /// tenant. It is in the context of a ciphertext and in the context of
    /// a term. So a value of one tenant does not decrypt as a value of
    /// another tenant, and the terms of two tenants differ.
    ///
    /// The [`partition`](crate::context::partition) module lists the kinds
    /// of partition. This call takes one of them and nothing else:
    ///
    /// ```
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::{nonempty, segment};
    ///
    /// // The context is `((users, email), (tenant_id, acme))`.
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .path(segment!("email"))
    ///     .partition(TenantId(nonempty!("acme")));
    /// # let _ = email;
    /// ```
    ///
    /// The partition is in the context as a pair of its name and its
    /// value. A path is text. So a partition is never read as a path,
    /// whatever its value is.
    ///
    /// A partition needs a path before it. A declaration with no path
    /// says nothing about what the value is:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    ///
    /// let email = ciphertext().partition(TenantId(42u64));
    /// ```
    ///
    /// A declaration takes one partition. A second does not compile:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(TenantId(42u64))
    ///     .partition(TenantId(43u64));
    /// ```
    ///
    /// A partition cannot follow a bind:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::{TenantId, UniqueId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .bind(UniqueId(42u64))
    ///     .partition(TenantId(42u64));
    /// ```
    ///
    /// A declaration that keeps the value in the clear has no context, so
    /// it takes no partition:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::TenantId;
    /// use stack_encrypt::encrypt::{passthrough, Declaration as _};
    ///
    /// let id = passthrough().partition(TenantId(42u64));
    /// ```
    fn partition<P>(self, partition: P) -> Partition<Self, P>
    where
        Self: PartitionDeclaration,
        P: IntoPartition,
        P::Source: PartOf<Self>,
        P::Given<Self::GivenPartitions>: AtMostFour,
    {
        Partition(self, partition)
    }

    /// This declaration with `bind` as the last of the context of its
    /// ciphertext.
    ///
    /// A bind is a value that ties one ciphertext to one value. It is an
    /// ID that is different for each value, such as the ID of the record
    /// that has the value. It is in the context of a ciphertext only. A
    /// term is never derived under a bind, so a search finds the value
    /// whatever its ID is.
    ///
    /// The [`bind`](crate::context::bind) module lists the kinds of bind.
    /// This call takes one of them and nothing else. It goes after the
    /// paths, and after the partition when there is one:
    ///
    /// ```
    /// use stack_encrypt::context::{TenantId, UniqueId};
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::{nonempty, segment};
    ///
    /// // The context is `((users, (tenant_id, acme)), (unique_id, 42))`.
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .partition(TenantId(nonempty!("acme")))
    ///     .bind(UniqueId(42u64));
    /// # let _ = email;
    /// ```
    ///
    /// The bind is in the context as a pair of its name and its value. A
    /// path is text. So a bind is never read as a path, whatever its
    /// value is.
    ///
    /// A bind needs a path before it. A declaration with no path says
    /// nothing about what the value is:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::UniqueId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    ///
    /// let email = ciphertext().bind(UniqueId(42u64));
    /// ```
    ///
    /// A declaration takes one bind. A second does not compile:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::UniqueId;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext()
    ///     .path(segment!("users"))
    ///     .bind(UniqueId(42u64))
    ///     .bind(UniqueId(43u64));
    /// ```
    ///
    /// A declaration that keeps the value in the clear has no context, so
    /// it takes no bind:
    ///
    /// ```compile_fail
    /// use stack_encrypt::context::UniqueId;
    /// use stack_encrypt::encrypt::{passthrough, Declaration as _};
    ///
    /// let id = passthrough().bind(UniqueId(42u64));
    /// ```
    fn bind<B>(self, bind: B) -> Bind<Self, B>
    where
        Self: BindDeclaration,
        B: IntoBind,
        B::Source: PartOf<Self>,
        B::Given<Self::GivenBinds>: AtMostFour,
    {
        Bind(self, bind)
    }

    /// This declaration as a dynamic declaration, with the context that the
    /// adapters outside it added to `outer`.
    ///
    /// An adapter adds its own to `outer` and asks the declaration inside
    /// it, as the folds do. A [`ciphertext()`](crate::encrypt::ciphertext)
    /// reads `outer`. A [`passthrough()`](crate::encrypt::passthrough) does
    /// not.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    #[doc(hidden)]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        let _ = outer;
        Err(crate::dynamic::NotDynamic::Kind)
    }

    /// This declaration with the term of `index` beside its ciphertext.
    ///
    /// The term is derived from the walk of the value that the ciphertext
    /// reads: the value is walked once. The indexes are these:
    ///
    /// - the equality index, [`equality()`](crate::encrypt::equality());
    /// - the order indexes, [`ore()`](crate::encrypt::ore()),
    ///   [`ope()`](crate::encrypt::ope()), and
    ///   [`ore_block()`](crate::encrypt::ore_block());
    /// - the match index, [`matching()`](crate::encrypt::matching()).
    ///
    /// The term is written beside `c`, under the key of the index: `eq`,
    /// `ore`, `ope`, `ore_block`, or `match`. The equality index and the
    /// match index can go beside an order index of text:
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, equality, matching, ore, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let name = ciphertext()
    ///     .index(equality())
    ///     .index(ore::<String>())
    ///     .index(matching())
    ///     .path(segment!("users"))
    ///     .path(segment!("name"));
    /// # let _ = name;
    /// ```
    ///
    /// The index goes on [`ciphertext()`](crate::encrypt::ciphertext),
    /// before the path. Each path and each partition after the index is a
    /// component of the ciphertext and of the term at once. A bind after
    /// the index is a component of the ciphertext only. So the term is
    /// derived under the paths and the partitions. The term is never
    /// derived under the bind, so a search finds the value whatever its bind
    /// is.
    /// A label does not change the term.
    ///
    /// | Call | What the declaration gives |
    /// |---|---|
    /// | [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) | The outputs of the ciphertext, then the term |
    /// | [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt) | The value. The term is not read, so a value with no term decrypts |
    /// | [`query`](Self::query) | The declaration of the term that a query sends |
    ///
    /// An index after a path does not compile: it would get a context that
    /// the ciphertext does not have.
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
    /// use stack_encrypt::segment;
    ///
    /// let email = ciphertext().path(segment!("email")).index(equality());
    /// ```
    ///
    /// A declaration has at most one index for each operator, as each
    /// field has ([`op`](crate::op)). A second index that answers an operator does not
    /// compile, and the error names the operator. The compiler reports the
    /// mistake once, at the call that adds the second index:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
    ///
    /// let email = ciphertext().index(equality()).index(equality());
    /// ```
    ///
    /// Each order index answers the same five operators, so two order
    /// indexes do not compile either:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, ope, ore, Declaration as _};
    ///
    /// let age = ciphertext().index(ore::<u32>()).index(ope::<u32>());
    /// ```
    ///
    /// An order index of every type except text answers `op::Eq` too, so
    /// the equality index beside one does not compile, in either order. The
    /// error names the type of the order index, and says to remove
    /// `equality()`:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, equality, ore, Declaration as _};
    ///
    /// let age = ciphertext().index(equality()).index(ore::<u32>());
    /// ```
    ///
    /// Two match indexes do not compile, whatever their options:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _};
    ///
    /// let name = ciphertext().index(matching()).index(matching());
    /// ```
    ///
    /// Each index takes the plaintext that the declaration states with
    /// [`of`](crate::encrypt::Ciphertext::of). An order index over `T`
    /// takes `T` or `Option<T>`. The match index takes `String` or
    /// `Option<String>`. The equality index takes a plaintext of any kind:
    ///
    /// ```
    /// use stack_encrypt::encrypt::{ciphertext, matching, ore, Declaration as _};
    ///
    /// let age = ciphertext().of::<Option<u32>>().index(ore::<u32>());
    /// let notes = ciphertext().of::<String>().index(matching());
    /// # let _ = (age, notes);
    /// ```
    ///
    /// A null has no order term and no match terms. So an order index or
    /// the match index takes a null only when the stated plaintext can be
    /// null, such as `Option<u32>`. Where nothing is stated, the index
    /// states its own type, and never a null. A null given to such a
    /// declaration does not compile. A null in a field of a record is
    /// refused with
    /// [`Reason::FieldType`](crate::error::refusal::Reason::FieldType),
    /// before any key request.
    ///
    /// An index over another type does not compile, and the error names
    /// both types:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, ore, Declaration as _};
    ///
    /// let age = ciphertext().of::<i64>().index(ore::<u32>());
    /// ```
    fn index<I>(self, index: I) -> Indexed<Self, I>
    where
        Self: TakesAnIndex<With<I> = Indexed<Self, I>>,
        I: IndexDeclaration + IndexPlaintext<Self::Plaintext>,
        Self::With<I>: OneIndexForEachOperator,
    {
        Indexed(self, index)
    }

    /// The declaration of the term that a query of `Op` sends, under this
    /// declaration's own context.
    ///
    /// The query runs on the index of this declaration that answers `Op`.
    /// A declaration with no such index has no `query::<Op>()`: the call
    /// does not compile. The query has the paths and the partitions of
    /// this declaration, and no bind.
    ///
    /// The output of the query is a map. The term is under the key of the
    /// index, such as `eq`. The query of `op::Matches` sends a filter under
    /// `match`. To check each row that the filter finds, use the call's
    /// [`with_result_verifier`](crate::encrypt::EncryptCall::with_result_verifier).
    ///
    /// Each [label](crate::context::label()) of the context comes first,
    /// as in the stored value: the `path` node, then the node of each
    /// labelled partition. So a labelled path under the labelled partition
    /// `tenant_id` gives the keys `path`, `tenant_id`, then `eq`.
    ///
    /// The term of the query is derived under the paths and the
    /// partitions of this declaration, as the stored term is. So a query
    /// takes every path that the declaration takes. A path segment can be
    /// any text that [`segment!`](crate::segment) takes, such as
    /// `2fa_secret`.
    ///
    /// The query is refused before any key is requested when the index
    /// refuses the value, such as text that the equality index cannot
    /// normalize. Each index says what it refuses
    /// ([`Supports::prepare`](crate::op::Supports::prepare)).
    ///
    /// A [JSON tree](crate::encrypt::json_tree()) has a query of
    /// its own, a [`JsonTreeQuery`](crate::encrypt::JsonTreeQuery), for
    /// `op::Contains`, `op::ContainedBy`, and `op::AtPath` of `op::Eq` or
    /// of an ordering. See
    /// [The queries of a JSON tree](crate::encrypt#the-queries-of-a-json-tree).
    ///
    /// The term of a field of a record is derived under the paths and the
    /// partitions of the record too. So the same field in two records has
    /// two terms. The query of a field's declaration alone is a query of
    /// another context. The query of a field of a record is the query of
    /// its field alone:
    /// [`only(..)`](crate::encrypt::RecordDeclaration::only), then
    /// `query::<Op>()`. The field reference of a stored record gives the
    /// same query, with
    /// [`FieldReference::query`](crate::output::stored::FieldReference::query).
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{
    ///     ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
    /// };
    /// use stack_encrypt::{op, segment, CipherText, StackCipher, StackCipherText};
    ///
    /// /// The bytes of the term under `eq`.
    /// fn equality_term(outputs: &StackCipherText) -> Option<Vec<u8>> {
    ///     let CipherText::Map(outputs) = outputs else {
    ///         return None;
    ///     };
    ///     outputs.iter().find_map(|(key, node)| match (key.as_str(), node) {
    ///         ("eq", CipherText::Term(term)) => Some(term.as_bytes().to_vec()),
    ///         _ => None,
    ///     })
    /// }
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
    /// let email = ciphertext()
    ///     .index(equality())
    ///     .path(segment!("users"))
    ///     .path(segment!("email"));
    ///
    /// // The ciphertext under `c`, and its equality term under `eq`.
    /// let stored = email.encrypt("ada@example.com", &keyset).await?;
    ///
    /// // A query for the same value sends the term that is stored.
    /// let query = email
    ///     .query::<op::Eq>()
    ///     .encrypt("ada@example.com", &keyset)
    ///     .await?;
    /// assert_eq!(equality_term(&query), equality_term(&stored));
    ///
    /// // The declaration decrypts the value. It does not read the term.
    /// let opened: String = email.decrypt(stored, &cipher).await?;
    /// assert_eq!(opened, "ada@example.com");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A query takes one value. So a query is not the declaration of each
    /// element of a sequence ([`ElementDeclaration`](crate::encrypt::ElementDeclaration)),
    /// a field of a record, or an index. Make one query for each value.
    ///
    /// A declaration with no index that answers the operator has no query:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    /// use stack_encrypt::{op, segment};
    ///
    /// let email = ciphertext().path(segment!("email"));
    /// let query = email.query::<op::Eq>();
    /// ```
    fn query<Op>(&self) -> <Self as Queries<Op>>::Query
    where
        Op: Operator,
        Self: Queries<Op> + Clone,
    {
        self.clone().into_query()
    }
}
