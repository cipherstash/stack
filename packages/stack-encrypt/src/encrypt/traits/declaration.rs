//! The [`Declaration`] trait.

use crate::__private::PrivateTrait;
#[cfg(feature = "dynamic")]
use crate::context::OuterContext;
use crate::context::{AtMostFour, IntoBind, IntoPartition, IntoPath};
use crate::encrypt::adapters::{Bind, Partition, Path, Zip};
use crate::encrypt::{
    BindDeclaration, PartitionDeclaration, PathDeclaration, PathLabelling, ZipDeclaration,
};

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
    /// the context of a ciphertext and in the context of a term. A segment
    /// of a path is any text that is not empty. See
    /// [`segment!`](crate::segment) for how the key descriptor prints it.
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
        B::Given<Self::GivenBinds>: AtMostFour,
    {
        Bind(self, bind)
    }

    /// This declaration as data, with the context that the adapters
    /// outside it added to `outer`.
    ///
    /// An adapter adds its own to `outer` and asks the declaration inside
    /// it, as the folds do. A [`ciphertext()`](crate::encrypt::ciphertext)
    /// reads `outer`. A [`passthrough()`](crate::encrypt::passthrough) does
    /// not.
    #[cfg(feature = "dynamic")]
    #[doc(hidden)]
    fn to_dynamic(
        self,
        outer: OuterContext,
    ) -> Result<crate::dynamic::DynamicDeclaration, crate::dynamic::NotDynamic> {
        let _ = outer;
        Err(crate::dynamic::NotDynamic::Kind)
    }

    /// This declaration and `other`, from one walk of the value, under the
    /// same outer context.
    ///
    /// | Direction | What the two sides give |
    /// |---|---|
    /// | Encryption | The outputs of this declaration, then the outputs of `other` |
    /// | Decryption | What this declaration opens. `other` is not opened |
    ///
    /// So the declaration that decrypts goes first:
    ///
    /// ```
    /// use stack_encrypt::decrypt::DecryptFold;
    /// use stack_encrypt::encrypt::{ciphertext, Declaration as _};
    ///
    /// fn has_the_decrypt_step(_: &impl DecryptFold) {}
    ///
    /// has_the_decrypt_step(&ciphertext().zip(ciphertext()));
    /// ```
    ///
    /// One value goes to both sides. So a
    /// [`passthrough()`](crate::encrypt::passthrough) is not a side of a
    /// `zip`: the value would be in the clear beside its own ciphertext.
    /// It does not compile on either side:
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// let both = ciphertext().zip(passthrough());
    /// ```
    ///
    /// ```compile_fail
    /// use stack_encrypt::encrypt::{ciphertext, passthrough, Declaration as _};
    ///
    /// let both = passthrough().zip(ciphertext());
    /// ```
    ///
    /// Both sides are under the same outer context. So both take the same
    /// values from the caller, and `other` must declare the same given
    /// components as this declaration.
    fn zip<B>(self, other: B) -> Zip<Self, B>
    where
        Self: ZipDeclaration,
        B: ZipDeclaration
            + Declaration<GivenPartitions = Self::GivenPartitions, GivenBinds = Self::GivenBinds>,
    {
        Zip(self, other)
    }
}
