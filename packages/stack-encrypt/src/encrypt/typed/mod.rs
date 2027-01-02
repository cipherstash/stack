//! The typed route: a declaration that returns an output whose type lists
//! its labels.
//!
//! The tree route folds a declaration to a tree of outputs, a
//! [`StackCipherText`](crate::StackCipherText). The typed route folds the
//! same declaration to an [`Encrypted`](crate::output::Encrypted). Both
//! build the context in the same [`OuterContext`]. So the two seal under
//! the same key descriptor and the same AAD, and a value sealed by one
//! route opens by the other.
//!
//! The docs of [`TypedEncryptCall`] follow one typed call, step by step.
//! The docs of the items here refer to that example.

mod adapters;
mod call;
mod parts;
mod record;
mod sequence;

pub use call::{NotGiven, StartsAs, TypedEncryptCall};
pub use parts::{
    IntoStoredPath, LabelContexts, OutputLabels, PathLabels, TakesGiven, WithFieldValue,
};
pub use record::{
    FoldedEntries, RecordContext, RecordDecryptOutputFold, RecordEncryptContext,
    RecordEncryptOutputFold, RecordExpected, RecordOutput, RecordPathLabels,
};

#[cfg(feature = "dynamic")]
pub(crate) use record::{
    fold_decrypt_record_output, fold_encrypt_record_output, no_field_under, EnclosingOrRefusal,
    ForAField,
};

use recipher_aead::output::{Concat, HNil};
use recipher_aead::{Node, Plaintext};

use crate::cipher::CipherRef;
use crate::context::{IntoBind, IntoPartition, OuterContext};
use crate::decrypt::DecryptFold;
use crate::encrypt::EncryptFold;
use crate::kms::MaybeSend;
use crate::{KeysetCipher, Pending};

/// The list of the elements of `FIRST`, then the elements of `SECOND`.
///
/// Each list is an [`HList!`](crate::output::HList) of types. In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the
/// partition concatenates its own labels, `HList![TenantId<u64>]`, with the
/// labels of the bind, `HList![UniqueId<u64>]`. The result is
/// `HList![TenantId<u64>, UniqueId<u64>]`.
type Concatenated<FIRST, SECOND> = <FIRST as Concat<SECOND>>::Output;

/// The enclosing context of the declaration inside the partition
/// `PARTITION`. The labels of the partition come first. The partition
/// takes its given value, if it has one.
type InsidePartition<PARTITION, PATH, LABELS, PARTITIONS, BINDS> = EnclosingContext<
    PATH,
    Concatenated<<PARTITION as OutputLabels>::Labels, LABELS>,
    (<PARTITION as TakesGiven<PARTITIONS>>::Rest, BINDS),
>;

/// The enclosing context of the declaration inside the bind `BIND`. The
/// labels of the bind come first. The bind takes its given value, if it
/// has one.
type InsideBind<BIND, PATH, LABELS, PARTITIONS, BINDS> = EnclosingContext<
    PATH,
    Concatenated<<BIND as OutputLabels>::Labels, LABELS>,
    (PARTITIONS, <BIND as TakesGiven<BINDS>>::Rest),
>;

/// What encloses a declaration on the typed route: the context that the
/// adapters outside it built, and three lists of types beside it.
///
/// - `PATH` is the list of the labelled path segments so far, outermost
///   first.
/// - `LABELS` is the list of the labels so far, in the order of the
///   declaration.
/// - `GIVEN` is the pair of the lists of the given partitions and the
///   given binds that no adapter has taken.
///
/// A typed call starts with an empty context, empty lists, and every value
/// that the caller gave. Each adapter adds its part, and passes the result
/// to the declaration inside it. The ciphertext seals under the context,
/// and builds its output from the lists.
///
/// In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the
/// ciphertext is given an
/// `EnclosingContext<HNil, HList![TenantId<u64>, UniqueId<u64>], ((), ())>`.
/// Its context has `users`, the tenant, and the unique ID.
///
/// The tree route builds the same context for the same declaration and
/// values. So the two routes seal under the same key descriptor and AAD.
/// The lists have what the output stores, as types, so the output type
/// lists them too. The name is the one that
/// `recipher_aead::output` uses for the labels and the path around an
/// encrypted value when a visitor reads it.
///
/// A record stores what it states around itself. So each field of a record
/// is given an enclosing context with the context of the record, and with
/// empty lists. A sequence gives each element a clone of its own enclosing
/// context.
#[derive(Clone)]
pub struct EnclosingContext<PATH, LABELS, GIVEN> {
    /// The context, as the tree route builds it.
    pub(crate) context: OuterContext,
    /// The labelled path segments so far.
    pub(crate) path: PATH,
    /// The labels so far.
    pub(crate) labels: LABELS,
    /// The given values that no adapter has taken.
    pub(crate) given: GIVEN,
}

impl<PARTITIONS, BINDS> EnclosingContext<HNil, HNil, (PARTITIONS, BINDS)> {
    /// What encloses a whole declaration: the context that the call starts
    /// with, no path, no label, and every value that the caller gave.
    pub(crate) fn of_the_call(context: OuterContext, partitions: PARTITIONS, binds: BINDS) -> Self {
        Self {
            context,
            path: HNil,
            labels: HNil,
            given: (partitions, binds),
        }
    }
}

impl<PATH, LABELS, PARTITIONS, BINDS> EnclosingContext<PATH, LABELS, (PARTITIONS, BINDS)> {
    /// What encloses the declaration inside a path adapter: `segment`
    /// before the context, and its labelled segments before the segments
    /// so far.
    pub(crate) fn preceded_by_path<SEGMENT>(
        self,
        segment: SEGMENT,
    ) -> EnclosingContext<Concatenated<SEGMENT::Segments, PATH>, LABELS, (PARTITIONS, BINDS)>
    where
        SEGMENT: PathLabels,
        SEGMENT::Segments: Concat<PATH>,
    {
        let segments = segment.labelled_segments();
        EnclosingContext {
            context: segment.preceding(self.context),
            path: segments.concat(self.path),
            labels: self.labels,
            given: self.given,
        }
    }

    /// What encloses the declaration inside a partition adapter:
    /// `partition` before the context, and its label before the labels so
    /// far. A given partition takes the first given partition.
    pub(crate) fn preceded_by_partition<PARTITION>(
        self,
        partition: PARTITION,
    ) -> InsidePartition<PARTITION, PATH, LABELS, PARTITIONS, BINDS>
    where
        PARTITION: IntoPartition + TakesGiven<PARTITIONS>,
        PARTITION::Labels: Concat<LABELS>,
    {
        let key = partition.label();
        let (component, labels, rest) = partition.take_given(self.given.0);
        EnclosingContext {
            context: self.context.preceded_by_partition(Some(component), key),
            path: self.path,
            labels: labels.concat(self.labels),
            given: (rest, self.given.1),
        }
    }

    /// What encloses the declaration inside a bind adapter: `bind` before
    /// the context, and its label before the labels so far. A given bind
    /// takes the first given bind.
    pub(crate) fn preceded_by_bind<BIND>(
        self,
        bind: BIND,
    ) -> InsideBind<BIND, PATH, LABELS, PARTITIONS, BINDS>
    where
        BIND: IntoBind + TakesGiven<BINDS>,
        BIND::Labels: Concat<LABELS>,
    {
        let key = bind.label();
        let (component, labels, rest) = bind.take_given(self.given.1);
        EnclosingContext {
            context: self.context.preceded_by_bind(Some(component), key),
            path: self.path,
            labels: labels.concat(self.labels),
            given: (self.given.0, rest),
        }
    }
}

/// The type of the typed output of a declaration, when `PATH` and `LABELS`
/// are the labelled path segments and the labels that enclose it.
///
/// [`EncryptCall::typed`](crate::encrypt::EncryptCall::typed) asks the
/// whole declaration for its output, with two empty lists. Each adapter
/// adds its part to the lists, and asks the declaration inside it. A
/// ciphertext that states its plaintext gives the output type.
///
/// In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the whole
/// declaration has the output
/// `Encrypted<String, HNil, HList![TenantId<u64>, UniqueId<u64>]>`.
///
/// A [`json_tree()`](crate::encrypt::json_tree()) that states its document
/// with `of` gives an [`EncryptedTerms`](crate::output::EncryptedTerms): a
/// value with no ciphertext of its own. Its one term is the stored tree.
///
/// The query of an index gives an
/// [`EncryptedQuery`](crate::output::EncryptedQuery) in place of an
/// `Encrypted`: the labelled path, and the term. So does the query of a
/// JSON tree.
///
/// The trait gives the output type before the call is made. So
/// `decrypt_typed` can name the type that it opens. A declaration with no
/// typed output has no impl, so `typed()` on it does not compile.
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no typed output",
    label = "the declaration has no typed output",
    note = "each ciphertext in the declaration must state its plaintext with `of`, such as `ciphertext().of::<u32>()`, or `of::<Option<u32>>()` for a plaintext that can be null",
    note = "in the type shown, a field or an element with no `of` has a `Ciphertext` with no plaintext: `Ciphertext`, not `Ciphertext<String>`",
    note = "a `passthrough()` field or element with no `of` has no typed output: `Passthrough`, not `Passthrough<u64>`",
    note = "a `json_tree()` field or element with no `of` has no typed output: `JsonTree`, not `JsonTree<serde_json::Value>`. State the document with `json_tree().of::<serde_json::Value>()`",
    note = "`encrypt` and `decrypt` take a declaration with no typed output"
)]
pub trait DeclaredOutput<PATH, LABELS> {
    /// The typed output.
    type Output;
}

/// The typed fold of encryption: seal the value, and build the typed
/// output.
///
/// `PATH`, `LABELS`, and `GIVEN` are the lists of the
/// [`EnclosingContext`]. An adapter adds its part to the enclosing context,
/// and folds the declaration inside it. The ciphertext seals the value and
/// builds the output.
///
/// In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the await
/// calls this method on the bind, with `GIVEN = ((), (UniqueId<u64>, ()))`. The
/// ciphertext is called last, with `GIVEN = ((), ())`, because each adapter has
/// taken its value.
///
/// The trait is beside [`EncryptFold`], the fold of the tree route. The
/// typed fold seals the plaintext that the walk of `EncryptFold` staged,
/// under the context that `EncryptFold` builds.
pub trait EncryptOutputFold<PATH, LABELS, GIVEN>:
    EncryptFold + DeclaredOutput<PATH, LABELS>
{
    /// Seals the staged plaintext under `enclosing`, and returns the typed
    /// output. The context is the one that
    /// [`EncryptFold::fold_encrypt`] builds.
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, GIVEN>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a;
}

/// The typed fold of decryption: open a typed output.
///
/// An adapter adds its part to the outer context, as on the tree route,
/// and folds the declaration inside it. The ciphertext reads the labels
/// from the types of the output, and opens the sealed value.
///
/// In the example of
/// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the
/// ciphertext reads `TenantId(42)` and `UniqueId(7)` from the output. The
/// labels are checked against the declaration and against what the caller
/// expects, before any key request.
///
/// The trait is beside [`DecryptFold`], the fold of the tree route. The
/// checks are the ones that the tree route makes on the stored copies of
/// the labels.
pub trait DecryptOutputFold<PATH, LABELS>: DecryptFold + DeclaredOutput<PATH, LABELS> {
    /// The list of the labels that a typed decrypt call of this declaration
    /// must expect, in the order of the declaration. Each one is a label
    /// that the caller gives at encryption.
    ///
    /// Each partition and bind adds its
    /// [`OutputLabels::Expected`] after the list of the declaration inside
    /// it. In the example of
    /// [`TypedEncryptCall`](TypedEncryptCall#a-typed-call-step-by-step), the
    /// list is `HList![UniqueId<u64>]`. The tenant has its value in the
    /// declaration, so the call compares it with that value.
    ///
    /// [`decrypt_typed`](crate::decrypt::DecryptionDeclaration::decrypt_typed)
    /// starts its [`TypedDecryptCall`](crate::decrypt::TypedDecryptCall) with
    /// this list. Each [`expect`](crate::decrypt::TypedDecryptCall::expect)
    /// takes its labels out of it. The call is awaited only when the list is
    /// empty.
    type Expected;

    /// Opens `stored` under `outer`. The labels of `stored` are read as
    /// [`DecryptFold::fold_decrypt`] reads the stored copies, with the same
    /// checks. One more check refuses a stored path where the declaration
    /// labels no path segment.
    fn fold_decrypt_output<'a, K>(
        self,
        stored: Self::Output,
        cipher: CipherRef<'a, K>,
        outer: OuterContext,
    ) -> Pending<'a, Node<Plaintext>, K>
    where
        K: 'a;
}
