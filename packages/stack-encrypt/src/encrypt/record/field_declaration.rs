//! What can be a field of a record: [`FieldDeclaration`],
//! [`TakesThePartition`], and [`TakesTheBind`].

use crate::__private::PrivateTrait;
use crate::context::{
    FromField, IntoBind, IntoPartition, IntoPath, Labelled, OuterContext, PathSegment, TenantId,
    UniqueId,
};
use crate::encrypt::record::{Has, HasNot, IsALabel, NotALabel};
use crate::encrypt::StatedKind;
use crate::encrypt::{
    Bind, BindDeclaration, Ciphertext, Declaration, Partition, PartitionDeclaration, Passthrough,
    Path,
};
use crate::index::json::JsonTree;
use crate::ContextPiece;

/// A declaration that can be a field of a record. `PathLabel` says
/// whether the path of the record is a label.
///
/// | Declaration | A field |
/// |---|---|
/// | [`passthrough()`](crate::encrypt::passthrough) | Yes |
/// | [`ciphertext()`](crate::encrypt::ciphertext) or [`json_tree()`](crate::encrypt::json_tree) with no path | No. Two such fields of one record would have one context |
/// | With a path | When its path is a label and the path of the record is one, or when neither is |
/// | With a partition or a bind | When the value is in the declaration |
/// | With a [`given`](crate::context::given()) partition or bind | No. The record takes the `given` one |
/// | A record | No |
/// | An index alone, such as [`equality()`](crate::encrypt::equality()) or [`ore()`](crate::encrypt::ore()), or a [query](crate::encrypt::Declaration::query) | No |
/// | [`sequence().each(a)`](crate::encrypt::sequence()) | Yes, when `a` can be a field. The path of `a` is then the path of the field |
///
/// A field must also take the partition and the bind of its record: see
/// [`TakesThePartition`] and [`TakesTheBind`].
///
/// The value of a partition or a bind of a field can be cloned. The record
/// clones it to compare the contexts of its fields before the value is
/// walked.
///
/// A path is a label as a whole, or not at all. The path of a field is
/// the path of its record, then its own. So a field with a labelled path
/// does not go into a record with a path that is not labelled:
///
/// ```compile_fail
/// use stack_encrypt::context::label;
/// use stack_encrypt::encrypt::{ciphertext, record};
/// use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
/// use stack_encrypt::segment;
///
/// let user = record()
///     .path(segment!("users"))
///     .field("email", ciphertext().path(label(segment!("email"))));
/// ```
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// declaration that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a field of this record",
    note = "a path is a label as a whole, or not at all",
    note = "label the path of the field when the path of the record is a label, and only then",
    note = "a ciphertext field, or a JSON document, needs a path of its own: `ciphertext().path(segment!(\"email\"))`",
    note = "a record is not a field of a record"
)]
pub trait FieldDeclaration<PathLabel>: Declaration + FieldContext {}

/// A field in the clear has no context. So it needs no path.
impl<T, PathLabel> FieldDeclaration<PathLabel> for Passthrough<T> {}

/// What the path of a field is over: a
/// [`ciphertext()`](crate::encrypt::ciphertext), a
/// [`json_tree()`](crate::encrypt::json_tree), or an earlier path
/// of the same kind. Only this crate implements it.
///
/// The text of the trait is what the compiler says for a path over
/// another declaration, such as a record or a query.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`{Self}` with a path cannot be a field of a record",
    label = "a field with a path is a JSON document, or a ciphertext with or without an index",
    note = "a record, a term alone, and a query are not fields of a record"
)]
pub trait UnderAFieldPath<PathLabel>: Declaration + FieldContext {}

/// The context of a field, from the components that the field has: its
/// paths, its partition and its bind. The components of the record are
/// the same for each field, so they are not in it.
///
/// A record reads it before the value is walked. So it takes the field
/// by reference, and clones each component.
///
/// Only this crate implements this trait, and only this crate calls its
/// method.
#[doc(hidden)]
pub trait FieldContext {
    /// Whether the field is a passthrough field. A partition or a bind of
    /// the record reads its value from a passthrough field only.
    const PASSTHROUGH: bool = false;

    /// The context of the ciphertext of this field, under `outer`. `None`
    /// for a field in the clear: it has no context.
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>>;
}

impl<T> FieldContext for Passthrough<T> {
    const PASSTHROUGH: bool = true;

    fn field_context(&self, _: OuterContext) -> Option<ContextPiece<'static>> {
        None
    }
}

impl<T: StatedKind> FieldContext for Ciphertext<T> {
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        outer.ciphertext()
    }
}

/// The entries of a JSON tree are sealed under the context of a
/// ciphertext.
impl FieldContext for JsonTree {
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        outer.ciphertext()
    }
}

impl<A, P> FieldContext for Path<A, P>
where
    A: FieldContext,
    P: IntoPath + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Path((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<A, P> FieldContext for Partition<A, P>
where
    A: FieldContext,
    P: IntoPartition + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Partition((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<A, B> FieldContext for Bind<A, B>
where
    A: FieldContext,
    B: IntoBind + Clone,
{
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let (_, outer) = Bind((), self.1.clone()).inside(outer);
        self.0.field_context(outer)
    }
}

impl<T: StatedKind, PathLabel> UnderAFieldPath<PathLabel> for Ciphertext<T> {}

impl<PathLabel> UnderAFieldPath<PathLabel> for JsonTree {}

impl<A> UnderAFieldPath<NotALabel> for Path<A, PathSegment> where A: UnderAFieldPath<NotALabel> {}

impl<A> UnderAFieldPath<IsALabel> for Path<A, Labelled<PathSegment>> where
    A: UnderAFieldPath<IsALabel>
{
}

// Each impl for a path names its types. So a field with a path of the
// other kind is a trait that is not implemented, and the compiler says
// the text of `FieldDeclaration`.

/// A path that is not a label follows a path that is not a label.
impl<A> FieldDeclaration<NotALabel> for Path<A, PathSegment> where A: UnderAFieldPath<NotALabel> {}

/// A path that is a label follows a path that is a label.
impl<A> FieldDeclaration<IsALabel> for Path<A, Labelled<PathSegment>> where
    A: UnderAFieldPath<IsALabel>
{
}

impl<A, P, PathLabel> FieldDeclaration<PathLabel> for Partition<A, P>
where
    A: FieldDeclaration<PathLabel>,
    P: IntoPartition + InTheDeclaration + Clone,
    Self: Declaration,
{
}

impl<A, B, PathLabel> FieldDeclaration<PathLabel> for Bind<A, B>
where
    A: FieldDeclaration<PathLabel>,
    B: IntoBind + InTheDeclaration + Clone,
    Self: Declaration,
{
}

/// A partition or a bind whose value is in the declaration: one that is
/// not [`given`](crate::context::given()).
///
/// A field of a record takes this kind only. The record takes the `given`
/// one, and the caller gives its value once, for every field.
///
/// Only this crate implements this trait. The text of the trait is what
/// the compiler says for a field with a `given` value.
#[diagnostic::on_unimplemented(
    message = "a field of a record has no `given` value of its own",
    label = "this value is `given`",
    note = "put the `given` partition or bind on the record, before its fields"
)]
pub trait InTheDeclaration: PrivateTrait {}

impl<T> InTheDeclaration for TenantId<T> {}

impl<T> InTheDeclaration for UniqueId<T> {}

impl<V> InTheDeclaration for Labelled<V> where V: InTheDeclaration {}

/// A value read from a field is not `given`. A field of a record never
/// has one: [`PartOf`](crate::context::PartOf) refuses it on the
/// declaration of the field, with its own text.
impl<K> InTheDeclaration for FromField<K> {}

/// A field that takes the partition of its record. `Partition` says
/// whether the record has one.
///
/// A partition on a record is the partition of every field. So each
/// field must take one. A field with a path does. A field with a
/// partition or a bind of its own does not. A field in the clear has no
/// context, so it goes into any record.
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// field that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take the partition of this record",
    note = "a partition on a record is the partition of every field, after the path of the field",
    note = "a field with a partition or a bind of its own takes no partition from its record"
)]
pub trait TakesThePartition<Partition> {}

/// A record with no partition gives none.
impl<D> TakesThePartition<HasNot> for D {}

impl<D> TakesThePartition<Has> for D where D: PartitionDeclaration {}

/// A field in the clear has no context. So it goes into a record with a
/// partition.
impl<T> TakesThePartition<Has> for Passthrough<T> {}

/// A field that takes the bind of its record. `Bind` says whether the
/// record has one.
///
/// A bind on a record is the bind of every field. So each field must
/// take one. A field with a path or with a partition does. A field with a
/// bind of its own does not. A field in the clear has no context, so it
/// goes into any record.
///
/// This trait is a bound of
/// [`field`](crate::encrypt::RecordDeclaration::field). Only this crate
/// implements it. The text of the trait is what the compiler says for a
/// field that does not have it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not take the bind of this record",
    note = "a bind on a record is the bind of every field, after the path and the partition of the field",
    note = "a field with a bind of its own takes no bind from its record"
)]
pub trait TakesTheBind<Bind> {}

/// A record with no bind gives none.
impl<D> TakesTheBind<HasNot> for D {}

impl<D> TakesTheBind<Has> for D where D: BindDeclaration {}

/// A field in the clear has no context. So it goes into a record with a
/// bind.
impl<T> TakesTheBind<Has> for Passthrough<T> {}
