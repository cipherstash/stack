//! The context that a declaration says: [`OuterContext`].

use std::sync::Arc;

use crate::context::partition::{tenant_id_value, TENANT_ID};
use crate::context::path::PATH;
use crate::context::{frame_of, named, value_in, GivenComponents};
use crate::encrypt::outputs::StoredLabels;
use crate::error::refusal::{self, Reason};
use crate::output::{Path, PathSegment};
use crate::{ContextPiece, EmptyError, Error, PassthroughFrame};

/// The accumulator of the fold of a declaration: the context that the
/// declaration says.
///
/// A fold starts with an empty `OuterContext`. Each adapter adds its own
/// component, and hands the accumulator to the declaration inside it. A
/// record or a sequence hands it to each declaration inside it. A
/// [`ciphertext()`](crate::encrypt::ciphertext) is the last to get it, and
/// reads its two contexts from it:
///
/// | Component | The term context | The ciphertext context |
/// |---|---|---|
/// | A path | Yes | Yes |
/// | A partition | Yes | Yes |
/// | A bind | No | Yes |
///
/// The paths are first in a context, then the partitions, then the binds.
/// Each kind is in the order of the declaration. So three paths give
/// `((a, b), c)`.
///
/// A component can be a label. To encrypt, a `ciphertext()` writes each
/// label beside its output. To decrypt, a `ciphertext()` reads the labels
/// from its own outputs, once. No adapter reads the encrypted value. A
/// [`passthrough()`](crate::encrypt::passthrough) does not read the outer
/// context, and writes no label.
///
/// Only this crate makes an `OuterContext`, or adds a component to one.
/// So the declaration is the only source of the components.
#[derive(Clone)]
pub struct OuterContext {
    /// The paths of each record that the declaration is a field of. The
    /// record outside is first. They go before `paths` in a context.
    record_paths: Vec<Component>,
    /// The paths. The one that was declared last is first.
    paths: Vec<Component>,
    /// The partitions. The one that was declared last is first.
    partitions: Vec<Component>,
    /// The binds. The one that was declared last is first.
    binds: Vec<Component>,
    /// The values of the given partitions that the caller gave. The one
    /// for the partition that was declared last is last.
    given_partitions: Vec<ContextPiece<'static>>,
    /// The values of the given binds that the caller gave, in the same
    /// order.
    given_binds: Vec<ContextPiece<'static>>,
    /// At decryption, each partition and bind that the caller expects a
    /// label to be, as it is in a context.
    expected: Vec<ContextPiece<'static>>,
    /// At decryption, the key of each label that the caller must expect.
    /// A label under one of these keys refuses when `expected` has no
    /// value for its key.
    labels_to_expect: Vec<&'static str>,
    /// At decryption, the key of each kind of partition or bind for which
    /// the caller accepts any value.
    accepts_any: Vec<&'static str>,
    /// Whether the fold is for decryption. A label with no value in the
    /// declaration is then read from the encrypted value.
    decrypting: bool,
    /// Why no ciphertext may be sealed or opened under this outer context,
    /// if one may not.
    refusal: Option<Refusal>,
    /// At decryption of a typed output, the context that a record stores
    /// once, in an `UnderContext` over its fields. Each value of the record
    /// shares it. `None` on the tree route.
    stored_record_context: Option<Arc<StoredRecordContext>>,
}

/// One path, partition or bind, as the declaration says it.
#[derive(Clone)]
struct Component {
    /// The component as it is in a context. `None` at decryption for a
    /// label that has no value in the declaration: the ciphertext reads
    /// the value from its outputs.
    value: Option<ContextPiece<'static>>,
    /// The key of its label, when it is a label.
    label: Option<&'static str>,
}

/// Why no ciphertext may be sealed or opened under an outer context.
#[derive(Clone, Debug, PartialEq)]
enum Refusal {
    /// A component has no value: the caller gave none for a `given` one,
    /// or a label was not read. The types of a call refuse this, so it is
    /// an internal error.
    MissingValue,
    /// A label that the declaration names could not be read from the
    /// encrypted value.
    NoLabel(Reason),
    /// A label of the encrypted value differs from the declaration, or
    /// from what the caller expects. It has the label that was read. On
    /// the typed route, a stored path where the declaration labels no
    /// path segment differs from the declaration too.
    LabelDiffers(ContextPiece<'static>),
}

impl OuterContext {
    /// An outer context with no component, for the start of a fold.
    pub(crate) fn empty() -> Self {
        Self {
            record_paths: Vec::new(),
            paths: Vec::new(),
            partitions: Vec::new(),
            binds: Vec::new(),
            given_partitions: Vec::new(),
            given_binds: Vec::new(),
            expected: Vec::new(),
            labels_to_expect: Vec::new(),
            accepts_any: Vec::new(),
            decrypting: false,
            refusal: None,
            stored_record_context: None,
        }
    }

    /// This outer context for the fold of a decryption.
    ///
    /// A label with no value in the declaration then has no value until
    /// the ciphertext reads it ([`with_labels_read`]). The caller does not
    /// give one.
    ///
    /// [`with_labels_read`]: Self::with_labels_read
    pub(crate) fn at_decryption(mut self) -> Self {
        self.decrypting = true;
        self
    }

    /// This outer context with the values that the caller gave for the
    /// given partitions.
    pub(crate) fn with_given_partitions(mut self, given: GivenComponents) -> Self {
        self.given_partitions = given.pieces;
        self
    }

    /// This outer context with the values that the caller gave for the
    /// given binds.
    pub(crate) fn with_given_binds(mut self, given: GivenComponents) -> Self {
        self.given_binds = given.pieces;
        self
    }

    /// This outer context refused for `why`, unless it is refused for an
    /// earlier reason. The first refusal is the one that is kept.
    fn refused(self, why: Refusal) -> Self {
        Self {
            refusal: self.refusal.or(Some(why)),
            ..self
        }
    }

    /// The value that the caller gave, and this outer context. When the
    /// caller gave none, the value is the unit context. This outer context
    /// is then refused.
    fn given_value(self, given: Option<ContextPiece<'static>>) -> (ContextPiece<'static>, Self) {
        match given {
            Some(value) => (value, self),
            None => (ContextPiece::Unit, self.refused(Refusal::MissingValue)),
        }
    }

    /// Whether a ciphertext may be sealed or opened under this outer
    /// context.
    ///
    /// # Errors
    ///
    /// - a refusal of the encrypted value when a label could not be read
    ///   from it;
    /// - [`Error::ContextMismatch`] when a label differs from the
    ///   declaration, or from what the caller expects;
    /// - an internal error when a component has no value.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.refusal.is_none() && self.lacks_a_value() {
            return Err(refusal::Error::Internal.into());
        }
        self.check_refusal()
    }

    /// The refusal that this outer context has, as an error.
    ///
    /// Unlike [`check`](Self::check), a component with no value is not
    /// refused. On the tree route, a label has no value until a ciphertext
    /// reads it. So a record checks this before its fields, even when it
    /// has no ciphertext field to open.
    ///
    /// # Errors
    ///
    /// The errors of [`check`](Self::check), for a refusal that this outer
    /// context has.
    pub(crate) fn check_refusal(&self) -> Result<(), Error> {
        match &self.refusal {
            None => Ok(()),
            Some(Refusal::MissingValue) => Err(refusal::Error::Internal.into()),
            Some(Refusal::NoLabel(reason)) => Err(refusal::Error::bad_record(*reason).into()),
            Some(Refusal::LabelDiffers(label)) => Err(Error::context_mismatch(label)),
        }
    }

    /// Whether a component has no value.
    fn lacks_a_value(&self) -> bool {
        self.components().any(|component| component.value.is_none())
    }

    /// This outer context with `path` before every path that it has.
    ///
    /// The adapter that was declared last runs first. So each adapter puts
    /// its path before the paths that it is handed.
    pub(crate) fn preceded_by_path(mut self, path: ContextPiece<'static>) -> Self {
        self.paths.push(Component {
            value: Some(path),
            label: None,
        });
        self
    }

    /// This outer context with its last path a label too.
    pub(crate) fn with_its_last_path_labelled(mut self) -> Self {
        if let Some(path) = self.paths.last_mut() {
            path.label = Some(PATH);
        }
        self
    }

    /// This outer context with a partition before every partition that it
    /// has. `declared` is the partition when its value is in the
    /// declaration. `label` is the key of its label, when it is one.
    ///
    /// A partition with no value in the declaration takes the value that
    /// the caller gave. At decryption, a label takes none: the ciphertext
    /// reads it.
    pub(crate) fn preceded_by_partition(
        mut self,
        declared: Option<ContextPiece<'static>>,
        label: Option<&'static str>,
    ) -> Self {
        let (value, mut outer) = match declared {
            None if self.reads(label) => (None, self),
            None => {
                let given = self.given_partitions.pop();
                let (value, outer) = self.given_value(given);
                (Some(value), outer)
            }
            declared => (declared, self),
        };
        outer.partitions.push(Component { value, label });
        outer
    }

    /// This outer context with a bind before every bind that it has. See
    /// [`preceded_by_partition`](Self::preceded_by_partition).
    pub(crate) fn preceded_by_bind(
        mut self,
        declared: Option<ContextPiece<'static>>,
        label: Option<&'static str>,
    ) -> Self {
        let (value, mut outer) = match declared {
            None if self.reads(label) => (None, self),
            None => {
                let given = self.given_binds.pop();
                let (value, outer) = self.given_value(given);
                (Some(value), outer)
            }
            declared => (declared, self),
        };
        outer.binds.push(Component { value, label });
        outer
    }

    /// This outer context with `value`, a partition that a record read from
    /// one of its fields. `label` is the key of its label, when it is one.
    ///
    /// The partition takes `value` as it takes a value that the caller
    /// gives. At decryption, a label reads its value from the encrypted
    /// value, and `value` is what the label must be.
    ///
    /// At decryption, the caller must expect the tenant `value`. This outer
    /// context is refused when the caller expects no tenant, or another
    /// one. So a record of another tenant does not open. A caller that
    /// accepts any tenant is not refused.
    pub(crate) fn with_partition_from_a_field(
        mut self,
        value: ContextPiece<'static>,
        label: Option<&'static str>,
    ) -> Self {
        if self.decrypting && !self.expects_only(&value) {
            self = self.refused(Refusal::LabelDiffers(value.clone()));
        }
        if self.reads(label) {
            self.expecting(value)
        } else {
            self.given_partitions.push(value);
            self
        }
    }

    /// This outer context with `value`, a bind that a record read from one
    /// of its fields. See
    /// [`with_partition_from_a_field`](Self::with_partition_from_a_field).
    /// The caller expects no value for it.
    pub(crate) fn with_bind_from_a_field(
        mut self,
        value: ContextPiece<'static>,
        label: Option<&'static str>,
    ) -> Self {
        if self.reads(label) {
            self.expecting(value)
        } else {
            self.given_binds.push(value);
            self
        }
    }

    /// Whether the caller expects `tenant`, and no other tenant. A caller
    /// that accepts any tenant expects `tenant`, unless it states another
    /// one too.
    fn expects_only(&self, tenant: &ContextPiece<'static>) -> bool {
        let mut tenants = self
            .expected
            .iter()
            .filter(|piece| tenant_id_value(piece).is_some())
            .peekable();
        let is_expected = tenants.peek().is_some() || self.accepts_any.contains(&TENANT_ID);
        is_expected && tenants.all(|piece| piece == tenant)
    }

    /// Whether the value of a component with `label` is read from the
    /// encrypted value.
    fn reads(&self, label: Option<&'static str>) -> bool {
        self.decrypting && label.is_some()
    }

    /// This outer context for a field of a record. `record` has the paths
    /// of the record, and nothing else.
    ///
    /// The paths of a record go before the paths of its fields. A record
    /// can be in a record: the record outside is first.
    pub(crate) fn in_record(mut self, record: Self) -> Self {
        self.record_paths.extend(record.paths.into_iter().rev());
        record.refusal.into_iter().fold(self, Self::refused)
    }

    /// This outer context with `component`: what the caller expects a label
    /// to be. `component` is a partition or a bind, as it is in a context.
    pub(crate) fn expecting(mut self, component: ContextPiece<'static>) -> Self {
        self.expected.push(component);
        self
    }

    /// This outer context with `key`: the key of a partition or a bind for
    /// which the caller accepts any value.
    ///
    /// The caller then needs to state no value for it. Each other check
    /// stays: with a value that the caller states, with the value in the
    /// declaration, and with the field that a record reads the value from.
    pub(crate) fn accepting_any(mut self, key: &'static str) -> Self {
        self.accepts_any.push(key);
        self
    }

    /// This outer context with `key`: the key of a label that the caller
    /// must expect. At decryption, the label under `key` refuses when the
    /// caller expects no value for it, and does not accept any value.
    pub(crate) fn with_a_label_to_expect(mut self, key: &'static str) -> Self {
        self.labels_to_expect.push(key);
        self
    }

    /// This outer context inside a record of a typed output. The record
    /// stores `path` and `labels` once, over its fields: its
    /// [`StoredRecordContext`]. A value inside the record reads them before
    /// its own.
    pub(crate) fn inside_stored(mut self, path: Path, labels: Vec<LabelContext>) -> Self {
        let outer = self.stored_record_context.take();
        let stored = StoredRecordContext::inside(outer.as_deref(), path, labels);
        self.stored_record_context = Some(Arc::new(stored));
        self
    }

    /// This outer context with each label read from a typed output: the
    /// labels of the stored record context, then the value's own `path` and
    /// `labels`. See [`with_labels_read`](Self::with_labels_read).
    pub(crate) fn with_typed_labels_read(mut self, path: Path, labels: Vec<LabelContext>) -> Self {
        let stored = self.stored_record_context.take();
        let read = OutputLabelContexts {
            record_context: stored.as_deref(),
            path,
            labels,
        };
        self.with_labels_read(read)
    }

    /// This outer context with each label read from the stored record
    /// context of a typed output. A record calls it once, before its
    /// fields are folded. So a record is checked even when it has no
    /// scalar, such as a record whose every field is an empty sequence.
    /// Each scalar inside the record reads the same labels again, then its
    /// own. See [`with_labels_read`](Self::with_labels_read).
    pub(crate) fn with_stored_labels_read(self) -> Self {
        let stored = self.stored_record_context.clone();
        let read = OutputLabelContexts {
            record_context: stored.as_deref(),
            path: Path::default(),
            labels: Vec::new(),
        };
        self.with_labels_read(read)
    }

    /// This outer context with each label read from `labels`: the labels
    /// of the ciphertext that calls it. The labels are the stored copies,
    /// or the labels of a typed output. A ciphertext calls it once, to
    /// decrypt.
    ///
    /// A label takes the value that was read. The outer context is refused
    /// when:
    ///
    /// - `labels` lacks a label that the declaration names;
    /// - a label differs from the value in the declaration;
    /// - a label differs from what the caller expects;
    /// - the caller expects no value for a label that it must expect, unless
    ///   it accepts any value;
    /// - the label of the path differs from the path of the declaration;
    /// - on the typed route, a path is stored where the declaration labels
    ///   no path segment.
    pub(crate) fn with_labels_read(self, labels: impl LabelSource) -> Self {
        let path_refusal = self.refusal_of_the_path_label(&labels);
        let to_expect: Vec<_> = self
            .labels_to_expect
            .iter()
            .copied()
            .filter(|key| !self.accepts_any.contains(key))
            .collect();
        let wanted = (&self.expected[..], &to_expect[..]);
        let (binds, bind_refusal) =
            Component::each_with_its_label_read(self.binds, &labels, wanted);
        let (partitions, partition_refusal) =
            Component::each_with_its_label_read(self.partitions, &labels, wanted);
        // The first refusal is kept: the one the outer context already
        // has, then the binds, then the partitions, then the path.
        bind_refusal
            .or(partition_refusal)
            .or(path_refusal)
            .into_iter()
            .fold(
                Self {
                    binds,
                    partitions,
                    ..self
                },
                Self::refused,
            )
    }

    /// Why the label of the path in `labels` refuses this outer context,
    /// or `None` when it does not.
    ///
    /// When no segment of the path of the declaration is a label, the
    /// refusal is the path that `labels` stores where the declaration
    /// labels none. Only a typed output gives that path. Otherwise the
    /// label of the path refuses when it is missing, is not a list, or
    /// has other segments.
    fn refusal_of_the_path_label(&self, labels: &impl LabelSource) -> Option<Refusal> {
        let declared = self.path_label();
        if declared.is_empty() {
            return labels.unlabelled_path().map(Refusal::LabelDiffers);
        }
        match labels.path_label_other_than(&declared) {
            Ok(None) => None,
            Ok(Some(found @ ContextPiece::List(_))) => Some(Refusal::LabelDiffers(found)),
            Ok(Some(_)) => Some(Refusal::NoLabel(Reason::NotLabel)),
            Err(reason) => Some(Refusal::NoLabel(reason)),
        }
    }

    /// Every path, in the order of a context: the paths of each record,
    /// then the paths of the declaration. The context of a term and the
    /// label of the path each read the paths here. So the two have one
    /// order.
    fn all_paths(&self) -> impl Iterator<Item = &Component> {
        self.record_paths.iter().chain(self.paths.iter().rev())
    }

    /// The segments of the path that are a label, in the order of the
    /// declaration.
    fn path_label(&self) -> Vec<ContextPiece<'static>> {
        self.all_paths()
            .filter(|path| path.label.is_some())
            .filter_map(|path| path.value.clone())
            .collect()
    }

    /// The label of the path and its value: the list of the labelled
    /// segments, under the key `path`. `None` when no segment of the path
    /// is a label.
    fn label_of_the_path(&self) -> Option<(&'static str, ContextPiece<'static>)> {
        let segments = self.path_label();
        (!segments.is_empty()).then_some((PATH, ContextPiece::List(segments)))
    }

    /// Each label and its value: the path, then each partition, then each
    /// bind.
    ///
    /// The label of the path is [`label_of_the_path`](Self::label_of_the_path).
    /// The label of a partition or a bind is its value, under its name.
    pub(crate) fn labels(&self) -> Vec<(&'static str, ContextPiece<'static>)> {
        let path = self.label_of_the_path();
        path.into_iter().chain(self.labels_after(0, 0)).collect()
    }

    /// Each label of a partition or a bind, and its value, without those of
    /// the first `partitions` partitions and the first `binds` binds that
    /// this outer context took.
    fn labels_after(
        &self,
        partitions: usize,
        binds: usize,
    ) -> impl Iterator<Item = (&'static str, ContextPiece<'static>)> + '_ {
        let partitions = self.partitions.iter().skip(partitions).rev();
        let binds = self.binds.iter().skip(binds).rev();
        partitions.chain(binds).filter_map(|component| {
            let key = component.label?;
            let value = component.value.as_ref()?;
            Some((key, named::value_of(key, value).unwrap_or(value).clone()))
        })
    }

    /// Each label of a partition or a bind that this outer context has and
    /// `enclosing` does not, and its value: each partition, then each bind.
    ///
    /// This outer context is `enclosing` with the components of one
    /// declaration added. So these are the labels that the declaration
    /// states itself. A typed output stores them with the value.
    #[cfg(feature = "dynamic")]
    pub(crate) fn labels_inside(
        &self,
        enclosing: &Self,
    ) -> impl Iterator<Item = (&'static str, ContextPiece<'static>)> + '_ {
        self.labels_after(enclosing.partitions.len(), enclosing.binds.len())
    }

    /// Whether a partition or a bind of this outer context is a label under
    /// `key`. A record gives its partition and its bind to each field, so a
    /// field finds the labels of its record here too.
    #[cfg(feature = "dynamic")]
    pub(crate) fn has_a_label(&self, key: &str) -> bool {
        self.partitions
            .iter()
            .chain(&self.binds)
            .any(|component| component.label == Some(key))
    }

    /// The frame of the value of each label of this context, under its key,
    /// in the order of [`labels`](Self::labels). A ciphertext writes these
    /// nodes after its output. A query writes them before its term.
    ///
    /// The context of a query has the paths and the partitions of its
    /// declaration, and no bind. So a query has the label of the path and
    /// the label of each partition of the stored value. Each has the same
    /// bytes, in the same order. A query has no label of a bind, such as
    /// `unique_id`.
    ///
    /// # Errors
    ///
    /// `label_kind` when the value of a label has no frame. No public call
    /// reaches this refusal: the compiler refuses a label whose value has no
    /// frame. See [`frame_of`].
    pub(crate) fn label_frames(&self) -> Result<Vec<(&'static str, PassthroughFrame)>, Error> {
        self.labels()
            .into_iter()
            .map(|(key, value)| frame_of(&value).map(|frame| (key, frame)))
            .collect()
    }

    /// The paths and the partitions, in the order of a context.
    fn in_a_term(&self) -> impl Iterator<Item = &Component> {
        self.all_paths().chain(self.partitions.iter().rev())
    }

    /// Every component, in the order of a context.
    fn components(&self) -> impl Iterator<Item = &Component> {
        self.in_a_term().chain(self.binds.iter().rev())
    }

    /// The context of a term, or `None` when it has no component.
    pub(crate) fn term(&self) -> Option<ContextPiece<'static>> {
        tree(self.in_a_term())
    }

    /// The context of a term, after [`check`](Self::check) passes.
    ///
    /// # Errors
    ///
    /// The errors of [`check`](Self::check), then an [`EmptyError`] when
    /// the context has no component.
    pub(crate) fn checked_term(&self) -> Result<ContextPiece<'static>, Error> {
        self.check()?;
        self.term()
            .ok_or_else(|| Error::Other(Box::new(EmptyError)))
    }

    /// The context of a ciphertext, or `None` when it has no component.
    pub(crate) fn ciphertext(&self) -> Option<ContextPiece<'static>> {
        tree(self.components())
    }

    /// Whether the caller gave no value for a `given` component.
    #[cfg(feature = "dynamic")]
    pub(crate) fn lacks_a_given_value(&self) -> bool {
        matches!(self.refusal, Some(Refusal::MissingValue))
    }

    /// Whether the caller gave a partition that no component has taken.
    #[cfg(feature = "dynamic")]
    pub(crate) fn has_a_given_partition_left(&self) -> bool {
        !self.given_partitions.is_empty()
    }

    /// Whether the caller gave a bind that no component has taken.
    #[cfg(feature = "dynamic")]
    pub(crate) fn has_a_given_bind_left(&self) -> bool {
        !self.given_binds.is_empty()
    }

    /// This outer context with no value that the caller expects under `key`,
    /// and with no acceptance of any value there.
    ///
    /// A record compares a partition that it reads from a field with what the
    /// caller expects ([`with_partition_from_a_field`]). A partition that is
    /// not a label then has nothing more to compare. So the fields of a record
    /// in the data do not take the expected value as one that is left over.
    ///
    /// [`with_partition_from_a_field`]: Self::with_partition_from_a_field
    #[cfg(feature = "dynamic")]
    pub(crate) fn without_expected(mut self, key: &str) -> Self {
        self.expected
            .retain(|expected| named::value_of(key, expected).is_none());
        self.accepts_any.retain(|accepted| *accepted != key);
        self
    }

    /// Whether the caller expects the label under `key` to have a value, or
    /// accepts any value there.
    #[cfg(feature = "dynamic")]
    pub(crate) fn expects(&self, key: &str) -> bool {
        self.accepts_any.contains(&key)
            || self
                .expected
                .iter()
                .any(|expected| named::value_of(key, expected).is_some())
    }

    /// Each path, partition, and bind of the ciphertext context, in the
    /// order of the declaration.
    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    pub(crate) fn declared(&self) -> impl Iterator<Item = &ContextPiece<'static>> {
        self.components()
            .filter_map(|component| component.value.as_ref())
    }
}

impl Component {
    /// Each of `components` with the value of its label read from
    /// `labels`, in the same order, and the first refusal among them, or
    /// `None` when none refuses. `wanted` has what the caller expects each
    /// label to be, and the key of each label that the caller must expect.
    fn each_with_its_label_read(
        components: Vec<Self>,
        labels: &impl LabelSource,
        wanted: (&[ContextPiece<'static>], &[&'static str]),
    ) -> (Vec<Self>, Option<Refusal>) {
        let len = components.len();
        components.into_iter().fold(
            (Vec::with_capacity(len), None),
            |(mut read, first), component| {
                let (component, why) = component.with_its_label_read(labels, wanted);
                read.push(component);
                (read, first.or(why))
            },
        )
    }

    /// This component with the value of its label read from `labels`, and
    /// why the label refuses the outer context, or `None` when it does not.
    /// `wanted` has what the caller expects each label to be, and the key
    /// of each label that the caller must expect.
    ///
    /// A component that is not a label is returned as it is. A label that
    /// is read takes the value that was read. It refuses when it differs
    /// from the value in the declaration, or from what the caller expects.
    /// A label that the caller must expect refuses when the caller expects
    /// no value for it. A label that could not be read keeps its value, and
    /// refuses.
    fn with_its_label_read(
        self,
        labels: &impl LabelSource,
        (expected, to_expect): (&[ContextPiece<'static>], &[&'static str]),
    ) -> (Self, Option<Refusal>) {
        match self.label.map(|key| (key, labels.label_value(key))) {
            None => (self, None),
            Some((key, Ok(value))) => {
                let found = named::pair(key, value);
                let mut expected_here = expected
                    .iter()
                    .filter(|expected| named::value_of(key, expected).is_some())
                    .peekable();
                let not_expected = to_expect.contains(&key) && expected_here.peek().is_none();
                let differs = self
                    .value
                    .iter()
                    .chain(expected_here)
                    .any(|wanted| *wanted != found);
                let refusal =
                    (not_expected || differs).then(|| Refusal::LabelDiffers(found.clone()));
                let component = Self {
                    value: Some(found),
                    ..self
                };
                (component, refusal)
            }
            Some((_, Err(reason))) => (self, Some(Refusal::NoLabel(reason))),
        }
    }
}

/// Where decryption reads the labels of a value from.
///
/// The tree route reads them from the stored outputs. The typed route
/// reads them from the types of its output. Both read the same values, and
/// refuse with the same reasons. The typed route refuses one more case: a
/// stored path where the declaration labels no path segment.
pub(crate) trait LabelSource {
    /// The value of the one label under `key`, as a context.
    ///
    /// # Errors
    ///
    /// The reason of the refusal:
    ///
    /// - `no_label_node` when no label is under `key`;
    /// - `repeated_key` when more than one is;
    /// - `not_label` when the stored node under `key` is not a label.
    fn label_value(&self, key: &str) -> Result<ContextPiece<'static>, Reason>;

    /// The stored path, read when the declaration labels no path segment.
    /// `None` when the source reads no path there, or stores none.
    fn unlabelled_path(&self) -> Option<ContextPiece<'static>>;

    /// The label of the path when it is not the list `declared`, or `None`
    /// when it is that list. `declared` is not empty: only a declaration
    /// with a labelled path segment reads the label of the path.
    ///
    /// # Errors
    ///
    /// The reasons of [`label_value`](Self::label_value) for the key
    /// `path`.
    fn path_label_other_than(
        &self,
        declared: &[ContextPiece<'static>],
    ) -> Result<Option<ContextPiece<'static>>, Reason> {
        self.label_value(PATH).map(|found| match &found {
            ContextPiece::List(segments) if segments == declared => None,
            _ => Some(found),
        })
    }
}

/// The stored outputs of the tree route.
impl LabelSource for StoredLabels {
    fn label_value(&self, key: &str) -> Result<ContextPiece<'static>, Reason> {
        self.frame(key)
            .and_then(|frame| value_in(frame).ok_or(Reason::NotLabel))
    }

    /// The tree route reads no path when the declaration labels no path
    /// segment. So a stored label of a path refuses nothing there.
    fn unlabelled_path(&self) -> Option<ContextPiece<'static>> {
        None
    }
}

/// A label of a typed output as decryption reads it: its key, and its
/// value as a context.
pub(crate) type LabelContext = (&'static str, ContextPiece<'static>);

/// The context that a record of a typed output stores once, over its
/// fields: its labelled path segments and its labels.
///
/// Each value inside the record shares one copy through an [`Arc`]. So a
/// value inside does not copy the segments or the labels.
pub(crate) struct StoredRecordContext {
    /// The labelled path segments, outermost first, each as a context.
    path: Vec<ContextPiece<'static>>,
    /// The labels, outermost first.
    labels: Vec<LabelContext>,
}

impl StoredRecordContext {
    /// The labelled path segments `path` and the labels `labels` of a
    /// record, after what `outer` stores, if anything. So the segments and
    /// labels of an outer record come first, as
    /// [`in_record`](OuterContext::in_record) puts the paths of an outer
    /// record first.
    fn inside(outer: Option<&StoredRecordContext>, path: Path, labels: Vec<LabelContext>) -> Self {
        let (outer_path, outer_labels) = outer.map_or((&[][..], &[][..]), |outer| {
            (&outer.path[..], &outer.labels[..])
        });
        let segments = path.into_segments().into_iter().map(segment_context);
        Self {
            path: outer_path.iter().cloned().chain(segments).collect(),
            labels: outer_labels.iter().cloned().chain(labels).collect(),
        }
    }
}

/// A path segment as a context piece, as the tree route stores it.
fn segment_context(segment: PathSegment) -> ContextPiece<'static> {
    ContextPiece::Text(segment.as_str().to_owned().into())
}

/// The labels of one value of a typed output as context pieces, each under
/// its key. The labels of the stored record context come first, outermost
/// first, and then the value's own. The stored path is one of them, under
/// `path`, when it has a segment.
///
/// For the output of the declaration
/// `ciphertext().of::<String>().path(label(segment!("users"))).partition(label(TenantId(42u64)))`,
/// the pieces are `("path", ["users"])` and `("tenant_id", 42)`.
///
/// The tree route reads its labels as context pieces from the stored
/// copies. This struct gives decryption of a typed output the same pieces,
/// so [`with_labels_read`](OuterContext::with_labels_read) makes the same
/// checks on both. A typed output also gives its stored path when the
/// declaration labels no path segment, and that path is refused. Only decryption uses it. A visitor reads the labels of an
/// output as their own types, and the path as an `output::Path`, never as
/// context pieces.
struct OutputLabelContexts<'a> {
    /// The context that a record stores over the value, if any.
    record_context: Option<&'a StoredRecordContext>,
    /// The labelled path segments of the value, outermost first.
    path: Path,
    /// The labels of the value, outermost first.
    labels: Vec<LabelContext>,
}

impl OutputLabelContexts<'_> {
    /// The labelled path segments that a record stores over the value.
    fn record_path(&self) -> &[ContextPiece<'static>] {
        self.record_context.map_or(&[], |stored| &stored.path)
    }

    /// Each label: the labels that a record stores over the value, then
    /// its own.
    fn all_labels(&self) -> impl Iterator<Item = &LabelContext> {
        let stored = self.record_context.map_or(&[][..], |stored| &stored.labels);
        stored.iter().chain(&self.labels)
    }

    /// The label of the path: the list of its segments, as the tree route
    /// stores it. `None` when the path has no segment.
    fn label_of_the_path(&self) -> Option<ContextPiece<'static>> {
        let own = self.path.segments().iter().cloned().map(segment_context);
        let segments: Vec<_> = self.record_path().iter().cloned().chain(own).collect();
        (!segments.is_empty()).then_some(ContextPiece::List(segments))
    }
}

/// A typed output has no node that is not a label. So it never refuses
/// with `not_label`. The path is one of the labels, under `path`, when it
/// has a segment.
impl LabelSource for OutputLabelContexts<'_> {
    fn label_value(&self, key: &str) -> Result<ContextPiece<'static>, Reason> {
        let path = (key == PATH).then(|| self.label_of_the_path()).flatten();
        let mut under_key = path.into_iter().chain(
            self.all_labels()
                .filter(|(name, _)| *name == key)
                .map(|(_, value)| value.clone()),
        );
        match (under_key.next(), under_key.next()) {
            (None, _) => Err(Reason::NoLabelNode),
            (Some(_), Some(_)) => Err(Reason::RepeatedKey),
            (Some(value), None) => Ok(value),
        }
    }

    /// The path that the value stores, with the segments of the stored
    /// record context first. A declaration that labels no path segment refuses it.
    fn unlabelled_path(&self) -> Option<ContextPiece<'static>> {
        self.label_of_the_path()
    }

    /// The segments are compared where they are, with no copy. A copy is
    /// made only to return a label that differs.
    fn path_label_other_than(
        &self,
        declared: &[ContextPiece<'static>],
    ) -> Result<Option<ContextPiece<'static>>, Reason> {
        let record = self.record_path();
        let own = self.path.segments();
        let is_own = |(declared, own): (&ContextPiece<'static>, &PathSegment)| matches!(declared, ContextPiece::Text(text) if text.as_ref() == own.as_str());
        let is_declared = declared.len() == record.len() + own.len()
            && declared[..record.len()] == *record
            && declared[record.len()..].iter().zip(own).all(is_own)
            && !self.all_labels().any(|(name, _)| *name == PATH);
        match is_declared {
            true => Ok(None),
            false => self.label_value(PATH).map(Some),
        }
    }
}

/// The components as one context: the first one, and each later one
/// nested after it. Three components give `((a, b), c)`. A component with
/// no value is left out.
fn tree<'c>(components: impl Iterator<Item = &'c Component>) -> Option<ContextPiece<'static>> {
    components
        .filter_map(|component| component.value.clone())
        .reduce(|context, component| ContextPiece::List(vec![context, component]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::frame_of;
    use crate::tests::{pair, text, with_paths};
    use crate::CipherText;

    #[cfg(feature = "dynamic")]
    #[test]
    fn without_an_expected_value_keeps_the_others() {
        let row = || pair(text("unique_id"), text("record-7"));
        let outer = OuterContext::empty()
            .expecting(tenant("acme"))
            .expecting(row())
            .expecting(tenant("other"))
            .without_expected("tenant_id");

        assert!(!outer.expects("tenant_id"), "no tenant should be left");
        assert!(outer.expects("unique_id"), "the unique ID should stay");
    }

    /// The values `values`, as the caller gives them: in the order of the
    /// declaration.
    fn given<const N: usize>(values: [&'static str; N]) -> GivenComponents {
        GivenComponents {
            pieces: values.into_iter().map(text).collect(),
        }
    }

    /// The partition `(tenant_id, value)`, as it is in a context.
    fn tenant(value: &'static str) -> ContextPiece<'static> {
        pair(text("tenant_id"), text(value))
    }

    /// The bind `(unique_id, value)`, as it is in a context.
    fn unique(value: &'static str) -> ContextPiece<'static> {
        pair(text("unique_id"), text(value))
    }

    /// The stored labels of a ciphertext: a label node for each of `labels`.
    fn stored_labels<const N: usize>(labels: [(&str, ContextPiece<'static>); N]) -> StoredLabels {
        let nodes = labels.into_iter().map(|(key, value)| {
            let frame = frame_of(&value).expect("the value should have a frame");
            (key.to_owned(), CipherText::Label(frame))
        });
        StoredLabels::from(nodes.collect::<Vec<_>>())
    }

    /// Whether `outer` is refused with a label that differs.
    fn differs_from_its_label(outer: &OuterContext) -> bool {
        matches!(outer.check(), Err(Error::ContextMismatch { .. }))
    }

    /// Whether `outer` is refused with the internal error.
    fn is_internal(outer: &OuterContext) -> bool {
        match outer.check() {
            Err(Error::Other(error)) => matches!(
                error.downcast_ref::<refusal::Error>(),
                Some(refusal::Error::Internal)
            ),
            _ => false,
        }
    }

    mod given_no_component {
        use super::*;

        #[test]
        fn has_no_ciphertext_context() {
            assert_eq!(
                OuterContext::empty().ciphertext(),
                None,
                "a context with no component should not be a context"
            );
        }
    }

    mod given_paths {
        use super::*;

        #[test]
        fn is_one_path() {
            assert_eq!(
                with_paths(["users"]).ciphertext(),
                Some(text("users")),
                "one path should be the whole context"
            );
        }

        #[test]
        fn is_the_first_path_then_the_second() {
            assert_eq!(
                with_paths(["users", "email"]).ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[test]
        fn nests_each_later_path_after_the_earlier_ones() {
            assert_eq!(
                with_paths(["a", "b", "c"]).ciphertext(),
                Some(pair(pair(text("a"), text("b")), text("c"))),
                "three paths should give `((a, b), c)`"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_the_components_of_a_record_and_of_a_field {
        use super::*;

        /// The context that a record with a labelled tenant gives a field.
        fn of_the_record() -> OuterContext {
            OuterContext::empty().preceded_by_partition(
                Some(pair(text("tenant_id"), ContextPiece::U64(42))),
                Some("tenant_id"),
            )
        }

        /// [`of_the_record`], with the labelled bind of a field.
        fn of_the_field() -> OuterContext {
            of_the_record().preceded_by_bind(
                Some(pair(text("unique_id"), ContextPiece::U64(9))),
                Some("unique_id"),
            )
        }

        #[test]
        fn separates_the_labels_of_the_field_from_those_of_the_record() {
            let labels = |enclosing: OuterContext| {
                of_the_field().labels_inside(&enclosing).collect::<Vec<_>>()
            };
            let tenant = ("tenant_id", ContextPiece::U64(42));
            let row = || ("unique_id", ContextPiece::U64(9));

            assert_eq!(
                labels(OuterContext::empty()),
                [tenant, row()],
                "the partition should be before the bind"
            );
            assert_eq!(labels(of_the_record()), [row()], "the field states it");
            assert_eq!(labels(of_the_field()), [], "nothing more is stated");
        }

        #[test]
        fn has_a_label_with_a_value_or_without_one() {
            let not_read = OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(None, Some("unique_id"));

            assert!(of_the_field().has_a_label("tenant_id"), "of the record");
            assert!(not_read.has_a_label("unique_id"), "before it is read");
            assert!(!not_read.has_a_label("tenant_id"), "it has no tenant");
        }
    }

    mod given_a_partition_and_a_bind {
        use super::*;

        /// The adapters run in this order: the bind, the partition, the
        /// path.
        fn scenario() -> OuterContext {
            OuterContext::empty()
                .preceded_by_bind(Some(unique("7")), None)
                .preceded_by_partition(Some(tenant("acme")), None)
                .preceded_by_path(text("users"))
        }

        #[test]
        fn puts_the_path_then_the_partition_then_the_bind_in_the_ciphertext_context() {
            assert_eq!(
                scenario().ciphertext(),
                Some(pair(pair(text("users"), tenant("acme")), unique("7"))),
                "the context should be `((users, tenant), unique)`"
            );
        }

        #[test]
        fn leaves_the_bind_out_of_the_term_context() {
            assert_eq!(
                scenario().term(),
                Some(pair(text("users"), tenant("acme"))),
                "a term should not be under a bind"
            );
        }

        #[test]
        fn puts_a_path_first_whatever_the_order_of_the_calls() {
            // The path is added first here. It is still first in the
            // context.
            let outer = OuterContext::empty()
                .preceded_by_path(text("users"))
                .preceded_by_bind(Some(unique("7")), None)
                .preceded_by_partition(Some(tenant("acme")), None);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(pair(text("users"), tenant("acme")), unique("7"))),
                "the kinds should go in one order: paths, partitions, binds"
            );
        }

        #[test]
        fn keeps_two_binds_in_the_order_of_the_declaration() {
            // The adapter of the bind that was declared last runs first.
            let outer = OuterContext::empty()
                .preceded_by_bind(Some(unique("second")), None)
                .preceded_by_bind(Some(unique("first")), None);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(unique("first"), unique("second"))),
                "the bind that was declared first should be first"
            );
        }

        #[test]
        fn leaves_the_term_context_with_no_component_for_a_bind_alone() {
            let outer = OuterContext::empty().preceded_by_bind(Some(unique("7")), None);

            assert_eq!(
                outer.term(),
                None,
                "a bind should add no component to the term context"
            );
        }
    }

    mod given_values_from_the_caller {
        use super::*;

        #[test]
        fn hands_the_last_one_to_the_adapter_that_runs_first() {
            // The adapter of the partition that was declared last runs
            // first.
            let outer = OuterContext::empty()
                .with_given_partitions(given(["eu", "tenant"]))
                .preceded_by_partition(None, None)
                .preceded_by_partition(None, None);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("eu"), text("tenant"))),
                "each adapter should take the value of its own partition"
            );
            assert!(outer.check().is_ok(), "nothing should be refused");
        }

        #[test]
        fn keeps_the_binds_apart() {
            let outer = OuterContext::empty()
                .with_given_partitions(given(["tenant"]))
                .with_given_binds(given(["record"]))
                .preceded_by_bind(None, None)
                .preceded_by_partition(None, None);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("tenant"), text("record"))),
                "a bind should not take the value of a partition"
            );
        }

        #[test]
        fn takes_no_value_for_a_component_that_the_declaration_has() {
            let outer = OuterContext::empty()
                .with_given_partitions(given(["tenant"]))
                .preceded_by_partition(Some(tenant("acme")), None)
                .preceded_by_partition(None, None);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("tenant"), tenant("acme"))),
                "a declared value should not use up a value from the caller"
            );
        }

        #[test]
        fn is_an_internal_error_when_a_value_is_missing() {
            let outer = OuterContext::empty().preceded_by_partition(None, None);

            assert!(
                is_internal(&outer),
                "a missing value should be the internal error"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_value_that_no_component_took {
        use super::*;

        #[test]
        fn says_which_kind_is_left() {
            let outer = OuterContext::empty()
                .with_given_partitions(given(["tenant"]))
                .with_given_binds(given(["record"]));
            assert!(
                outer.has_a_given_partition_left() && outer.has_a_given_bind_left(),
                "no component took a value"
            );

            let outer = outer.preceded_by_bind(None, None);
            assert!(
                outer.has_a_given_partition_left() && !outer.has_a_given_bind_left(),
                "the bind should be taken, and the partition left"
            );

            let outer = outer.preceded_by_partition(None, None);
            assert!(
                !outer.has_a_given_partition_left(),
                "the partition should be taken"
            );
        }
    }

    #[cfg(feature = "dynamic")]
    mod given_a_label_that_the_caller_expects {
        use super::*;

        #[test]
        fn is_expected_under_its_own_key_alone() {
            let outer = OuterContext::empty().expecting(tenant("acme"));

            assert!(outer.expects("tenant_id"), "the tenant should be expected");
            assert!(
                !outer.expects("unique_id"),
                "the unique ID should not be expected"
            );
        }
    }

    mod given_a_caller_that_accepts_any_value {
        use super::*;

        /// A decryption that accepts any tenant.
        fn any_tenant() -> OuterContext {
            OuterContext::empty()
                .at_decryption()
                .accepting_any("tenant_id")
        }

        #[test]
        fn takes_each_tenant_that_a_record_reads_from_a_field() {
            for label in [None, Some("tenant_id")] {
                for id in ["acme", "other"] {
                    let outer = any_tenant().with_partition_from_a_field(tenant(id), label);

                    assert!(
                        outer.check_refusal().is_ok(),
                        "the tenant {id} should be accepted (label: {label:?})"
                    );
                }
            }
        }

        #[test]
        fn compares_a_tenant_that_the_caller_states_too() {
            let outer = any_tenant()
                .expecting(tenant("acme"))
                .with_partition_from_a_field(tenant("other"), None);

            assert!(
                differs_from_its_label(&outer),
                "the stated tenant should be compared with the field"
            );
        }

        #[test]
        fn refuses_a_tenant_when_it_accepts_any_unique_id_only() {
            let outer = OuterContext::empty()
                .at_decryption()
                .accepting_any("unique_id")
                .with_partition_from_a_field(tenant("acme"), None);

            assert!(
                differs_from_its_label(&outer),
                "the acceptance of a unique ID should not accept a tenant"
            );
        }

        #[test]
        fn compares_a_label_with_the_field_of_its_record() {
            let read = |stored: &'static str| {
                any_tenant()
                    .with_partition_from_a_field(tenant("acme"), Some("tenant_id"))
                    .preceded_by_partition(None, Some("tenant_id"))
                    .with_labels_read(stored_labels([("tenant_id", text(stored))]))
            };

            assert!(
                read("acme").check().is_ok(),
                "a label that is the field should be accepted"
            );
            assert!(
                differs_from_its_label(&read("other")),
                "a label that differs from the field should be refused"
            );
        }

        #[test]
        fn compares_a_label_with_the_value_in_the_declaration() {
            let outer = any_tenant()
                .preceded_by_partition(Some(tenant("acme")), Some("tenant_id"))
                .with_labels_read(stored_labels([("tenant_id", text("other"))]));

            assert!(
                differs_from_its_label(&outer),
                "the value in the declaration should be compared with the label"
            );
        }

        #[test]
        fn puts_the_label_that_was_read_in_the_context() {
            let outer = any_tenant()
                .with_a_label_to_expect("tenant_id")
                .preceded_by_partition(None, Some("tenant_id"))
                .with_labels_read(stored_labels([("tenant_id", text("other"))]));

            assert!(
                outer.check().is_ok(),
                "a label that the caller must expect should be accepted"
            );
            assert_eq!(
                outer.ciphertext(),
                Some(tenant("other")),
                "the context should have the stored tenant"
            );
        }

        #[test]
        fn refuses_another_label_that_the_caller_must_expect() {
            let outer = any_tenant()
                .with_a_label_to_expect("unique_id")
                .preceded_by_bind(None, Some("unique_id"))
                .with_labels_read(stored_labels([("unique_id", text("7"))]));

            assert!(
                differs_from_its_label(&outer),
                "the acceptance of a tenant should not accept a unique ID"
            );
        }

        #[cfg(feature = "dynamic")]
        #[test]
        fn expects_the_key_until_it_is_taken_out() {
            let outer = any_tenant();

            assert!(outer.expects("tenant_id"), "any tenant is expected");
            assert!(!outer.expects("unique_id"), "no unique ID is expected");
            assert!(
                !outer.without_expected("tenant_id").expects("tenant_id"),
                "no tenant should be left"
            );
        }
    }

    mod given_the_paths_of_a_record {
        use super::*;

        #[test]
        fn puts_them_before_the_paths_of_the_field() {
            // The record has the path `users`. The field has `email`.
            let field = with_paths(["email"]).in_record(with_paths(["users"]));

            assert_eq!(
                field.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[test]
        fn puts_them_before_a_path_that_the_field_adds_later() {
            let field = OuterContext::empty()
                .in_record(with_paths(["users"]))
                .preceded_by_path(text("email"));

            assert_eq!(
                field.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the paths of the record should be first, whenever the field adds its own"
            );
        }

        #[test]
        fn keeps_two_paths_of_one_record_in_the_order_of_the_calls() {
            let field = with_paths(["email"]).in_record(with_paths(["org", "users"]));

            assert_eq!(
                field.ciphertext(),
                Some(pair(pair(text("org"), text("users")), text("email"))),
                "the context should be `((org, users), email)`"
            );
        }

        #[test]
        fn puts_the_record_outside_first() {
            // The record `teams` has a field that is the record `users`.
            let field = with_paths(["email"])
                .in_record(with_paths(["teams"]))
                .in_record(with_paths(["users"]));

            assert_eq!(
                field.ciphertext(),
                Some(pair(pair(text("teams"), text("users")), text("email"))),
                "the context should be `((teams, users), email)`"
            );
        }

        #[test]
        fn puts_the_partition_of_the_record_after_the_path_of_the_field() {
            // The record gives its partition, then its paths. The field
            // adds its own path last.
            let field = OuterContext::empty()
                .preceded_by_partition(Some(tenant("acme")), None)
                .in_record(with_paths(["users"]))
                .preceded_by_path(text("email"));

            assert_eq!(
                field.ciphertext(),
                Some(pair(pair(text("users"), text("email")), tenant("acme"))),
                "the context should be `((users, email), tenant)`"
            );
        }

        #[test]
        fn labels_the_whole_path_when_the_record_and_the_field_are_labels() {
            let users = with_paths(["users"]).with_its_last_path_labelled();
            let field = with_paths(["email"])
                .with_its_last_path_labelled()
                .in_record(users);

            assert_eq!(
                field.labels(),
                [(PATH, ContextPiece::List(vec![text("users"), text("email")]))],
                "the label should be the whole path: the record, then the field"
            );
        }

        #[test]
        fn keeps_the_refusal_of_the_record() {
            // A partition with no value is refused. A record hands its
            // field only its paths, but its refusal still goes with them.
            let users = with_paths(["users"]).preceded_by_partition(None, None);

            let field = with_paths(["email"]).in_record(users);

            assert!(
                is_internal(&field),
                "a record that is refused should refuse its fields"
            );
        }
    }

    mod given_the_context_of_a_term {
        use super::*;

        #[test]
        fn lists_the_paths_of_the_record_and_the_field_in_order_then_the_partition() {
            // A field with the paths `profile` and `email`, of a record
            // with the paths `org` and `users`, and a partition.
            let outer = OuterContext::empty()
                .preceded_by_partition(Some(tenant("acme")), None)
                .in_record(with_paths(["org", "users"]))
                .preceded_by_path(text("email"))
                .preceded_by_path(text("profile"));

            assert_eq!(
                outer.term(),
                Some(pair(
                    pair(
                        pair(pair(text("org"), text("users")), text("profile")),
                        text("email")
                    ),
                    tenant("acme")
                )),
                "the context of the term should be the paths in order, then the partition"
            );
        }

        #[test]
        fn takes_a_segment_that_a_label_refuses() {
            // `2fa` starts with a digit. The rule of a `Label` refuses it,
            // and a path takes it.
            let outer = with_paths(["users", "2fa"]);

            assert_eq!(
                outer.term(),
                Some(pair(text("users"), text("2fa"))),
                "the context of the term should have the segment as it is"
            );
        }
    }

    mod given_labels_to_write {
        use super::*;

        #[test]
        fn writes_no_label_for_a_component_that_is_not_one() {
            let outer = with_paths(["users"])
                .preceded_by_partition(Some(tenant("acme")), None)
                .preceded_by_bind(Some(unique("7")), None);

            assert!(
                outer.labels().is_empty(),
                "a component that is not a label should not be written"
            );
        }

        #[test]
        fn writes_the_path_then_the_partition_then_the_bind() {
            let outer = OuterContext::empty()
                .preceded_by_bind(Some(unique("7")), Some("unique_id"))
                .preceded_by_partition(Some(tenant("acme")), Some("tenant_id"))
                .preceded_by_path(text("users"))
                .with_its_last_path_labelled();

            assert_eq!(
                outer.labels(),
                [
                    (PATH, ContextPiece::List(vec![text("users")])),
                    ("tenant_id", text("acme")),
                    ("unique_id", text("7")),
                ],
                "each label should be its value, under its key"
            );
        }
    }

    mod given_labels_to_read {
        use super::*;

        /// A declaration with the path `users` and a labelled bind, at
        /// decryption. `declared` is the bind when the declaration has
        /// its value.
        fn labelled_bind(declared: Option<ContextPiece<'static>>) -> OuterContext {
            OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(declared, Some("unique_id"))
                .preceded_by_path(text("users"))
        }

        #[test]
        fn takes_the_value_of_a_label_with_no_value_in_the_declaration() {
            let labels = stored_labels([("unique_id", text("7"))]);

            let outer = labelled_bind(None).with_labels_read(labels);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), unique("7"))),
                "the bind should be the label that was read"
            );
            assert!(outer.check().is_ok(), "nothing should be refused");
        }

        #[test]
        fn has_no_value_for_the_label_before_it_is_read() {
            assert!(
                is_internal(&labelled_bind(None)),
                "a label that was not read should not pass the check"
            );
        }

        #[test]
        fn takes_a_value_from_the_caller_when_it_is_not_at_decryption() {
            // At encryption the caller gives the value of a label.
            let outer = OuterContext::empty()
                .with_given_binds(given(["7"]))
                .preceded_by_bind(None, Some("unique_id"));

            assert_eq!(
                outer.ciphertext(),
                Some(text("7")),
                "the value should be the one from the caller"
            );
        }

        #[test]
        fn passes_a_label_that_is_the_declared_value() {
            let labels = stored_labels([("unique_id", text("7"))]);

            let outer = labelled_bind(Some(unique("7"))).with_labels_read(labels);

            assert!(outer.check().is_ok(), "an equal label should pass");
        }

        #[test]
        fn refuses_a_label_that_differs_from_the_declared_value() {
            let labels = stored_labels([("unique_id", text("8"))]);

            let outer = labelled_bind(Some(unique("7"))).with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label that differs from the declaration should be refused"
            );
        }

        #[test]
        fn refuses_a_label_that_differs_from_what_the_caller_expects() {
            let labels = stored_labels([("unique_id", text("8"))]);

            let outer = labelled_bind(None)
                .expecting(unique("7"))
                .with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label that differs from the expectation should be refused"
            );
        }

        #[test]
        fn passes_an_expectation_of_another_kind() {
            // The caller expects a tenant. The declaration has no
            // labelled partition, so nothing is compared with it.
            let labels = stored_labels([("unique_id", text("7"))]);

            let outer = labelled_bind(None)
                .expecting(tenant("acme"))
                .with_labels_read(labels);

            assert!(
                outer.check().is_ok(),
                "an expectation should apply to its own kind only"
            );
        }

        #[test]
        fn refuses_outputs_with_no_node_for_the_label() {
            let labels = stored_labels([]);

            let outer = labelled_bind(None).with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NoLabelNode)),
                "expected `no_label_node`, got: {refused:?}"
            );
        }

        #[test]
        fn reads_a_labelled_partition() {
            let labels = stored_labels([("tenant_id", text("acme"))]);

            let outer = OuterContext::empty()
                .at_decryption()
                .preceded_by_partition(None, Some("tenant_id"))
                .preceded_by_path(text("users"))
                .with_labels_read(labels);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), tenant("acme"))),
                "the partition should be the label that was read"
            );
        }

        #[test]
        fn keeps_the_refusal_of_a_bind_before_the_refusal_of_the_path() {
            // The bind's label differs, and the label of the path is
            // missing. The bind is read first, so its refusal is kept.
            let outer = OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(Some(unique("7")), Some("unique_id"))
                .preceded_by_path(text("users"))
                .with_its_last_path_labelled();
            let labels = stored_labels([("unique_id", text("8"))]);

            let outer = outer.with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the label of the bind should be refused first, got: {refused:?}"
            );
        }

        /// A declaration at decryption with a bind, a partition, and a
        /// path, each a label, after its labels are read. Each label
        /// refuses in a way of its own:
        ///
        /// - the bind differs from its declared value `7`, unless
        ///   `stored_bind` is `7`;
        /// - the partition has no label node;
        /// - the label of the path is not a list.
        fn three_refused_labels(stored_bind: &'static str) -> OuterContext {
            let outer = OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(Some(unique("7")), Some("unique_id"))
                .preceded_by_partition(None, Some("tenant_id"))
                .preceded_by_path(text("users"))
                .with_its_last_path_labelled();
            let labels = stored_labels([("unique_id", text(stored_bind)), (PATH, text("users"))]);
            outer.with_labels_read(labels)
        }

        #[test]
        fn keeps_the_refusal_of_the_bind_before_the_partition_and_the_path() {
            let refused = three_refused_labels("8").check();

            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the label of the bind should be refused first, got: {refused:?}"
            );
        }

        #[test]
        fn keeps_the_refusal_of_the_partition_before_the_path() {
            // The bind is the declared value, so it refuses nothing.
            let refused = three_refused_labels("7").check();

            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NoLabelNode)),
                "the label of the partition should be refused before the path, got: {refused:?}"
            );
        }

        #[test]
        fn keeps_the_refusal_of_the_first_bind_that_is_read() {
            // The label of the first bind differs. The label of the
            // second is missing. The first refusal is kept.
            let outer = OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(Some(unique("7")), Some("unique_id"))
                .preceded_by_bind(None, Some("account_id"))
                .preceded_by_path(text("users"));
            let labels = stored_labels([("unique_id", text("8"))]);

            let outer = outer.with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the label of the first bind should be refused first, got: {refused:?}"
            );
        }

        #[test]
        fn keeps_a_refusal_from_before_the_labels_were_read() {
            // The record has a partition with no value, so the field is
            // refused before its labels are read. Its label is missing
            // too. The refusal from before is kept.
            let users = with_paths(["users"]).preceded_by_partition(None, None);
            let field = OuterContext::empty()
                .at_decryption()
                .preceded_by_bind(None, Some("unique_id"))
                .preceded_by_path(text("email"))
                .in_record(users);

            let outer = field.with_labels_read(stored_labels([]));

            assert!(
                is_internal(&outer),
                "the refusal for the missing value should be kept, got: {:?}",
                outer.check()
            );
        }

        #[test]
        fn reads_no_label_for_a_declaration_with_none() {
            let labels = stored_labels([]);

            let outer = with_paths(["users"])
                .at_decryption()
                .with_labels_read(labels);

            assert!(
                outer.check().is_ok(),
                "a declaration with no label should need none in the outputs"
            );
        }

        #[test]
        fn reads_no_label_of_a_path_that_the_declaration_does_not_label() {
            // The tree route does not read a stored path when the
            // declaration labels no segment.
            let labels = stored_labels([(PATH, ContextPiece::List(vec![text("users")]))]);

            let outer = with_paths(["users"])
                .at_decryption()
                .with_labels_read(labels);

            assert!(
                outer.check().is_ok(),
                "the tree route should not compare a stored path that the declaration does not label"
            );
        }
    }

    mod given_the_label_of_a_path_to_read {
        use super::*;

        /// A declaration with the labelled path `(users, email)`, at
        /// decryption.
        fn labelled_path() -> OuterContext {
            OuterContext::empty()
                .at_decryption()
                .preceded_by_path(text("email"))
                .with_its_last_path_labelled()
                .preceded_by_path(text("users"))
                .with_its_last_path_labelled()
        }

        #[test]
        fn passes_a_label_that_is_the_declared_path() {
            let label = ContextPiece::List(vec![text("users"), text("email")]);
            let labels = stored_labels([(PATH, label)]);

            let outer = labelled_path().with_labels_read(labels);

            assert!(outer.check().is_ok(), "an equal path should pass");
        }

        #[test]
        fn refuses_a_label_with_another_segment() {
            let label = ContextPiece::List(vec![text("teams"), text("email")]);
            let labels = stored_labels([(PATH, label)]);

            let outer = labelled_path().with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label of another path should be refused"
            );
        }

        #[test]
        fn refuses_a_label_with_more_segments() {
            let label = ContextPiece::List(vec![text("org"), text("users"), text("email")]);
            let labels = stored_labels([(PATH, label)]);

            let outer = labelled_path().with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label with one more segment should be refused"
            );
        }

        #[test]
        fn refuses_a_label_that_is_not_a_list() {
            let labels = stored_labels([(PATH, text("users"))]);

            let outer = labelled_path().with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NotLabel)),
                "expected `not_label`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_outputs_with_no_label_of_the_path() {
            let labels = stored_labels([]);

            let outer = labelled_path().with_labels_read(labels);

            assert!(
                outer.check().is_err(),
                "a labelled path with no label in the outputs should be refused"
            );
        }

        #[test]
        fn reads_the_path_of_a_record_and_of_its_field_as_one_label() {
            let users = with_paths(["users"]).with_its_last_path_labelled();
            let field = OuterContext::empty()
                .at_decryption()
                .preceded_by_path(text("email"))
                .with_its_last_path_labelled()
                .in_record(users);
            let label = ContextPiece::List(vec![text("users"), text("email")]);
            let labels = stored_labels([(PATH, label)]);

            let outer = field.with_labels_read(labels);

            assert!(
                outer.check().is_ok(),
                "the label should be the path of the record, then of the field"
            );
        }
    }

    mod given_typed_labels_stored_around_a_value {
        use super::*;

        /// The key of the label of a tenant.
        const TENANT_ID: &str = "tenant_id";

        /// The stored path with `segments`, outermost first.
        fn stored_path<const N: usize>(segments: [&'static str; N]) -> Path {
            Path::from_texts(segments).expect("each test segment should follow the rule")
        }

        /// A field with the labelled path `(users, email)`, in a record
        /// with the labelled partition `tenant_id`, at decryption.
        fn field_of_a_record() -> OuterContext {
            let users = with_paths(["users"]).with_its_last_path_labelled();
            OuterContext::empty()
                .at_decryption()
                .preceded_by_path(text("email"))
                .with_its_last_path_labelled()
                .preceded_by_partition(None, Some(TENANT_ID))
                .in_record(users)
        }

        /// The context that a record stores over its field: the segment
        /// `users`, and the tenant `tenant`.
        fn stored_record_context(outer: OuterContext, tenant: &'static str) -> OuterContext {
            outer.inside_stored(stored_path(["users"]), vec![(TENANT_ID, tenant_of(tenant))])
        }

        /// The value of the label `tenant_id`, as a typed output has it.
        fn tenant_of(value: &'static str) -> ContextPiece<'static> {
            text(value)
        }

        #[test]
        fn passes_the_labels_stored_around_and_the_own_path() {
            let outer = stored_record_context(field_of_a_record(), "42")
                .with_typed_labels_read(stored_path(["email"]), Vec::new());

            assert!(outer.check().is_ok(), "the stored labels should pass");
        }

        #[test]
        fn refuses_another_segment_stored_around() {
            let outer = field_of_a_record()
                .inside_stored(stored_path(["teams"]), vec![(TENANT_ID, tenant_of("42"))])
                .with_typed_labels_read(stored_path(["email"]), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a path with another segment around the field should be refused"
            );
        }

        #[test]
        fn refuses_another_own_segment() {
            let outer = stored_record_context(field_of_a_record(), "42")
                .with_typed_labels_read(stored_path(["name"]), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a path with another segment of the field should be refused"
            );
        }

        #[test]
        fn reads_the_segments_wherever_each_is_stored() {
            let outer = field_of_a_record()
                .inside_stored(Path::default(), vec![(TENANT_ID, tenant_of("42"))])
                .with_typed_labels_read(stored_path(["users", "email"]), Vec::new());

            assert!(
                outer.check().is_ok(),
                "the label of the path is the list of every segment, wherever each is stored"
            );
        }

        #[test]
        fn refuses_one_more_segment() {
            let outer = stored_record_context(field_of_a_record(), "42")
                .with_typed_labels_read(stored_path(["email", "work"]), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a path with one more segment should be refused"
            );
        }

        #[test]
        fn refuses_one_segment_fewer() {
            let outer = stored_record_context(field_of_a_record(), "42")
                .with_typed_labels_read(Path::default(), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a path with one segment fewer should be refused"
            );
        }

        #[test]
        fn refuses_a_label_named_path_beside_the_segments() {
            let path = ContextPiece::List(vec![text("users"), text("email")]);
            let outer = stored_record_context(field_of_a_record(), "42")
                .with_typed_labels_read(stored_path(["email"]), vec![(PATH, path)]);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::RepeatedKey)),
                "expected `repeated_key`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_another_tenant_stored_around() {
            let outer = stored_record_context(field_of_a_record(), "7")
                .expecting(tenant("42"))
                .with_typed_labels_read(stored_path(["email"]), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a tenant other than the expected one should be refused"
            );
        }

        /// A field with the path `(users, email)`, in a record, with no
        /// segment a label, at decryption.
        fn unlabelled_field_of_a_record() -> OuterContext {
            OuterContext::empty()
                .at_decryption()
                .preceded_by_path(text("email"))
                .in_record(with_paths(["users"]))
        }

        #[test]
        fn passes_no_stored_path_for_a_declaration_that_labels_none() {
            let outer = unlabelled_field_of_a_record()
                .inside_stored(Path::default(), Vec::new())
                .with_typed_labels_read(Path::default(), Vec::new());

            assert!(
                outer.check().is_ok(),
                "an output with no stored path should pass a declaration that labels none"
            );
        }

        #[test]
        fn refuses_an_own_path_that_the_declaration_does_not_label() {
            let outer = unlabelled_field_of_a_record()
                .inside_stored(Path::default(), Vec::new())
                .with_typed_labels_read(stored_path(["users", "email"]), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a stored path that the declaration does not label should be refused"
            );
        }

        #[test]
        fn refuses_a_path_stored_around_that_the_declaration_does_not_label() {
            let outer = unlabelled_field_of_a_record()
                .inside_stored(stored_path(["users"]), Vec::new())
                .with_typed_labels_read(Path::default(), Vec::new());

            assert!(
                differs_from_its_label(&outer),
                "a path stored around the field that the declaration does not label should be refused"
            );
        }

        #[test]
        fn refuses_a_path_stored_around_a_record_that_labels_none_before_its_fields() {
            let record = OuterContext::empty()
                .at_decryption()
                .in_record(with_paths(["users"]))
                .inside_stored(stored_path(["users"]), Vec::new())
                .with_stored_labels_read();

            assert!(
                differs_from_its_label(&record),
                "a record should refuse a stored path that it does not label, before any field"
            );
        }

        #[test]
        fn shares_what_is_stored_around_with_each_clone() {
            let outer = stored_record_context(field_of_a_record(), "42");

            let clone = outer.clone();

            let (Some(first), Some(second)) =
                (&outer.stored_record_context, &clone.stored_record_context)
            else {
                panic!("both should have the context that the record stores");
            };
            assert!(
                Arc::ptr_eq(first, second),
                "a clone should share the stored labels, with no copy"
            );
        }

        #[test]
        fn puts_what_an_outer_record_stores_first() {
            let outer = field_of_a_record()
                .inside_stored(stored_path(["users"]), Vec::new())
                .inside_stored(Path::default(), vec![(TENANT_ID, tenant_of("42"))])
                .with_typed_labels_read(stored_path(["email"]), Vec::new());

            assert!(
                outer.check().is_ok(),
                "the segments and labels of each record should be read, outermost first"
            );
        }
    }
}
