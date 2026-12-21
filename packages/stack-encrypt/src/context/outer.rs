//! The context that a declaration says: [`OuterContext`].

use crate::context::path::PATH;
use crate::context::{
    frame_of, named, value_in, GivenComponents, GivenPath, PathSegment, SegmentError,
};
use crate::encrypt::outputs::StoredLabels;
use crate::error::refusal::{self, Reason};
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
    /// The text of the given path segments that the caller gave, in the
    /// same order. [`with_given_path`](Self::with_given_path) checked each
    /// when the call took it.
    given_path: Vec<String>,
    /// At decryption, each partition and bind that the caller expects a
    /// label to be, as it is in a context.
    expected: Vec<ContextPiece<'static>>,
    /// At decryption, the path that the caller expects the label of the
    /// path to be: each segment, as it is in a context.
    expected_path: Option<Vec<ContextPiece<'static>>>,
    /// Whether the fold is for decryption. A label with no value in the
    /// declaration is then read from the encrypted value.
    decrypting: bool,
    /// Why no ciphertext may be sealed or opened under this outer context,
    /// if one may not.
    refusal: Option<Refusal>,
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
    /// from what the caller expects. It has the label that was read.
    LabelDiffers(ContextPiece<'static>),
    /// A path segment that the caller gave breaks the rule of a segment.
    /// `index` is its position in what the caller gave.
    Segment { index: usize, why: SegmentError },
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
            given_path: Vec::new(),
            expected: Vec::new(),
            expected_path: None,
            decrypting: false,
            refusal: None,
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

    /// This outer context with the text of the given path segments that the
    /// caller gave. It is refused when a segment breaks the rule of a
    /// segment. The refusal names the first such segment.
    pub(crate) fn with_given_path(self, given: GivenPath) -> Self {
        let refusal = given.first_refusal();
        let outer = Self {
            given_path: given.segments,
            ..self
        };
        refusal.into_iter().fold(outer, Self::refused)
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
    /// - [`Error::PathSegment`] when a path segment that the caller gave
    ///   breaks the rule of a segment;
    /// - an internal error when a component has no value.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match &self.refusal {
            None if self.lacks_a_value() => Err(refusal::Error::Internal.into()),
            None => Ok(()),
            Some(Refusal::MissingValue) => Err(refusal::Error::Internal.into()),
            Some(Refusal::NoLabel(reason)) => Err(refusal::Error::bad_record(*reason).into()),
            Some(Refusal::LabelDiffers(label)) => Err(Error::context_mismatch(label)),
            Some(Refusal::Segment { index, why }) => Err(Error::PathSegment {
                index: *index,
                why: *why,
            }),
        }
    }

    /// Whether the path that the caller gave, or expects, can be in a
    /// context. Only those values can refuse an outer context before the
    /// fold.
    ///
    /// A call checks this before the fold. A fold that reaches no
    /// ciphertext calls no [`check`](Self::check), such as the fold of an
    /// empty sequence.
    ///
    /// # Errors
    ///
    /// [`Error::PathSegment`] for the first segment that breaks the rule of
    /// a segment.
    pub(crate) fn check_caller_paths(&self) -> Result<(), Error> {
        match &self.refusal {
            Some(Refusal::Segment { index, why }) => Err(Error::PathSegment {
                index: *index,
                why: *why,
            }),
            _ => Ok(()),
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

    /// This outer context with a path segment that the caller gives before
    /// every path that it has. The segment is a label.
    ///
    /// The segment takes the text that the caller gave last, as a
    /// partition does. [`with_given_path`](Self::with_given_path) has
    /// checked that text. The outer context is refused when the caller
    /// gave none. At decryption, it takes none: the ciphertext reads the
    /// label of the path.
    pub(crate) fn preceded_by_a_given_path(mut self) -> Self {
        let (value, mut outer) = if self.decrypting {
            (None, self)
        } else {
            let given = self
                .given_path
                .pop()
                .map(|text| ContextPiece::Text(text.into()));
            let (value, outer) = self.given_value(given);
            (Some(value), outer)
        };
        outer.paths.push(Component {
            value,
            label: Some(PATH),
        });
        outer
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

    /// This outer context with `path`: what the caller expects the label
    /// of the path to be. The outer context is refused when a segment of
    /// `path` breaks the rule of a segment: no stored path has it.
    pub(crate) fn expecting_path(self, path: GivenPath) -> Self {
        let refusal = path.first_refusal();
        let segments = path
            .segments
            .into_iter()
            .map(|text| ContextPiece::Text(text.into()))
            .collect();
        let outer = Self {
            expected_path: Some(segments),
            ..self
        };
        refusal.into_iter().fold(outer, Self::refused)
    }

    /// This outer context with each label read from `labels`: the stored
    /// copies of the labels of the ciphertext that calls it. A ciphertext
    /// calls it once, to decrypt.
    ///
    /// A label takes the value that was read. The outer context is refused
    /// when:
    ///
    /// - `labels` lacks a label that the declaration names;
    /// - a label differs from the value in the declaration;
    /// - a label differs from what the caller expects;
    /// - the label of the path differs from the path of the declaration,
    ///   or from the path that the caller expects;
    /// - a segment that the caller gave to encrypt is not a segment in the
    ///   label of the path.
    pub(crate) fn with_labels_read(self, labels: StoredLabels) -> Self {
        let (outer, path_refusal) = self.with_the_path_label_read(&labels);
        outer.with_named_labels_read(&labels, path_refusal)
    }

    /// This outer context with the label of each partition and bind read
    /// from `labels`, refused for the first refusal among them, then for
    /// `path_refusal`. See [`with_labels_read`](Self::with_labels_read).
    fn with_named_labels_read(self, labels: &StoredLabels, path_refusal: Option<Refusal>) -> Self {
        let (binds, bind_refusal) =
            Component::each_with_its_label_read(self.binds, labels, &self.expected);
        let (partitions, partition_refusal) =
            Component::each_with_its_label_read(self.partitions, labels, &self.expected);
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

    /// This outer context with each given segment read from the label of
    /// the path in `labels`. With it, why that label is refused, or
    /// `None` when it is not.
    ///
    /// When no segment of the path is a label, it reads nothing and
    /// refuses nothing. Otherwise it refuses when the stored label:
    ///
    /// - is missing, or is not a list;
    /// - has another number of segments than the path;
    /// - differs from a segment in the declaration;
    /// - differs from the path that the caller expects;
    /// - has a segment that is not text, or that breaks the rule of a
    ///   segment, for a segment that the caller gave.
    ///
    /// A given segment takes the segment that was read, in order.
    fn with_the_path_label_read(self, labels: &StoredLabels) -> (Self, Option<Refusal>) {
        let declared: Vec<Option<ContextPiece<'static>>> = self
            .all_paths()
            .filter(|path| path.label.is_some())
            .map(|path| path.value.clone())
            .collect();
        if declared.is_empty() {
            return (self, None);
        }
        let found = match read(labels, PATH) {
            Ok(ContextPiece::List(found)) => found,
            Ok(_) => return (self, Some(Refusal::NoLabel(Reason::NotLabel))),
            Err(reason) => return (self, Some(Refusal::NoLabel(reason))),
        };
        let differs = found.len() != declared.len()
            || declared.iter().zip(&found).any(|(declared, found)| {
                declared.as_ref().is_some_and(|declared| declared != found)
            })
            || self
                .expected_path
                .as_ref()
                .is_some_and(|expected| *expected != found);
        let given_is_a_segment = declared
            .iter()
            .zip(&found)
            .filter(|(declared, _)| declared.is_none())
            .all(|(_, found)| is_a_segment(found));
        let refusal = if differs {
            Some(Refusal::LabelDiffers(ContextPiece::List(found)))
        } else if !given_is_a_segment {
            Some(Refusal::NoLabel(Reason::NotLabel))
        } else {
            return (self.with_its_path_label(found), None);
        };
        (self, refusal)
    }

    /// This outer context with each labelled segment of its path taking
    /// its value from `found`. `found` is the label of the path, read,
    /// and checked. The segments of a record come first in `found`.
    fn with_its_path_label(self, found: Vec<ContextPiece<'static>>) -> Self {
        let of_the_records = self
            .record_paths
            .iter()
            .filter(|path| path.label.is_some())
            .count();
        let mut found = found.into_iter().skip(of_the_records);
        // `paths` has the segment that was declared last first. The label
        // has the segments in the order of the declaration.
        let mut paths: Vec<Component> = self
            .paths
            .into_iter()
            .rev()
            .map(|path| match path.label {
                Some(_) => Component {
                    value: found.next(),
                    ..path
                },
                None => path,
            })
            .collect();
        paths.reverse();
        Self { paths, ..self }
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
        let named = self.partitions.iter().rev().chain(self.binds.iter().rev());
        let named = named.filter_map(|component| {
            let key = component.label?;
            let value = component.value.as_ref()?;
            Some((key, named::value_of(key, value).unwrap_or(value).clone()))
        });
        path.into_iter().chain(named).collect()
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

    /// Each path, partition, and bind of the ciphertext context, in the
    /// order of the declaration.
    #[cfg(feature = "dynamic")]
    pub(crate) fn declared(&self) -> impl Iterator<Item = &ContextPiece<'static>> {
        self.components()
            .filter_map(|component| component.value.as_ref())
    }
}

impl Component {
    /// Each of `components` with the value of its label read from
    /// `labels`, in the same order, and the first refusal among them, or
    /// `None` when none refuses. `expected` has what the caller expects
    /// each label to be.
    fn each_with_its_label_read(
        components: Vec<Self>,
        labels: &StoredLabels,
        expected: &[ContextPiece<'static>],
    ) -> (Vec<Self>, Option<Refusal>) {
        let len = components.len();
        components.into_iter().fold(
            (Vec::with_capacity(len), None),
            |(mut read, first), component| {
                let (component, why) = component.with_its_label_read(labels, expected);
                read.push(component);
                (read, first.or(why))
            },
        )
    }

    /// This component with the value of its label read from `labels`, and
    /// why the label refuses the outer context, or `None` when it does not.
    /// `expected` has what the caller expects each label to be.
    ///
    /// A component that is not a label is returned as it is. A label that
    /// is read takes the value that was read. It refuses when it differs
    /// from the value in the declaration, or from what the caller expects.
    /// A label that could not be read keeps its value, and refuses.
    fn with_its_label_read(
        self,
        labels: &StoredLabels,
        expected: &[ContextPiece<'static>],
    ) -> (Self, Option<Refusal>) {
        match self.label.map(|key| (key, read(labels, key))) {
            None => (self, None),
            Some((key, Ok(value))) => {
                let found = named::pair(key, value);
                let expected_here = expected
                    .iter()
                    .filter(|expected| named::value_of(key, expected).is_some());
                let refusal = self
                    .value
                    .iter()
                    .chain(expected_here)
                    .any(|wanted| *wanted != found)
                    .then(|| Refusal::LabelDiffers(found.clone()));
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

impl GivenPath {
    /// Nothing, when each segment follows the rule of a segment.
    ///
    /// # Errors
    ///
    /// [`Error::PathSegment`] for the first segment that breaks the rule.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match self.first_refusal() {
            Some(Refusal::Segment { index, why }) => Err(Error::PathSegment { index, why }),
            _ => Ok(()),
        }
    }

    /// The frame of the label of this path: what a ciphertext sealed under
    /// it stores under `path`. The frame has the bytes of the label that a
    /// declaration writes for the same segments.
    ///
    /// # Errors
    ///
    /// `label_kind` when the label has no frame. A label of text always
    /// has one, so no call reaches this refusal.
    pub(crate) fn into_label_frame(self) -> Result<PassthroughFrame, Error> {
        let segments = self
            .segments
            .into_iter()
            .map(|text| ContextPiece::Text(text.into()))
            .collect();
        frame_of(&ContextPiece::List(segments))
    }

    /// Why the segments that the caller gave refuse an outer context: the
    /// first segment that breaks the rule of a segment. `None` when every
    /// segment follows it.
    fn first_refusal(&self) -> Option<Refusal> {
        self.segments.iter().enumerate().find_map(|(index, text)| {
            PathSegment::check(text)
                .err()
                .map(|why| Refusal::Segment { index, why })
        })
    }
}

/// Whether `found`, read from the label of a path, is a path segment: text
/// that follows the rule of a segment.
fn is_a_segment(found: &ContextPiece<'_>) -> bool {
    matches!(found, ContextPiece::Text(text) if PathSegment::check(text).is_ok())
}

/// The value of the label under `key` in `labels`.
fn read(labels: &StoredLabels, key: &str) -> Result<ContextPiece<'static>, Reason> {
    labels
        .frame(key)
        .and_then(|frame| value_in(frame).ok_or(Reason::NotLabel))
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

    mod given_a_path_from_the_caller {
        use super::*;

        /// The text of `segments`, as the caller gives it.
        fn given_path<const N: usize>(segments: [&str; N]) -> GivenPath {
            GivenPath {
                segments: segments.into_iter().map(str::to_owned).collect(),
            }
        }

        /// A declaration with two segments that the caller gives, folded
        /// to encrypt with `segments`.
        fn encrypting<const N: usize>(segments: [&str; N]) -> OuterContext {
            OuterContext::empty()
                .with_given_path(given_path(segments))
                .preceded_by_a_given_path()
                .preceded_by_a_given_path()
        }

        /// The same declaration, folded to decrypt.
        fn decrypting() -> OuterContext {
            OuterContext::empty()
                .at_decryption()
                .preceded_by_a_given_path()
                .preceded_by_a_given_path()
        }

        /// The label of the path `segments`.
        fn path_label<const N: usize>(segments: [ContextPiece<'static>; N]) -> StoredLabels {
            stored_labels([(PATH, ContextPiece::List(segments.into()))])
        }

        /// The segment error of `outer`, when it is refused with one.
        fn segment_error(outer: &OuterContext) -> Option<(usize, SegmentError)> {
            match outer.check() {
                Err(Error::PathSegment { index, why }) => Some((index, why)),
                _ => None,
            }
        }

        #[test]
        fn puts_the_segments_in_the_order_that_the_caller_gives() {
            let outer = encrypting(["users", "email"]);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be `(users, email)`"
            );
        }

        #[test]
        fn labels_the_whole_path() {
            let outer = encrypting(["users", "email"]);

            assert_eq!(
                outer.labels(),
                [(PATH, ContextPiece::List(vec![text("users"), text("email")]))],
                "the label should be the list of the segments"
            );
        }

        #[test]
        fn refuses_the_first_segment_that_breaks_the_rule() {
            let outer = encrypting(["users\t", ""]);

            assert_eq!(
                segment_error(&outer),
                Some((0, SegmentError::ControlCharacter)),
                "the first refused segment should be named"
            );
        }

        #[test]
        fn is_an_internal_error_when_a_segment_is_missing() {
            let outer = encrypting(["users"]);

            assert!(is_internal(&outer), "a missing segment is a bug");
        }

        #[test]
        fn takes_no_segment_at_decryption() {
            assert!(
                is_internal(&decrypting()),
                "the segments should have no value before the label is read"
            );
        }

        #[test]
        fn takes_each_segment_of_the_label_in_order() {
            let labels = path_label([text("users"), text("email")]);

            let outer = decrypting().with_labels_read(labels);

            assert!(outer.check().is_ok(), "the label should give each segment");
            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the context should be the path of the label"
            );
        }

        #[test]
        fn refuses_a_label_with_fewer_segments() {
            let labels = path_label([text("users")]);

            let outer = decrypting().with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label of one segment should not be a path of two"
            );
        }

        #[test]
        fn refuses_a_label_with_a_segment_that_is_not_text() {
            let labels = path_label([text("users"), ContextPiece::U64(7)]);

            let outer = decrypting().with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NotLabel)),
                "expected `not_label`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_a_label_with_a_segment_that_breaks_the_rule() {
            let labels = path_label([text("users"), text("email ")]);

            let outer = decrypting().with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NotLabel)),
                "expected `not_label`, got: {refused:?}"
            );
        }

        #[test]
        fn passes_the_path_that_the_caller_expects() {
            let labels = path_label([text("users"), text("email")]);

            let outer = decrypting()
                .expecting_path(given_path(["users", "email"]))
                .with_labels_read(labels);

            assert!(outer.check().is_ok(), "the expected path should pass");
        }

        #[test]
        fn refuses_a_label_that_differs_from_the_path_that_the_caller_expects() {
            let labels = path_label([text("users"), text("phone")]);

            let outer = decrypting()
                .expecting_path(given_path(["users", "email"]))
                .with_labels_read(labels);

            assert!(
                differs_from_its_label(&outer),
                "a label of another path should be refused"
            );
        }

        #[test]
        fn refuses_an_expected_segment_that_breaks_the_rule_before_the_label() {
            let labels = path_label([text("teams"), text("email")]);

            let outer = decrypting()
                .expecting_path(given_path(["users", " email"]))
                .with_labels_read(labels);

            assert_eq!(
                segment_error(&outer),
                Some((1, SegmentError::LeadingOrTrailingWhitespace)),
                "the refusal from before the label was read should be kept"
            );
        }

        #[test]
        fn keeps_the_refusal_of_a_partition_before_the_refusal_of_the_path() {
            let labels = stored_labels([
                (PATH, ContextPiece::List(vec![text("users")])),
                ("tenant_id", text("acme")),
            ]);

            let outer = decrypting()
                .preceded_by_partition(Some(tenant("other")), Some("tenant_id"))
                .with_labels_read(labels);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::ContextMismatch { stored }) if *stored == crate::Descriptor::from_piece(&tenant("acme"))),
                "the refusal of the partition should be kept, got: {refused:?}"
            );
        }
    }
}
