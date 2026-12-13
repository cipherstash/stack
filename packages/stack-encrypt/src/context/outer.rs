//! The [`OuterContext`]: the accumulator of the fold of a declaration.

use crate::context::path::PATH;
use crate::context::{named, value_in, GivenComponents};
use crate::encrypt::outputs;
use crate::error::refusal::{self, Reason};
use crate::{ContextPiece, Descriptor, Error, LabelError, StackCipherText};

/// The accumulator of the fold of a declaration: the components of a context
/// that the adapters outside a declaration have added.
///
/// The declaration is the only source of the components. Nothing builds a
/// context apart from it:
///
/// 1. [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) and
///    [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt) start a fold
///    with an empty accumulator.
/// 2. Each adapter adds its own component, and hands the accumulator to the
///    declaration inside it.
/// 3. An operation reads the context that it needs from the accumulator.
///
/// The operation that needs a context is the innermost declaration. The
/// components are in the adapters around it. So the accumulator is handed
/// inward, as [`Iterator::fold`] hands its accumulator to the iterator
/// inside an adapter.
///
/// It differs from the accumulator of [`Iterator::fold`] in two ways:
///
/// - It is not the result of the fold. The result is the
///   [`Pending`](crate::Pending) that the operation returns.
/// - A [`zip`](crate::encrypt::Declaration::zip) hands a copy to each
///   side. So each operation gets the components of the adapters around it.
///
/// A fold collects the components of two contexts:
///
/// | Context | What is derived under it |
/// |---|---|
/// | The term context | A search term |
/// | The ciphertext context | The key and the AAD of a ciphertext |
///
/// | Component | The term context | The ciphertext context |
/// |---|---|---|
/// | A path | Yes | Yes |
/// | A partition | Yes | Yes |
/// | A bind | No | Yes |
///
/// The types of a declaration allow one order only: one or more paths,
/// then at most one partition, then at most one bind. So each context is
/// in that order.
///
/// A path is text. A partition or a bind is a pair of its name and its
/// value, such as `(tenant_id, 42)`. The first one is always a path.
///
/// So text is always a path. A pair is always a partition or a bind. No
/// two declarations that differ give the same context.
///
/// It also has the values that the caller gave for the
/// [`given`](crate::context::given()) components. An adapter with a given component
/// takes its value from here.
///
/// Only this crate makes an `OuterContext`, or adds a component to one. So
/// only those two calls can start a fold of a declaration.
#[derive(Clone)]
pub struct OuterContext {
    /// The components of the term context. The component that was declared last is
    /// first.
    term: Vec<ContextPiece<'static>>,
    /// The components of the ciphertext context, in the same order.
    ciphertext: Vec<ContextPiece<'static>>,
    /// The partitions that the caller gave, in the order of the
    /// declaration. An adapter takes the last one.
    given_partitions: Vec<ContextPiece<'static>>,
    /// The binds that the caller gave, in the same order.
    given_binds: Vec<ContextPiece<'static>>,
    /// The labelled partition and bind: the key of each label's node, and
    /// the value. The one that was declared last is first.
    labels: Vec<(&'static str, ContextPiece<'static>)>,
    /// The segments of a labelled path. The one that was declared last is
    /// first.
    path_label: Vec<ContextPiece<'static>>,
    /// At decryption, each partition and bind that the caller expects a
    /// label to be, as it is in a context.
    expected: Vec<ContextPiece<'static>>,
    /// At decryption, the label of the path that was read from the
    /// encrypted value, after the first labelled segment ran.
    read_path: Option<ReadPath>,
    /// Why no operation may run under this outer context, if one may not.
    refusal: Option<Refusal>,
}

/// The label of a path that was read from an encrypted value.
#[derive(Clone)]
struct ReadPath {
    /// The whole label: the list of the segments.
    whole: ContextPiece<'static>,
    /// The segments that no adapter has taken yet, in the order of the
    /// path. An adapter takes the last one.
    left: Vec<ContextPiece<'static>>,
}

/// Why no operation may run under an outer context.
#[derive(Clone, Debug, PartialEq)]
enum Refusal {
    /// A value that the caller gave is empty.
    EmptyComponent,
    /// A path segment is not plain text. `segment!` refuses such a
    /// segment when the program compiles. So this segment was not made by
    /// that macro.
    PathNotPlain(LabelError),
    /// An adapter found no value for its given component. The types of a call
    /// do not allow that, so it is a bug in this crate.
    MissingValue,
    /// A label could not be read from the encrypted value, for this
    /// reason.
    NoLabel(Reason),
    /// A label of the encrypted value is not the value that the
    /// declaration or the caller expects. This is the label.
    LabelDiffers(ContextPiece<'static>),
}

impl OuterContext {
    /// No component in either context, and no value from the caller.
    pub(crate) fn empty() -> Self {
        Self {
            term: Vec::new(),
            ciphertext: Vec::new(),
            given_partitions: Vec::new(),
            given_binds: Vec::new(),
            labels: Vec::new(),
            path_label: Vec::new(),
            expected: Vec::new(),
            read_path: None,
            refusal: None,
        }
    }

    /// This outer context with the partitions that the caller gave.
    pub(crate) fn with_given_partitions(mut self, given: GivenComponents) -> Self {
        self.refuse_if_empty(&given);
        self.given_partitions = given.pieces;
        self
    }

    /// This outer context with the binds that the caller gave.
    pub(crate) fn with_given_binds(mut self, given: GivenComponents) -> Self {
        self.refuse_if_empty(&given);
        self.given_binds = given.pieces;
        self
    }

    fn refuse_if_empty(&mut self, given: &GivenComponents) {
        if given.empty {
            self.refuse(Refusal::EmptyComponent);
        }
    }

    /// Refuse every operation, for the reason `why`. The first reason is
    /// kept.
    fn refuse(&mut self, why: Refusal) {
        if self.refusal.is_none() {
            self.refusal = Some(why);
        }
    }

    /// Take the partition that the caller gave for the adapter that runs
    /// now.
    ///
    /// The adapter of the partition that was declared last runs first. So
    /// it takes the last value.
    pub(crate) fn take_given_partition(&mut self) -> ContextPiece<'static> {
        let taken = self.given_partitions.pop();
        self.taken(taken)
    }

    /// Take the bind that the caller gave for the adapter that runs now.
    pub(crate) fn take_given_bind(&mut self) -> ContextPiece<'static> {
        let taken = self.given_binds.pop();
        self.taken(taken)
    }

    /// Refuse every operation: a path segment is not plain text, and
    /// `why` says how.
    pub(crate) fn refuse_path(&mut self, why: LabelError) {
        self.refuse(Refusal::PathNotPlain(why));
    }

    /// The value that was taken. With no value, this outer context refuses
    /// every operation, and the component is the unit context.
    fn taken(&mut self, value: Option<ContextPiece<'static>>) -> ContextPiece<'static> {
        value.unwrap_or_else(|| {
            self.refuse(Refusal::MissingValue);
            ContextPiece::Unit
        })
    }

    /// Refuse to run an operation under this outer context, if it must be
    /// refused. An operation calls this before it makes a key request.
    ///
    /// # Errors
    ///
    /// - [`PlanError::EmptyComponent`](crate::plan::PlanError::EmptyComponent) when a
    ///   value that the caller gave is empty;
    /// - [`PlanError::ContextLabel`](crate::plan::PlanError::ContextLabel)
    ///   when a path segment is not plain text;
    /// - an internal error when an adapter found no value for its given
    ///   component;
    /// - a refusal of the encrypted value when a label could not be read
    ///   from it: `no_label_node`, `not_label`, `repeated_key` or
    ///   `outputs_not_map`;
    /// - [`Error::ContextMismatch`] when a label is not the value that
    ///   the declaration or the caller expects. A label of a path with
    ///   more segments than the declaration gives this error too.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match &self.refusal {
            None => self.check_the_path_was_read(),
            Some(Refusal::EmptyComponent) => Err(crate::plan::PlanError::EmptyComponent.into()),
            Some(Refusal::PathNotPlain(why)) => {
                Err(crate::plan::PlanError::ContextLabel(*why).into())
            }
            Some(Refusal::MissingValue) => Err(refusal::Error::Internal.into_crate()),
            Some(Refusal::NoLabel(reason)) => Err(refusal::Error::bad_record(*reason).into_crate()),
            Some(Refusal::LabelDiffers(label)) => Err(differs(label)),
        }
    }

    /// Refuse a label of a path with a segment that no adapter took: the
    /// label has more segments than the declaration.
    fn check_the_path_was_read(&self) -> Result<(), Error> {
        match &self.read_path {
            Some(read) if !read.left.is_empty() => Err(differs(&read.whole)),
            _ => Ok(()),
        }
    }

    /// This outer context with `path` before every component that it has.
    ///
    /// The outer adapter of a chain is the one that was declared last, and
    /// it runs first. So each adapter puts its component before the components that it
    /// is handed. The components are then in the order they were declared.
    pub(crate) fn preceded_by_path(mut self, path: ContextPiece<'static>) -> Self {
        self.term.push(path.clone());
        self.ciphertext.push(path);
        self
    }

    /// This outer context with `partition` before every component that it has.
    ///
    /// A partition is a component of both contexts, as a path is.
    pub(crate) fn preceded_by_partition(self, partition: ContextPiece<'static>) -> Self {
        self.preceded_by_path(partition)
    }

    /// This outer context with `bind` before every component that the
    /// ciphertext context has.
    ///
    /// A term is never derived under a bind. So the term context does not
    /// get this component.
    pub(crate) fn preceded_by_bind(mut self, bind: ContextPiece<'static>) -> Self {
        self.ciphertext.push(bind);
        self
    }

    /// Make `component` a label too, under `key`. `component` is a partition or a
    /// bind as it is in a context: the pair of its name and its value.
    /// The label is the value.
    pub(crate) fn label(&mut self, key: &'static str, component: &ContextPiece<'static>) {
        let value = named::value_of(key, component).unwrap_or(component);
        self.labels.push((key, value.clone()));
    }

    /// This outer context with the path that was added last as a label
    /// too.
    pub(crate) fn with_its_last_path_labelled(mut self) -> Self {
        if let Some(path) = self.ciphertext.last() {
            self.path_label.push(path.clone());
        }
        self
    }

    /// This outer context with one more value that the caller expects a
    /// label to be. `component` is a partition or a bind, as it is in a
    /// context.
    pub(crate) fn expecting(mut self, component: ContextPiece<'static>) -> Self {
        self.expected.push(component);
        self
    }

    /// At decryption, the partition or the bind that the label under
    /// `key` of `encrypted` says, as it is in a context. The label is
    /// taken out of `encrypted`.
    ///
    /// Every operation is refused when the label cannot be read. It is
    /// also refused when the label is not `declared`, or is not a value
    /// that the caller expects. `declared` is the component when its value is
    /// in the declaration.
    pub(crate) fn read_label(
        &mut self,
        key: &'static str,
        declared: Option<ContextPiece<'static>>,
        encrypted: &mut StackCipherText,
    ) -> ContextPiece<'static> {
        let value = match read(encrypted, key) {
            Ok(value) => value,
            Err(reason) => {
                self.refuse(Refusal::NoLabel(reason));
                return ContextPiece::Unit;
            }
        };
        let component = named::pair(key, value);
        let expected_here = self
            .expected
            .iter()
            .filter(|expected| named::value_of(key, expected).is_some());
        if declared
            .iter()
            .chain(expected_here)
            .any(|expected| *expected != component)
        {
            self.refuse(Refusal::LabelDiffers(component.clone()));
        }
        component
    }

    /// At decryption, this outer context with the next segment of a
    /// labelled path before every component that it has. The segment is read
    /// from the label of the path in `encrypted`.
    ///
    /// The adapter of the segment that was declared last runs first. It
    /// takes the whole label out of `encrypted`. Each adapter then takes
    /// the last segment that is left.
    ///
    /// Every operation is refused when the label cannot be read, and when
    /// the segment is not `declared`.
    pub(crate) fn preceded_by_labelled_path(
        mut self,
        declared: ContextPiece<'static>,
        encrypted: &mut StackCipherText,
    ) -> Self {
        if self.read_path.is_none() {
            let (whole, left) = match read(encrypted, PATH) {
                Ok(ContextPiece::List(segments)) => {
                    (ContextPiece::List(segments.clone()), segments)
                }
                Ok(other) => {
                    self.refuse(Refusal::NoLabel(Reason::NotLabel));
                    (other, Vec::new())
                }
                Err(reason) => {
                    self.refuse(Refusal::NoLabel(reason));
                    (ContextPiece::Unit, Vec::new())
                }
            };
            self.read_path = Some(ReadPath { whole, left });
        }
        let found = self.read_path.as_mut().and_then(|read| read.left.pop());
        if found.as_ref() != Some(&declared) {
            let whole = self
                .read_path
                .as_ref()
                .map_or(ContextPiece::Unit, |read| read.whole.clone());
            self.refuse(Refusal::LabelDiffers(whole));
        }
        self.preceded_by_path(found.unwrap_or(declared))
    }

    /// Each label of the ciphertext context: the key of its node, and its
    /// value. They are in the order of the declaration: the path, then the
    /// partition, then the bind.
    ///
    /// A labelled path is one label: the list of its segments.
    pub(crate) fn labels(&self) -> Vec<(&'static str, ContextPiece<'static>)> {
        let segments: Vec<_> = self.path_label.iter().rev().cloned().collect();
        let path = (!segments.is_empty()).then_some((PATH, ContextPiece::List(segments)));
        path.into_iter()
            .chain(self.labels.iter().rev().cloned())
            .collect()
    }

    /// The context of a ciphertext, or `None` when it has no component.
    pub(crate) fn ciphertext(&self) -> Option<ContextPiece<'static>> {
        tree(&self.ciphertext)
    }

    /// Whether an adapter found no value for its `given` partition or
    /// bind. That is the state of a declaration with a `given` value
    /// before a call gives the value.
    #[cfg(feature = "dynamic")]
    pub(crate) fn lacks_a_given_value(&self) -> bool {
        matches!(self.refusal, Some(Refusal::MissingValue))
    }

    /// Each path, partition and bind of the ciphertext context, in the
    /// order of the declaration.
    #[cfg(feature = "dynamic")]
    pub(crate) fn declared(&self) -> impl Iterator<Item = &ContextPiece<'static>> {
        self.ciphertext.iter().rev()
    }
}

/// The value of the label under `key` of `encrypted`, or the reason that
/// it cannot be read. The label is taken out of `encrypted`.
fn read(encrypted: &mut StackCipherText, key: &str) -> Result<ContextPiece<'static>, Reason> {
    let frame = outputs::take_label(encrypted, key)?;
    value_in(&frame).ok_or(Reason::NotLabel)
}

/// The error for a label that is not the value that was expected. It has
/// the descriptor of the label.
fn differs(label: &ContextPiece<'static>) -> Error {
    Error::ContextMismatch {
        stored: Descriptor::from_piece(label),
    }
}

/// The components as one context: the first component that was declared, and each
/// later component nested after it. Three components give `((a, b), c)`.
fn tree(components: &[ContextPiece<'static>]) -> Option<ContextPiece<'static>> {
    components
        .iter()
        .rev()
        .cloned()
        .reduce(|context, component| ContextPiece::List(vec![context, component]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{pair, text, with_paths};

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

    mod given_one_path {
        use super::*;

        #[test]
        fn is_that_path() {
            assert_eq!(
                with_paths(["users"]).ciphertext(),
                Some(text("users")),
                "one path should be the whole context"
            );
        }
    }

    mod given_two_paths {
        use super::*;

        #[test]
        fn is_the_first_path_then_the_second() {
            assert_eq!(
                with_paths(["users", "email"]).ciphertext(),
                Some(pair(text("users"), text("email"))),
                "the ciphertext context should be `(users, email)`"
            );
        }
    }

    mod given_three_paths {
        use super::*;

        #[test]
        fn nests_each_later_path_after_the_earlier_ones() {
            assert_eq!(
                with_paths(["teams", "users", "email"]).ciphertext(),
                Some(pair(pair(text("teams"), text("users")), text("email"))),
                "the ciphertext context should be `((teams, users), email)`"
            );
        }
    }

    mod given_a_partition_after_a_path {
        use super::*;

        /// The outer context of `.path(users).partition(tenant)`. The
        /// partition was declared last, so its adapter adds it first.
        fn scenario() -> OuterContext {
            OuterContext::empty()
                .preceded_by_partition(text("tenant"))
                .preceded_by_path(text("users"))
        }

        #[test]
        fn is_in_the_ciphertext_context_after_the_path() {
            assert_eq!(
                scenario().ciphertext(),
                Some(pair(text("users"), text("tenant"))),
                "the ciphertext context should be `(users, tenant)`"
            );
        }

        #[test]
        fn is_in_the_term_context_after_the_path() {
            assert_eq!(
                tree(&scenario().term),
                Some(pair(text("users"), text("tenant"))),
                "the term context should be `(users, tenant)`"
            );
        }
    }

    mod given_a_bind_after_a_partition {
        use super::*;

        /// The outer context of `.path(users).partition(tenant).bind(record)`.
        fn scenario() -> OuterContext {
            OuterContext::empty()
                .preceded_by_bind(text("record"))
                .preceded_by_partition(text("tenant"))
                .preceded_by_path(text("users"))
        }

        #[test]
        fn is_last_in_the_ciphertext_context() {
            assert_eq!(
                scenario().ciphertext(),
                Some(pair(pair(text("users"), text("tenant")), text("record"))),
                "the ciphertext context should be `((users, tenant), record)`"
            );
        }

        #[test]
        fn is_not_in_the_term_context() {
            assert_eq!(
                tree(&scenario().term),
                Some(pair(text("users"), text("tenant"))),
                "a term should never be derived under a bind"
            );
        }
    }

    mod given_a_bind_alone {
        use super::*;

        #[test]
        fn is_the_whole_ciphertext_context() {
            let outer = OuterContext::empty().preceded_by_bind(text("record"));

            assert_eq!(
                outer.ciphertext(),
                Some(text("record")),
                "a bind alone should be the context of a ciphertext"
            );
        }

        #[test]
        fn leaves_the_term_context_with_no_component() {
            let outer = OuterContext::empty().preceded_by_bind(text("record"));

            assert_eq!(
                tree(&outer.term),
                None,
                "a bind should add no component to the term context"
            );
        }
    }

    mod given_two_binds {
        use super::*;

        #[test]
        fn keeps_them_in_the_order_of_the_calls() {
            // `.bind(first).bind(second)`: the second adapter runs first.
            let outer = OuterContext::empty()
                .preceded_by_bind(text("second"))
                .preceded_by_bind(text("first"));

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("first"), text("second"))),
                "the ciphertext context should be `(first, second)`"
            );
        }
    }

    /// The values `values`, as the caller gives them: in the order of the
    /// declaration.
    fn given<const N: usize>(values: [&'static str; N]) -> GivenComponents {
        GivenComponents {
            pieces: values.into_iter().map(text).collect(),
            empty: values.iter().any(|value| value.is_empty()),
        }
    }

    mod given_two_partitions_from_the_caller {
        use super::*;

        #[test]
        fn hands_the_last_one_to_the_adapter_that_runs_first() {
            let mut outer = OuterContext::empty().with_given_partitions(given(["eu", "tenant"]));

            // The adapter of the partition that was declared last runs
            // first.
            let last_declared = outer.take_given_partition();
            let first_declared = outer.take_given_partition();

            assert_eq!(
                (first_declared, last_declared),
                (text("eu"), text("tenant")),
                "each adapter should take the value of its own partition"
            );
        }

        #[test]
        fn passes_the_check_when_every_value_is_taken() {
            let mut outer = OuterContext::empty().with_given_partitions(given(["eu", "tenant"]));

            let _ = outer.take_given_partition();
            let _ = outer.take_given_partition();

            assert!(outer.check().is_ok(), "nothing should be refused");
        }

        #[test]
        fn keeps_the_binds_apart() {
            let mut outer = OuterContext::empty()
                .with_given_partitions(given(["tenant"]))
                .with_given_binds(given(["record"]));

            assert_eq!(
                (outer.take_given_bind(), outer.take_given_partition()),
                (text("record"), text("tenant")),
                "a bind should not take the value of a partition"
            );
        }
    }

    mod given_an_empty_value_from_the_caller {
        use super::*;

        #[test]
        fn refuses_an_empty_partition() {
            let outer = OuterContext::empty().with_given_partitions(given([""]));

            let refused = outer.check().err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyComponent))
                ),
                "expected `PlanError::EmptyComponent`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_an_empty_bind() {
            let outer = OuterContext::empty().with_given_binds(given(["record", ""]));

            let refused = outer.check().err();

            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyComponent))
                ),
                "expected `PlanError::EmptyComponent`, got: {refused:?}"
            );
        }
    }

    mod given_a_path_segment_that_is_not_plain {
        use super::*;

        #[test]
        fn refuses_with_the_reason() {
            let mut outer = OuterContext::empty();

            outer.refuse_path(LabelError::Separator { index: 0 });

            let refused = outer.check().err();
            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::ContextLabel(
                        LabelError::Separator { index: 0 }
                    )))
                ),
                "expected `PlanError::ContextLabel`, got: {refused:?}"
            );
        }

        #[test]
        fn keeps_the_first_refusal() {
            let mut outer = OuterContext::empty().with_given_partitions(given([""]));

            outer.refuse_path(LabelError::Separator { index: 0 });

            let refused = outer.check().err();
            assert!(
                matches!(
                    refused,
                    Some(Error::Plan(crate::plan::PlanError::EmptyComponent))
                ),
                "expected the first refusal, `PlanError::EmptyComponent`, got: {refused:?}"
            );
        }
    }

    mod given_no_value_for_a_given_component {
        use super::*;

        #[test]
        fn is_an_internal_error() {
            let mut outer = OuterContext::empty();

            let _ = outer.take_given_partition();

            let internal = match outer.check() {
                Err(Error::Other(error)) => matches!(
                    error.downcast_ref::<refusal::Error>(),
                    Some(refusal::Error::Internal)
                ),
                _ => false,
            };
            assert!(internal, "a missing value should be the internal error");
        }
    }
}
