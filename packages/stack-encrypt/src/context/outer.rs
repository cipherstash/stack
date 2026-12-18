//! The context that a declaration says: [`OuterContext`].

use crate::context::path::PATH;
use crate::context::{named, value_in, GivenComponents};
use crate::encrypt::outputs;
use crate::error::refusal::{self, Reason};
use crate::{ContextPiece, Descriptor, Error, Label, LabelError, StackCipherText};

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

    /// Keep `why` as the refusal, unless an earlier refusal is kept.
    fn refuse(&mut self, why: Refusal) {
        if self.refusal.is_none() {
            self.refusal = Some(why);
        }
    }

    /// The value that the caller gave, or the unit context and a refusal
    /// when the caller gave none.
    fn taken(&mut self, value: Option<ContextPiece<'static>>) -> ContextPiece<'static> {
        value.unwrap_or_else(|| {
            self.refuse(Refusal::MissingValue);
            ContextPiece::Unit
        })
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
        match &self.refusal {
            None if self.lacks_a_value() => Err(refusal::Error::Internal.into_crate()),
            None => Ok(()),
            Some(Refusal::MissingValue) => Err(refusal::Error::Internal.into_crate()),
            Some(Refusal::NoLabel(reason)) => Err(refusal::Error::bad_record(*reason).into_crate()),
            Some(Refusal::LabelDiffers(label)) => Err(differs(label)),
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
        let value = match declared {
            None if self.reads(label) => None,
            None => {
                let given = self.given_partitions.pop();
                Some(self.taken(given))
            }
            declared => declared,
        };
        self.partitions.push(Component { value, label });
        self
    }

    /// This outer context with a bind before every bind that it has. See
    /// [`preceded_by_partition`](Self::preceded_by_partition).
    pub(crate) fn preceded_by_bind(
        mut self,
        declared: Option<ContextPiece<'static>>,
        label: Option<&'static str>,
    ) -> Self {
        let value = match declared {
            None if self.reads(label) => None,
            None => {
                let given = self.given_binds.pop();
                Some(self.taken(given))
            }
            declared => declared,
        };
        self.binds.push(Component { value, label });
        self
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
        if let Some(why) = record.refusal {
            self.refuse(why);
        }
        self
    }

    /// This outer context with `component`: what the caller expects a label
    /// to be. `component` is a partition or a bind, as it is in a context.
    pub(crate) fn expecting(mut self, component: ContextPiece<'static>) -> Self {
        self.expected.push(component);
        self
    }

    /// This outer context with each label read from `encrypted`: the
    /// outputs of the ciphertext that calls it. A ciphertext calls it once,
    /// to decrypt.
    ///
    /// Each node of a label is taken out of `encrypted`. A label takes
    /// the value that was read. The outer context is refused when:
    ///
    /// - `encrypted` lacks a label that the declaration names;
    /// - a label differs from the value in the declaration;
    /// - a label differs from what the caller expects;
    /// - the label of the path differs from the path of the declaration.
    pub(crate) fn with_labels_read(mut self, encrypted: &mut StackCipherText) -> Self {
        let mut refusals = Vec::new();
        let expected = &self.expected;
        let named = self.binds.iter_mut().chain(self.partitions.iter_mut());
        for component in named {
            let Some(key) = component.label else { continue };
            match read(encrypted, key) {
                Ok(value) => {
                    let found = named::pair(key, value);
                    let expected_here = expected
                        .iter()
                        .filter(|expected| named::value_of(key, expected).is_some());
                    if component
                        .value
                        .iter()
                        .chain(expected_here)
                        .any(|wanted| *wanted != found)
                    {
                        refusals.push(Refusal::LabelDiffers(found.clone()));
                    }
                    component.value = Some(found);
                }
                Err(reason) => refusals.push(Refusal::NoLabel(reason)),
            }
        }
        let declared = self.path_label();
        if !declared.is_empty() {
            match read(encrypted, PATH) {
                Ok(ContextPiece::List(found)) if found == declared => {}
                Ok(found @ ContextPiece::List(_)) => refusals.push(Refusal::LabelDiffers(found)),
                Ok(_) => refusals.push(Refusal::NoLabel(Reason::NotLabel)),
                Err(reason) => refusals.push(Refusal::NoLabel(reason)),
            }
        }
        for why in refusals {
            self.refuse(why);
        }
        self
    }

    /// Every path, in the order of a context: the paths of each record,
    /// then the paths of the declaration. The context of a term, the label
    /// of the path, and the label of a query each read the paths here. So
    /// the three have one order.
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

    /// Each label and its value, for a ciphertext to write beside its
    /// output: the path, then each partition, then each bind.
    ///
    /// The label of the path is the list of its labelled segments, under
    /// the key `path`. The label of a partition or a bind is its value,
    /// under its name.
    pub(crate) fn labels(&self) -> Vec<(&'static str, ContextPiece<'static>)> {
        let segments = self.path_label();
        let path = (!segments.is_empty()).then_some((PATH, ContextPiece::List(segments)));
        let named = self.partitions.iter().rev().chain(self.binds.iter().rev());
        let named = named.filter_map(|component| {
            let key = component.label?;
            let value = component.value.as_ref()?;
            Some((key, named::value_of(key, value).unwrap_or(value).clone()))
        });
        path.into_iter().chain(named).collect()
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

    /// The paths of the context as a [`Label`], and whether a partition
    /// follows them. A query term records this label (`op::QueryToken`).
    ///
    /// # Errors
    ///
    /// The [`LabelError`] of the first segment that is not plain text, or
    /// `LabelError::Empty` when the context has no path.
    pub(crate) fn term_label(&self) -> Result<(Label, bool), LabelError> {
        let segments = self
            .all_paths()
            .map(|path| match &path.value {
                Some(ContextPiece::Text(text)) => Ok(text.as_ref()),
                _ => Err(LabelError::NotText),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let label = Label::new(segments)?;
        Ok((label, !self.partitions.is_empty()))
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

/// The value of the label under `key`, taken out of `encrypted`.
fn read(encrypted: &mut StackCipherText, key: &str) -> Result<ContextPiece<'static>, Reason> {
    let frame = outputs::take_label(encrypted, key)?;
    value_in(&frame).ok_or(Reason::NotLabel)
}

/// The error for a stored record with two values for the label under
/// `key`. It has `value`, the label of one copy, under its name.
pub(crate) fn label_differs(key: &'static str, value: ContextPiece<'static>) -> Error {
    differs(&named::pair(key, value))
}

/// The error for a label that differs. It has the label that was read.
fn differs(label: &ContextPiece<'static>) -> Error {
    Error::ContextMismatch {
        stored: Descriptor::from_piece(label),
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

    /// The outputs of a ciphertext, with a label node for each of `labels`.
    fn outputs<const N: usize>(labels: [(&str, ContextPiece<'static>); N]) -> StackCipherText {
        let nodes = labels.into_iter().map(|(key, value)| {
            let frame = frame_of(&value).expect("the value should have a frame");
            (key.to_owned(), CipherText::Label(frame))
        });
        CipherText::Map(nodes.collect())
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

    mod given_the_label_of_a_query {
        use super::*;

        /// A field with the paths `profile` and `email`, of a record with
        /// the paths `org` and `users`, and a partition.
        fn field() -> OuterContext {
            OuterContext::empty()
                .preceded_by_partition(Some(tenant("acme")), None)
                .in_record(with_paths(["org", "users"]))
                .preceded_by_path(text("email"))
                .preceded_by_path(text("profile"))
        }

        #[test]
        fn lists_the_paths_in_the_order_of_the_context_of_the_term() {
            let outer = field();

            let (label, _) = outer.term_label().expect("plain paths should be a label");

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
            assert_eq!(
                label.segments().collect::<Vec<_>>(),
                ["org", "users", "profile", "email"],
                "the label should list the paths in the order of the context of the term"
            );
        }

        #[test]
        fn says_that_a_partition_follows_the_paths() {
            let (_, extended) = field().term_label().expect("plain paths should be a label");

            assert!(extended, "the label should say that a partition follows it");
        }

        #[test]
        fn is_refused_for_a_segment_that_is_not_plain() {
            assert!(
                with_paths(["2fa"]).term_label().is_err(),
                "a segment that a label refuses should give no label"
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
            let mut encrypted = outputs([("unique_id", text("7"))]);

            let outer = labelled_bind(None).with_labels_read(&mut encrypted);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), unique("7"))),
                "the bind should be the label that was read"
            );
            assert!(outer.check().is_ok(), "nothing should be refused");
        }

        #[test]
        fn takes_each_label_node_out_of_the_outputs() {
            let mut encrypted = outputs([("unique_id", text("7"))]);

            let _ = labelled_bind(None).with_labels_read(&mut encrypted);

            assert!(
                matches!(&encrypted, CipherText::Map(nodes) if nodes.is_empty()),
                "the node of the label should be taken out"
            );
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
            let mut encrypted = outputs([("unique_id", text("7"))]);

            let outer = labelled_bind(Some(unique("7"))).with_labels_read(&mut encrypted);

            assert!(outer.check().is_ok(), "an equal label should pass");
        }

        #[test]
        fn refuses_a_label_that_differs_from_the_declared_value() {
            let mut encrypted = outputs([("unique_id", text("8"))]);

            let outer = labelled_bind(Some(unique("7"))).with_labels_read(&mut encrypted);

            assert!(
                differs_from_its_label(&outer),
                "a label that differs from the declaration should be refused"
            );
        }

        #[test]
        fn refuses_a_label_that_differs_from_what_the_caller_expects() {
            let mut encrypted = outputs([("unique_id", text("8"))]);

            let outer = labelled_bind(None)
                .expecting(unique("7"))
                .with_labels_read(&mut encrypted);

            assert!(
                differs_from_its_label(&outer),
                "a label that differs from the expectation should be refused"
            );
        }

        #[test]
        fn passes_an_expectation_of_another_kind() {
            // The caller expects a tenant. The declaration has no
            // labelled partition, so nothing is compared with it.
            let mut encrypted = outputs([("unique_id", text("7"))]);

            let outer = labelled_bind(None)
                .expecting(tenant("acme"))
                .with_labels_read(&mut encrypted);

            assert!(
                outer.check().is_ok(),
                "an expectation should apply to its own kind only"
            );
        }

        #[test]
        fn refuses_outputs_with_no_node_for_the_label() {
            let mut encrypted = outputs([]);

            let outer = labelled_bind(None).with_labels_read(&mut encrypted);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NoLabelNode)),
                "expected `no_label_node`, got: {refused:?}"
            );
        }

        #[test]
        fn reads_a_labelled_partition() {
            let mut encrypted = outputs([("tenant_id", text("acme"))]);

            let outer = OuterContext::empty()
                .at_decryption()
                .preceded_by_partition(None, Some("tenant_id"))
                .preceded_by_path(text("users"))
                .with_labels_read(&mut encrypted);

            assert_eq!(
                outer.ciphertext(),
                Some(pair(text("users"), tenant("acme"))),
                "the partition should be the label that was read"
            );
        }

        #[test]
        fn reads_no_label_for_a_declaration_with_none() {
            let mut encrypted = outputs([]);

            let outer = with_paths(["users"])
                .at_decryption()
                .with_labels_read(&mut encrypted);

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
            let mut encrypted = outputs([(PATH, label)]);

            let outer = labelled_path().with_labels_read(&mut encrypted);

            assert!(outer.check().is_ok(), "an equal path should pass");
        }

        #[test]
        fn refuses_a_label_with_another_segment() {
            let label = ContextPiece::List(vec![text("teams"), text("email")]);
            let mut encrypted = outputs([(PATH, label)]);

            let outer = labelled_path().with_labels_read(&mut encrypted);

            assert!(
                differs_from_its_label(&outer),
                "a label of another path should be refused"
            );
        }

        #[test]
        fn refuses_a_label_with_more_segments() {
            let label = ContextPiece::List(vec![text("org"), text("users"), text("email")]);
            let mut encrypted = outputs([(PATH, label)]);

            let outer = labelled_path().with_labels_read(&mut encrypted);

            assert!(
                differs_from_its_label(&outer),
                "a label with one more segment should be refused"
            );
        }

        #[test]
        fn refuses_a_label_that_is_not_a_list() {
            let mut encrypted = outputs([(PATH, text("users"))]);

            let outer = labelled_path().with_labels_read(&mut encrypted);

            let refused = outer.check();
            assert!(
                matches!(&refused, Err(Error::Input(refusal)) if refusal.reason() == Some(Reason::NotLabel)),
                "expected `not_label`, got: {refused:?}"
            );
        }

        #[test]
        fn refuses_outputs_with_no_label_of_the_path() {
            let mut encrypted = outputs([]);

            let outer = labelled_path().with_labels_read(&mut encrypted);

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
            let mut encrypted = outputs([(PATH, label)]);

            let outer = field.with_labels_read(&mut encrypted);

            assert!(
                outer.check().is_ok(),
                "the label should be the path of the record, then of the field"
            );
        }
    }
}
