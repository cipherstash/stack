//! The path, the partition and the bind of a ciphertext or a record, as
//! data: [`Components`].

pub(super) mod index;
pub(super) mod path;

use recipher_aead::output::HNil;
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::bind::unique_id_value;
use crate::context::partition::tenant_id_value;
use crate::context::{FieldValues, Label, Labelled, OuterContext, TenantId, UniqueId};
use crate::dynamic::declaration::context::given::{
    with_bind, with_components, with_partition, Bind, GivenError, MaybeGiven, Partition,
};
use crate::dynamic::declaration::context::label::MaybeLabelled;
use crate::dynamic::declaration::record::field_declaration::{self, FieldError};
use crate::dynamic::declaration::typed::labels_to_store;
use crate::dynamic::declaration::{DynamicValue, NotDynamic};
use crate::dynamic::DynamicLabel;
use crate::encrypt::record::{FieldContext, RecordBase};
use crate::encrypt::{
    ciphertext, record, Ciphertext, Declaration, EnclosingContext, EnclosingOrRefusal, ForAField,
    Path,
};
use crate::{ContextPiece, Error};
use path::Paths;

/// The components of a context, as data: a path, and a partition and a bind
/// when the data has them.
///
/// A ciphertext and a record take the same components in a static
/// declaration, and the same adapters add them. So both have this type.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub(super) struct Components {
    #[non_sensitive]
    pub(super) path: MaybeLabelled<Paths>,
    #[non_sensitive]
    pub(super) partition: Option<Partition>,
    #[non_sensitive]
    pub(super) bind: Option<Bind>,
}

impl Components {
    /// The data of the components in `outer`: what the adapters of a
    /// declaration added. A path is text. A partition or a bind is read by
    /// the file of its kind. Each of them is a label when `outer` has a
    /// label under its key.
    pub(super) fn from_outer(outer: &OuterContext) -> Result<Self, NotDynamic> {
        let labels = outer.labels();
        let is_a_label = |key: &str| labels.iter().any(|(found, _)| *found == key);
        let mut segments = Vec::new();
        let mut partition = None;
        let mut bind = None;
        for piece in outer.declared() {
            if let ContextPiece::Text(segment) = piece {
                segments.push(segment.to_string());
            } else if let Some(value) = tenant_id_value(piece) {
                partition = Some(TenantId(value_of(value)?));
            } else if let Some(value) = unique_id_value(piece) {
                bind = Some(UniqueId(value_of(value)?));
            } else {
                return Err(NotDynamic::Kind);
            }
        }
        // Each segment comes from a `PathSegment` or from the data, and
        // both follow the rule of a segment. Only a segment made without
        // `segment!` can break it. Its data would not read back.
        let path = Paths::try_from(segments).map_err(NotDynamic::Path)?;
        Ok(Self {
            path: MaybeLabelled::new(path, is_a_label(<Labelled<Paths> as Label>::KEY)),
            partition: partition.map(|partition| {
                MaybeLabelled::new(
                    MaybeGiven::Stated(partition),
                    is_a_label(<Labelled<TenantId<DynamicValue>> as Label>::KEY),
                )
            }),
            bind: bind.map(|bind| {
                MaybeLabelled::new(
                    MaybeGiven::Stated(bind),
                    is_a_label(<Labelled<UniqueId<DynamicValue>> as Label>::KEY),
                )
            }),
        })
    }

    /// These components with a partition of the kind `name` that the caller
    /// gives. It is a label when `labelled`.
    ///
    /// # Errors
    ///
    /// [`NotDynamic::Kind`] when the data has no such kind of partition.
    pub(super) fn with_given_partition(
        self,
        name: &str,
        labelled: bool,
    ) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let partition = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { partition, ..self })
    }

    /// These components with a bind of the kind `name` that the caller
    /// gives. See [`with_given_partition`](Self::with_given_partition).
    pub(super) fn with_given_bind(self, name: &str, labelled: bool) -> Result<Self, NotDynamic> {
        let given = MaybeGiven::of_kind(name).ok_or(NotDynamic::Kind)?;
        let bind = Some(MaybeLabelled::new(given, labelled));
        Ok(Self { bind, ..self })
    }

    /// The path that a typed output stores. It is the path of the data when
    /// that path is labelled. Otherwise it is an empty path.
    pub(super) fn output_path(&self) -> Result<crate::output::Path, Error> {
        match &self.path {
            MaybeLabelled::Label(Labelled(paths)) => Ok(paths.to_output_path()?),
            MaybeLabelled::Plain(_) => Ok(crate::output::Path::default()),
        }
    }

    /// Checks that a typed decrypt call expects each `given` label. `outer`
    /// has what the call expects.
    ///
    /// # Errors
    ///
    /// [`GivenError::NoValue`] for a `given` label with no `expect`.
    pub(super) fn expects_each_given_label(&self, outer: &OuterContext) -> Result<(), GivenError> {
        let partition = self.partition.as_ref().and_then(MaybeLabelled::given_label);
        let bind = self.bind.as_ref().and_then(MaybeLabelled::given_label);
        partition
            .into_iter()
            .chain(bind)
            .find(|key| !outer.expects(key))
            .map_or(Ok(()), |key| Err(GivenError::NoValue(key)))
    }

    /// Checks the values of a call, in `outer`, with no value to encrypt or
    /// decrypt.
    ///
    /// # Errors
    ///
    /// A [`GivenError`] when the values do not fit these components.
    pub(super) fn check_values(&self, outer: &OuterContext) -> Result<(), GivenError> {
        with_components(outer.clone(), self.partition.clone(), self.bind.clone()).map(drop)
    }

    /// A ciphertext with these components: the ciphertext inside them, and
    /// `outer` with them added.
    ///
    /// Each component is added by the adapter that adds it for a static
    /// declaration. The adapters run in the order that a static declaration
    /// allows. The bind is outside the partition. The partition is outside
    /// the paths. Encryption calls it, and so does decryption.
    ///
    /// # Errors
    ///
    /// A [`GivenError`] when the values of the call do not fit.
    pub(super) fn ciphertext_inside(
        self,
        outer: OuterContext,
    ) -> Result<(Ciphertext, OuterContext), GivenError> {
        with_components(outer, self.partition, self.bind)
            .map(|outer| Path(ciphertext(), self.path).inside(outer))
    }

    /// What a record with these components stores around its fields, and the
    /// enclosing context of each field: the parts that the adapters of a
    /// static record give. The labels are read from the context, so a label
    /// has the value that the caller gave, or the value in the data.
    ///
    /// # Errors
    ///
    /// An internal error when a segment or a label has no form in an output.
    /// The reader refuses such data.
    pub(super) fn enclosing_of_a_field(
        self,
        enclosing: ForAField<((), ())>,
    ) -> EnclosingOrRefusal<crate::output::Path, Vec<DynamicLabel>, ((), ())> {
        let path = self.output_path()?;
        let call = enclosing.context;
        let context = self.for_a_field(call.clone());
        let labels = labels_to_store(&context, &call)?;
        let field = EnclosingContext {
            context,
            path: HNil,
            labels: HNil,
            given: enclosing.given,
        };
        Ok((path, labels, field))
    }

    /// Checks that a field with these components goes into a record with the
    /// components `record`.
    ///
    /// # Errors
    ///
    /// The [`FieldError`] of the rule that the field breaks.
    pub(super) fn check_in(&self, record: &Self) -> Result<(), FieldError> {
        let partition = self.partition.as_ref().map(MaybeLabelled::is_given);
        let bind = self.bind.as_ref().map(MaybeLabelled::is_given);
        if !partition.is_none_or(field_declaration::has_a_partition)
            || !bind.is_none_or(field_declaration::has_a_bind)
        {
            return Err(FieldError::Given);
        }
        if !field_declaration::takes_a_path(self.path.is_a_label(), record.path.is_a_label()) {
            return Err(FieldError::Path);
        }
        let states = field_declaration::States {
            partition: partition.is_some(),
            bind: bind.is_some(),
        };
        if record.partition.is_some() && !states.takes_the_partition() {
            return Err(FieldError::Partition);
        }
        if record.bind.is_some() && !states.takes_the_bind() {
            return Err(FieldError::Bind);
        }
        Ok(())
    }
}

/// The value of a partition or a bind, as data.
///
/// A value with no form as data, such as a tuple with the unit context in
/// it, is taken here. Writing it is refused: see [`DynamicValue`].
///
/// # Errors
///
/// [`NotDynamic::Kind`] when `piece` is empty.
fn value_of(piece: &ContextPiece<'static>) -> Result<DynamicValue, NotDynamic> {
    DynamicValue::new(piece).ok_or(NotDynamic::Kind)
}

impl PrivateTrait for Components {}

/// The data says which components the caller gives only when the code runs.
/// So the lists of the given types are empty.
impl Declaration for Components {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// The components of a record before its first field. Each is added by the
/// adapter of a static record.
impl RecordBase for Components {
    type DecryptPartitions = ();
    type DecryptBinds = ();
    type Query = Self;

    fn into_query(self) -> Self {
        Self { bind: None, ..self }
    }

    fn for_a_field(self, outer: OuterContext) -> OuterContext {
        let outer = with_partition(with_bind(outer, self.bind), self.partition);
        Path(record(), self.path).for_a_field(outer)
    }

    /// The data has no value that is read from a field.
    fn with_field_values(
        &self,
        outer: OuterContext,
        _: &FieldValues<'_>,
    ) -> Result<OuterContext, Error> {
        Ok(outer)
    }
}

/// The context of a ciphertext with these components, as a field of a
/// record.
impl FieldContext for Components {
    fn field_context(&self, outer: OuterContext) -> Option<ContextPiece<'static>> {
        let outer = with_partition(with_bind(outer, self.bind.clone()), self.partition.clone());
        Path(ciphertext(), self.path.clone()).field_context(outer)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::context::{given, label};
    use crate::encrypt::{Bind, Partition};
    use crate::tests::text;
    use crate::{segment, Error};

    /// The components `path`, `partition` and `bind`, as data.
    fn components(data: serde_json::Value) -> Components {
        fn part<T>(data: &serde_json::Value, key: &str) -> Option<T>
        where
            T: serde::de::DeserializeOwned,
        {
            data.get(key)
                .map(|part| serde_json::from_value(part.clone()).expect("the data is a component"))
        }
        Components {
            path: part(&data, "path").expect("the data has a path"),
            partition: part(&data, "partition"),
            bind: part(&data, "bind"),
        }
    }

    /// An outer context with the values of a call: the tenant 42 and the
    /// row 9.
    fn of_a_call() -> OuterContext {
        OuterContext::empty()
            .with_given_partitions(crate::context::GivenValues::into_components(TenantId(
                42u64,
            )))
            .with_given_binds(crate::context::GivenValues::into_components(UniqueId(9u64)))
    }

    mod given_the_components_of_a_record {
        use super::*;

        fn of_the_data() -> Components {
            components(json!({
                "path": { "label": ["app", "users"] },
                "partition": { "label": { "given": "tenant_id" } },
                "bind": { "given": "unique_id" },
            }))
        }

        /// The static record of [`of_the_data`].
        macro_rules! in_rust {
            () => {
                Bind(
                    Partition(
                        Path(
                            Path(record(), label(segment!("app"))),
                            label(segment!("users")),
                        ),
                        label(given::<TenantId<u64>>()),
                    ),
                    given::<UniqueId<u64>>(),
                )
            };
        }

        #[test]
        fn gives_a_field_the_context_of_the_static_record() {
            let field = |outer: OuterContext| {
                let outer = segment_of_a_field(outer);
                (outer.ciphertext(), outer.labels())
            };

            assert_eq!(
                field(of_the_data().for_a_field(of_a_call())),
                field(in_rust!().for_a_field(of_a_call())),
                "the context and the labels should agree"
            );
        }

        /// `outer` with the path of a field.
        fn segment_of_a_field(outer: OuterContext) -> OuterContext {
            Path((), segment!("email")).inside(outer).1
        }

        #[test]
        fn reads_no_value_from_a_field() {
            let outer = of_the_data().with_field_values(of_a_call(), &FieldValues::none());

            assert!(
                outer.is_ok_and(|outer| outer.has_a_given_partition_left()),
                "the values of the call should be as they were"
            );
        }

        #[test]
        fn has_no_bind_for_a_query() {
            let query = of_the_data().into_query();

            assert!(query.bind.is_none(), "a query has no bind");
            assert_eq!(
                query.partition,
                of_the_data().partition,
                "the partition should stay"
            );
        }

        #[test]
        fn stores_its_path_and_its_labels_and_gives_the_rest_to_a_field() {
            let call = EnclosingContext::of_the_call(of_a_call(), (), ());

            let (path, labels, field) = of_the_data()
                .enclosing_of_a_field(call)
                .expect("the values fit the components");

            let segments: Vec<_> = path.segments().iter().map(|s| s.as_str()).collect();
            assert_eq!(segments, ["app", "users"], "the path is a label");
            assert_eq!(
                labels.iter().map(DynamicLabel::key).collect::<Vec<_>>(),
                ["tenant_id"],
                "the path and the bind are not in the list of labels"
            );
            assert_eq!(
                field.context.ciphertext(),
                of_the_data().for_a_field(of_a_call()).ciphertext(),
                "a field should be under the context of the record"
            );
        }

        #[test]
        fn stores_no_path_when_the_path_is_not_a_label() {
            let path = components(json!({ "path": ["users"] })).output_path();

            assert!(
                path.is_ok_and(|path| path.is_empty()),
                "only a labelled path is stored"
            );
        }
    }

    mod given_a_field_with_components {
        use super::*;

        /// The refusal of a field with the components `field` in a record
        /// with the components `record`.
        fn refusal(record: serde_json::Value, field: serde_json::Value) -> Option<FieldError> {
            components(field).check_in(&components(record)).err()
        }

        #[test]
        fn names_the_rule_that_it_breaks() {
            let plain = || json!({ "path": ["a"] });
            let labelled = || json!({ "path": { "label": ["a"] } });
            let tenant = || json!({ "path": ["a"], "partition": { "tenant_id": 42 } });
            let row = || json!({ "path": ["a"], "bind": { "unique_id": 9 } });
            let given_row = || json!({ "path": ["a"], "bind": { "given": "unique_id" } });

            assert_eq!(
                [
                    refusal(plain(), plain()),
                    refusal(labelled(), labelled()),
                    refusal(row(), tenant()),
                    refusal(plain(), given_row()),
                    refusal(plain(), labelled()),
                    refusal(tenant(), row()),
                    refusal(row(), row()),
                ],
                [
                    None,
                    None,
                    None,
                    Some(FieldError::Given),
                    Some(FieldError::Path),
                    Some(FieldError::Partition),
                    Some(FieldError::Bind),
                ],
                "each pair should be taken, or refused by its rule"
            );
        }
    }

    mod given_the_values_of_a_call {
        use super::*;

        #[test]
        fn checks_them_and_what_the_call_expects() {
            let data = components(json!({
                "path": ["users"],
                "partition": { "label": { "given": "tenant_id" } },
            }));
            let missing = Err(GivenError::NoValue("tenant_id"));
            let expecting = OuterContext::empty()
                .expecting(crate::tests::pair(text("tenant_id"), ContextPiece::U64(42)));

            assert_eq!(
                data.check_values(&OuterContext::empty()),
                missing,
                "the tenant has no value"
            );
            assert_eq!(
                data.expects_each_given_label(&OuterContext::empty()),
                missing,
                "the call expects no tenant"
            );
            assert_eq!(
                data.expects_each_given_label(&expecting),
                Ok(()),
                "the call expects the tenant"
            );
        }
    }

    mod given_a_context_that_the_data_does_not_have {
        use super::*;

        #[test]
        fn refuses_a_piece_that_is_not_a_component() {
            let outer = OuterContext::empty().preceded_by_path(ContextPiece::U64(7));

            assert!(
                matches!(Components::from_outer(&outer), Err(NotDynamic::Kind)),
                "an integer is no path, no partition, and no bind"
            );
        }

        #[test]
        fn has_an_internal_error_for_a_value_that_is_missing() {
            // `check_values` refuses this call first. So a missing value here
            // is a fault of this crate, and it seals nothing.
            let outer = components(json!({
                "path": ["users"],
                "partition": { "given": "tenant_id" },
            }))
            .for_a_field(OuterContext::empty());

            assert!(
                matches!(outer.check(), Err(Error::Other(_))),
                "a field should not be sealed with no tenant"
            );
        }
    }
}
