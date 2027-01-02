//! The path, the partition and the bind of a ciphertext or a record, as
//! data: [`Components`].

pub(super) mod index;
pub(super) mod path;

use recipher_aead::output::HNil;
use vitaminc_protected::OpaqueDebug;

use crate::__private::PrivateTrait;
use crate::context::{FieldValues, Label, Labelled, OuterContext, TenantId};
use crate::dynamic::declaration::context::given::{
    with_bind, with_components, with_partition, Bind, GivenError, Partition,
};
use crate::dynamic::declaration::context::label::MaybeLabelled;
use crate::dynamic::declaration::record::field_declaration::{self, FieldError};
use crate::dynamic::declaration::typed::labels_to_store;
use crate::dynamic::{DynamicLabel, DynamicValue};
use crate::encrypt::record::{FieldContext, RecordBase};
use crate::encrypt::{
    self as adapters, ciphertext, record, Ciphertext, Declaration, EnclosingContext,
    EnclosingOrRefusal, ForAField, Path,
};
use crate::{ContextPiece, Error};
use path::Paths;

/// The key of a tenant in what a call expects.
const TENANT: &str = <Labelled<TenantId<DynamicValue>> as Label>::KEY;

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
    /// The path that a typed output stores. It is the path of the data when
    /// that path is labelled. Otherwise it is an empty path.
    pub(super) fn output_path(&self) -> Result<crate::output::Path, Error> {
        match &self.path {
            MaybeLabelled::Label(Labelled(paths)) => Ok(paths.to_output_path()?),
            MaybeLabelled::Plain(_) => Ok(crate::output::Path::default()),
        }
    }

    /// Checks that a typed decrypt call has each `expect` that it needs, and
    /// none for a label whose value is in the data. `outer` has the values
    /// that the call gives to `expect`.
    ///
    /// The check reads no value of a record. So it refuses a call for a
    /// sequence that has no record too.
    ///
    /// # Errors
    ///
    /// - [`GivenError::NoValue`] for a value with no `expect`;
    /// - [`GivenError::ExtraValue`] for an `expect` of a label whose value is
    ///   in the data.
    pub(super) fn check_expected_values(&self, outer: &OuterContext) -> Result<(), GivenError> {
        self.expects_each_needed_value(outer)?;
        self.expects_no_stated_label(outer)
    }

    /// Checks that a typed decrypt call has no `expect` for a label whose
    /// value is in the data. `outer` has the values that the call gives to
    /// `expect`.
    ///
    /// The fold compares the label with the value in the data. So the caller
    /// has nothing to add. The same `expect` on a typed call of a static
    /// declaration does not compile.
    ///
    /// # Errors
    ///
    /// [`GivenError::ExtraValue`] for such an `expect`.
    fn expects_no_stated_label(&self, outer: &OuterContext) -> Result<(), GivenError> {
        let partition = self
            .partition
            .as_ref()
            .and_then(MaybeLabelled::stated_label);
        let bind = self.bind.as_ref().and_then(MaybeLabelled::stated_label);
        partition
            .into_iter()
            .chain(bind)
            .find(|key| outer.expects(key))
            .map_or(Ok(()), |key| Err(GivenError::ExtraValue(key)))
    }

    /// Checks that a typed decrypt call has each `expect` that it needs.
    /// `outer` has the values that the call gives to `expect`.
    ///
    /// At decryption, the value of some components comes from the typed
    /// output, and not from the caller. For two of them, the caller must say
    /// the value that it expects, with `expect`:
    ///
    /// - **A `given` label.** At encryption, the caller gives the value. A
    ///   label is also written in the clear, beside the encrypted value. At
    ///   decryption, the value is read from that label. The label is compared
    ///   with the value in `expect`.
    /// - **A partition that a record reads from one of its fields.** At
    ///   decryption, the field of the typed output has the value. The field is
    ///   compared with the value in `expect`. The partition can be a label or
    ///   not.
    ///
    /// With no `expect`, there is nothing to compare. The call would then
    /// decrypt under whatever value the typed output states, such as the ID of
    /// another tenant.
    ///
    /// A bind that a record reads from a field needs no `expect`. Each record
    /// has its own value, so there is no one value to expect.
    ///
    /// # Errors
    ///
    /// [`GivenError::NoValue`] for a value with no `expect`.
    fn expects_each_needed_value(&self, outer: &OuterContext) -> Result<(), GivenError> {
        let partition = self.partition.as_ref().and_then(|partition| {
            let from_a_field = partition.reads_a_field().then_some(TENANT);
            from_a_field.or_else(|| partition.given_label())
        });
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
    /// A component that is read from a field takes no value from the caller.
    /// So this check leaves it out. At decryption, the caller says the tenant
    /// that it expects, with `expect`. The fold compares the tenant of the
    /// record with it: see
    /// [`with_field_values`](RecordBase::with_field_values).
    ///
    /// # Errors
    ///
    /// A [`GivenError`] when the values do not fit these components.
    pub(super) fn check_values(&self, outer: &OuterContext) -> Result<(), GivenError> {
        let outer = outer.clone();
        let (outer, partition) = match &self.partition {
            Some(partition) if partition.reads_a_field() => (outer.without_expected(TENANT), None),
            partition => (outer, partition.clone()),
        };
        let bind = self.bind.clone().filter(|bind| !bind.reads_a_field());
        with_components(outer, partition, bind).map(drop)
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
    /// has the value that the caller gave, the value in the data, or the value
    /// of a field from `fields`.
    ///
    /// # Errors
    ///
    /// - The refusal of a value read from a field;
    /// - an internal error when a segment or a label has no form in an output.
    ///   The reader refuses such data.
    pub(super) fn enclosing_of_a_field(
        self,
        enclosing: ForAField<((), ())>,
        fields: &FieldValues<'_>,
    ) -> EnclosingOrRefusal<crate::output::Path, Vec<DynamicLabel>, ((), ())> {
        let path = self.output_path()?;
        let call = self.with_field_values(enclosing.context, fields)?;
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

    /// Each adapter of a static record adds the value of its component.
    ///
    /// A field in the data refuses a value that the call expects and that no
    /// label takes. So a partition that is not a label is taken out of the
    /// expected values, after its adapter has compared it with them. A label
    /// is compared again in each field, as in a static record.
    fn with_field_values(
        &self,
        outer: OuterContext,
        fields: &FieldValues<'_>,
    ) -> Result<OuterContext, Error> {
        let paths = || Path(record(), self.path.clone());
        let partition = self.partition.as_ref().filter(|part| part.reads_a_field());
        let outer = match partition {
            Some(partition) => {
                let of_rust = adapters::Partition(paths(), partition.clone());
                let outer = of_rust.with_field_values(outer, fields)?;
                match partition.is_a_label() {
                    true => outer,
                    false => outer.without_expected(TENANT),
                }
            }
            None => outer,
        };
        match self.bind.as_ref().filter(|part| part.reads_a_field()) {
            Some(bind) => adapters::Bind(paths(), bind.clone()).with_field_values(outer, fields),
            None => Ok(outer),
        }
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
    use crate::context::{given, label, TenantId, UniqueId};
    use crate::dynamic::NotDynamic;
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
                .enclosing_of_a_field(call, &FieldValues::none())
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

    mod given_a_partition_and_a_bind_that_are_read_from_fields {
        use super::*;
        use crate::context::{from_field, FieldValue};
        use crate::dynamic::declaration::context::from_field::DynamicFromField;
        use crate::dynamic::declaration::context::given::MaybeGiven;
        use crate::encrypt::StatedPlaintext;
        use crate::tests::pair;

        /// A component that is read from the field `name`, a `u64`.
        fn read<P>(name: &str, labelled: bool) -> Option<MaybeLabelled<MaybeGiven<P>>> {
            DynamicFromField::of(name.to_owned(), StatedPlaintext::of::<u64>())
                .map(|field| MaybeLabelled::new(MaybeGiven::FromField(field), labelled))
        }

        /// A record that reads its tenant from `tenant` and its bind from
        /// `id`. Each is a label when `labelled`.
        fn of_the_data(labelled: bool) -> Components {
            Components {
                partition: read("tenant", labelled),
                bind: read("id", labelled),
                ..components(json!({ "path": ["users"] }))
            }
        }

        /// The values of the fields: the tenant 42 and the row 9.
        fn fields() -> FieldValues<'static> {
            FieldValues::none()
                .with_field("tenant", FieldValue::staged(true, &42u64))
                .with_field("id", FieldValue::staged(true, &9u64))
        }

        fn tenant(id: u64) -> ContextPiece<'static> {
            pair(text("tenant_id"), ContextPiece::U64(id))
        }

        /// The outer context of a decrypt call that expects the tenant `id`.
        fn expecting(id: u64) -> OuterContext {
            OuterContext::empty().at_decryption().expecting(tenant(id))
        }

        #[test]
        fn gives_a_field_the_context_of_the_static_record() {
            let in_rust = || {
                Bind(
                    Partition(
                        Path(record(), segment!("users")),
                        label(from_field::<TenantId<u64>>("tenant")),
                    ),
                    label(from_field::<UniqueId<u64>>("id")),
                )
            };
            let of_rust = in_rust()
                .with_field_values(OuterContext::empty(), &fields())
                .map(|outer| in_rust().for_a_field(outer));
            let of_data = of_the_data(true)
                .with_field_values(OuterContext::empty(), &fields())
                .map(|outer| of_the_data(true).for_a_field(outer));

            let parts = |outer: OuterContext| (outer.ciphertext(), outer.labels());
            assert_eq!(
                of_data.map(parts).ok(),
                of_rust.map(parts).ok(),
                "the context and the labels should agree"
            );
        }

        #[test]
        fn stores_a_label_with_the_value_of_the_field() {
            let call = EnclosingContext::of_the_call(OuterContext::empty(), (), ());

            let labels = of_the_data(true)
                .enclosing_of_a_field(call, &fields())
                .map(|(_, labels, _)| labels);

            let keys = labels.map(|labels| labels.iter().map(DynamicLabel::key).collect());
            assert_eq!(
                keys.ok(),
                Some(vec!["tenant_id", "unique_id"]),
                "the record should store both labels"
            );
        }

        #[test]
        fn takes_no_value_from_the_caller() {
            for labelled in [false, true] {
                let data = of_the_data(labelled);

                assert_eq!(
                    data.check_values(&OuterContext::empty()),
                    Ok(()),
                    "the fields have the values"
                );
                assert_eq!(
                    data.check_values(&of_a_call()),
                    Err(GivenError::ExtraValue("unique_id")),
                    "a value of the call has no place"
                );
            }
        }

        #[test]
        fn takes_an_expected_tenant_and_no_expected_row() {
            let row = pair(text("unique_id"), ContextPiece::U64(9));

            for labelled in [false, true] {
                let data = of_the_data(labelled);

                assert_eq!(
                    data.check_values(&expecting(42)),
                    Ok(()),
                    "the fold compares the tenant"
                );
                assert_eq!(
                    data.check_values(&expecting(42).expecting(row.clone())),
                    Err(GivenError::ExtraValue("unique_id")),
                    "each record has its own row"
                );
            }
        }

        #[test]
        fn takes_any_tenant_and_no_acceptance_of_any_row() {
            let any = |key| OuterContext::empty().at_decryption().accepting_any(key);

            for labelled in [false, true] {
                let data = of_the_data(labelled);

                assert_eq!(
                    data.check_expected_values(&any("tenant_id")),
                    Ok(()),
                    "the call accepts any tenant"
                );
                assert_eq!(
                    data.check_values(&any("tenant_id")),
                    Ok(()),
                    "the fold reads the tenant"
                );
                assert_eq!(
                    data.check_values(&any("unique_id")),
                    Err(GivenError::ExtraValue("unique_id")),
                    "each record has its own row"
                );
            }
        }

        #[test]
        fn needs_an_expected_tenant_with_no_record_to_read() {
            for labelled in [false, true] {
                let data = of_the_data(labelled);

                assert_eq!(
                    data.check_expected_values(&OuterContext::empty().at_decryption()),
                    Err(GivenError::NoValue("tenant_id")),
                    "the call expects no tenant"
                );
                assert_eq!(
                    data.check_expected_values(&expecting(42)),
                    Ok(()),
                    "the call expects a tenant, and the bind needs no `expect`"
                );
            }
        }

        #[test]
        fn needs_no_expected_value_for_a_bind() {
            for labelled in [false, true] {
                let data = Components {
                    partition: None,
                    ..of_the_data(labelled)
                };

                assert_eq!(
                    data.check_expected_values(&OuterContext::empty().at_decryption()),
                    Ok(()),
                    "each record has its own row"
                );
            }
        }

        #[test]
        fn refuses_another_tenant_and_no_tenant_at_decryption() {
            for labelled in [false, true] {
                let refused = |outer: OuterContext| {
                    let outer = of_the_data(labelled).with_field_values(outer, &fields());
                    outer.and_then(|outer| outer.check_refusal())
                };

                assert!(refused(expecting(42)).is_ok(), "the tenant of the record");
                for outer in [expecting(43), OuterContext::empty().at_decryption()] {
                    assert!(
                        matches!(refused(outer), Err(Error::ContextMismatch { .. })),
                        "the call should expect the tenant of the record"
                    );
                }
            }
        }

        #[test]
        fn leaves_the_expected_tenant_for_a_label_only() {
            for labelled in [false, true] {
                let outer = of_the_data(labelled).with_field_values(expecting(42), &fields());

                assert_eq!(
                    outer.ok().map(|outer| outer.expects("tenant_id")),
                    Some(labelled),
                    "a partition that is not a label has been compared"
                );
            }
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
                data.check_expected_values(&OuterContext::empty()),
                missing,
                "the call expects no tenant"
            );
            assert_eq!(
                data.check_expected_values(&expecting),
                Ok(()),
                "the call expects the tenant"
            );
        }
    }

    mod given_a_label_with_its_value_in_the_data {
        use super::*;
        use crate::tests::pair;

        /// A partition and a bind with their values in the data. Each is a
        /// label when `labelled`.
        fn of_the_data(labelled: bool) -> Components {
            let component = |value| match labelled {
                true => json!({ "label": value }),
                false => value,
            };
            components(json!({
                "path": ["users"],
                "partition": component(json!({ "tenant_id": 42 })),
                "bind": component(json!({ "unique_id": 9 })),
            }))
        }

        fn at_decryption() -> OuterContext {
            OuterContext::empty().at_decryption()
        }

        #[test]
        fn takes_no_expected_value_and_no_any() {
            for (key, id) in [("tenant_id", 42), ("unique_id", 9)] {
                let of_the_value =
                    at_decryption().expecting(pair(text(key), ContextPiece::U64(id)));

                for outer in [of_the_value, at_decryption().accepting_any(key)] {
                    assert_eq!(
                        of_the_data(true).check_expected_values(&outer),
                        Err(GivenError::ExtraValue(key)),
                        "the data has the value of `{key}`"
                    );
                }
            }
        }

        #[test]
        fn needs_no_expected_value() {
            assert_eq!(
                of_the_data(true).check_expected_values(&at_decryption()),
                Ok(()),
                "the fold compares each label with the data"
            );
        }

        /// The check of the values refuses this call, on both routes.
        #[test]
        fn is_left_to_the_check_of_the_values_when_it_is_not_a_label() {
            let outer = at_decryption().accepting_any("tenant_id");

            assert_eq!(of_the_data(false).check_expected_values(&outer), Ok(()));
            assert_eq!(
                of_the_data(false).check_values(&outer),
                Err(GivenError::ExtraValue("tenant_id")),
                "the partition is not a label"
            );
        }

        /// The call of the tree route does not run the check of the `expect`s.
        #[test]
        fn passes_the_check_of_the_values_with_an_expected_value() {
            assert_eq!(
                of_the_data(true).check_values(&at_decryption().accepting_any("tenant_id")),
                Ok(()),
                "the partition is a label"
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
