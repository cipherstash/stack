//! [`EqlTargets`] gives the EQL types to Stack Encrypt. This module also
//! has the two conversions that `EqlTargets` uses.
//!
//! This module is private. Readers of the published docs only read the
//! documentation on `EqlTargets`.

use stack_encrypt::context::DeclaredContext;
use stack_encrypt::dynamic::{
    self,
    frame::{Frame, OwnedFrame},
    TargetDescriptor, TargetOptions, TargetResolver,
};
use stack_encrypt::target::IndexSpec;
use stack_encrypt::{KeysetCipher, Label, Pending, StackCipher};

use super::targets::{self, decrypt_under, encrypt_under, query_under, Target, TargetError};
use crate::Identifier;

/// Gives Stack Encrypt every EQL type that this crate defines.
///
/// The dynamic interface of Stack Encrypt runs a plan that arrives as
/// data. A field of that plan can name an EQL type, such as `"TextEq"`.
/// Stack Encrypt does not depend on this crate, so your program passes the
/// EQL types to Stack Encrypt through a [`TargetResolver`]. `EqlTargets`
/// is that resolver.
///
/// `EqlTargets` lists every type in [`targets`](super::targets::targets).
/// For a type that a plan names, `EqlTargets` runs the type as
/// [`encrypt_with`](super::targets::encrypt_with),
/// [`decrypt`](super::targets::decrypt) and
/// [`query`](super::targets::query) do, under the field's label and then
/// the scopes and the bindings of the plan. The EQL value stores the
/// label's column alone.
///
/// Pass `&EqlTargets` wherever the dynamic interface accepts a resolver,
/// such as `stack_encrypt::dynamic::record::Plan::from_frame_with`.
///
/// ```
/// use eql_bindings::encryption::EqlTargets;
/// use stack_encrypt::dynamic::TargetResolver;
///
/// let text_eq = EqlTargets.resolve("TextEq")?;
/// assert_eq!(text_eq.sql_domain, "public.eql_v4_text_eq");
/// assert_eq!(text_eq.indexes, ["eq"]);
/// # Ok::<(), stack_encrypt::dynamic::TargetError>(())
/// ```
///
/// Stack Encrypt passes the resolver a type's name and a field's label,
/// and never the field's name. An error from the resolver therefore has
/// an empty field name, and Stack Encrypt adds the name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EqlTargets;

impl TargetResolver for EqlTargets {
    fn targets(&self) -> Vec<TargetDescriptor> {
        targets::targets()
            .iter()
            .map(TargetDescriptor::from)
            .collect()
    }

    fn encrypt<'a, K: 'static>(
        &self,
        name: &str,
        options: Option<&TargetOptions>,
        keyset: &'a KeysetCipher<'_, K>,
        label: &Label,
        parts: &DeclaredContext,
        plaintext: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, dynamic::TargetError> {
        Ok(encrypt_under(
            name, options, keyset, label, parts, plaintext,
        )?)
    }

    fn decrypt<'a, K: 'static>(
        &self,
        name: &str,
        cipher: &'a StackCipher<K>,
        label: &Label,
        parts: &DeclaredContext,
        stored: &[u8],
    ) -> Result<Pending<'a, OwnedFrame, K>, dynamic::TargetError> {
        Ok(decrypt_under(name, cipher, label, parts, stored)?)
    }

    fn query<'a, K: 'static>(
        &self,
        name: &str,
        index: &IndexSpec,
        keyset: &'a KeysetCipher<'_, K>,
        label: &Label,
        scopes: &DeclaredContext,
        plaintext: Frame<'_>,
    ) -> Result<Pending<'a, Vec<u8>, K>, dynamic::TargetError> {
        Ok(query_under(name, index, keyset, label, scopes, plaintext)?)
    }
}

/// Converts a row of the target table to the descriptor that Stack
/// Encrypt uses. The row and the descriptor have the same wire format.
///
/// The descriptor also contains three things that Stack Encrypt needs and
/// the wire format leaves out:
///
/// - The match options, for a type with a match index. Stack Encrypt runs
///   `matches` through the type only when the descriptor has them.
/// - The three query domains, for a type that stores a JSON document. An
///   ordering at a path uses the leaf domain. `element_match` uses the
///   elements domain. `match` uses the predicate domain.
/// - Whether the query twin carries the term of every index the type
///   carries. Stack Encrypt then refuses a query for what any of those
///   indexes refuses, before any term is derived.
impl From<&Target> for TargetDescriptor {
    fn from(target: &Target) -> Self {
        let mut descriptor = TargetDescriptor::new(
            target.name,
            target.family,
            target.suffix,
            target.plaintext,
            target.sql_domain,
            target.indexes.iter().map(|key| (*key).to_owned()).collect(),
            target.query.map(str::to_owned),
            target.query_sql_domain.map(str::to_owned),
            target.producible,
            target.reason.map(str::to_owned),
        );
        if let Some(options) = target.match_options() {
            descriptor = descriptor.with_match_options(options);
        }
        if let Some(domain) = target.leaf_query_sql_domain() {
            descriptor = descriptor.with_leaf_query_sql_domain(domain);
        }
        if let Some(domain) = target.elements_query_sql_domain() {
            descriptor = descriptor.with_elements_query_sql_domain(domain);
        }
        if let Some(domain) = target.predicate_query_sql_domain() {
            descriptor = descriptor.with_predicate_query_sql_domain(domain);
        }
        if target.query_carries_every_term() {
            descriptor = descriptor.with_query_carrying_every_term();
        }
        descriptor
    }
}

/// Converts an error of this crate to the error type of Stack Encrypt.
///
/// The field name is left empty. Stack Encrypt adds the name, because the
/// resolver never receives it.
///
/// No variant contains any byte of a plaintext or of a stored value:
///
/// - For a value that is not a JSON document, the error keeps the code
///   that Stack Encrypt gave for the fault.
/// - For a stored value that does not parse, the error keeps the kind and
///   position that the parser reported, and drops the parser's message.
///   `serde_json` quotes the input it refused in that message, and the
///   input is stored ciphertext.
impl From<TargetError> for dynamic::TargetError {
    fn from(error: TargetError) -> Self {
        match error {
            TargetError::Unknown { name } => Self::Unknown { name },
            TargetError::Unproducible { name, reason } => Self::Unproducible {
                name: name.to_owned(),
                reason: reason.to_owned(),
            },
            TargetError::NoQuery { name } => Self::NoQuery {
                name: name.to_owned(),
            },
            TargetError::Context { label } => Self::Column {
                name: String::new(),
                label,
                reason: format!(
                    "an EQL column is a two-segment label, table and column, each at most {} bytes",
                    Identifier::MAX_NAME_BYTES
                ),
            },
            TargetError::Plaintext {
                target,
                expected,
                found,
            } => Self::Plaintext {
                name: String::new(),
                target: target.to_owned(),
                expected: Some(expected),
                found,
            },
            TargetError::Json { target, source } => Self::Json {
                name: String::new(),
                target: target.to_owned(),
                reason: source.code(),
            },
            TargetError::Stored { target, source } => Self::Stored {
                name: String::new(),
                target: target.to_owned(),
                reason: stack_encrypt::diagnostic::describe_json_error(&source),
            },
            // Stack Encrypt refuses each of these before it calls the
            // resolver:
            //
            // - Stack Encrypt derives the queries of a document itself.
            // - Stack Encrypt only asks for a query through an index that
            //   the type has.
            // - Stack Encrypt refuses options on a type with no JSON index
            //   when it builds the plan.
            //
            // If the resolver returns one of these, the fault is in Stack
            // Encrypt, not in the caller's input. The match names each
            // variant, so that a variant added later does not compile
            // until someone decides where it goes.
            error @ (TargetError::DocumentQuery { .. }
            | TargetError::NoIndex { .. }
            | TargetError::Options { .. }) => Self::Other(Box::new(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stack_encrypt::dynamic::{record, Op, ValueKind};
    use stack_encrypt::AsProtectedRef as _;

    /// The resolver lists one type for each row of the target table, in
    /// the table's order. The table is generated from the catalog, and
    /// `tests/catalog_parity.rs` holds it to the catalog.
    #[test]
    fn the_resolver_lists_the_target_table() {
        let listed: Vec<String> = EqlTargets.targets().into_iter().map(|t| t.name).collect();
        let table: Vec<&str> = targets::targets().iter().map(|t| t.name).collect();
        assert!(!table.is_empty(), "the catalog has types");
        assert_eq!(listed, table);
    }

    /// Each descriptor has its row's values, and serializes to the row's
    /// wire form with the engine's `operators` key added.
    #[test]
    fn a_descriptor_has_its_rows_values() {
        for (row, descriptor) in targets::targets().iter().zip(EqlTargets.targets()) {
            assert_eq!(descriptor.plaintext, row.plaintext, "{}", row.name);
            assert_eq!(descriptor.producible, row.producible, "{}", row.name);
            assert_eq!(
                descriptor.match_options.is_some(),
                row.indexes.contains(&"match"),
                "{}: match options exactly where there is a match index",
                row.name
            );
            let mut wire = serde_json::to_value(&descriptor).unwrap();
            let operators = wire.as_object_mut().unwrap().remove("operators");
            assert!(operators.is_some(), "{}", row.name);
            assert_eq!(wire, serde_json::to_value(row).unwrap(), "{}", row.name);
        }
    }

    #[test]
    fn the_resolver_resolves_a_producible_type_and_refuses_the_rest() {
        let text_eq = EqlTargets.resolve("TextEq").unwrap();
        assert_eq!(text_eq.plaintext, Some(ValueKind::String));
        assert_eq!(text_eq.indexes, ["eq"]);
        assert_eq!(text_eq.query.as_deref(), Some("TextEqQuery"));
        // The storage-only document: a `json` field, with no index and no
        // query.
        let json = EqlTargets.resolve("Json").unwrap();
        assert_eq!(json.plaintext, Some(ValueKind::Json));
        assert!(json.indexes.is_empty());
        assert_eq!(json.query, None);
        assert!(matches!(
            EqlTargets.resolve("Nope"),
            Err(dynamic::TargetError::Unknown { .. })
        ));
    }

    /// The JSON document names its three query domains, so the engine
    /// offers the orderings at a path, `element_match` and `match`.
    #[test]
    fn a_document_names_the_leaf_element_and_predicate_domains() {
        let document = EqlTargets.resolve("JsonSearch").unwrap();
        assert_eq!(
            document.leaf_query_sql_domain.as_deref(),
            Some("eql_v4.query_json_leaf")
        );
        assert_eq!(
            document.elements_query_sql_domain.as_deref(),
            Some("eql_v4.query_json_elements")
        );
        assert_eq!(
            document.predicate_query_sql_domain.as_deref(),
            Some("eql_v4.query_json_predicate")
        );
        assert!(document.operators().contains(&Op::Match));
        // The operators a field answers: the orderings and `element_match`
        // only where it orders a path, and `match` on every field.
        let field_operators = |ordered: &[&str]| {
            let wire = serde_json::json!({
                "profile": {
                    "context": ["users", "profile"],
                    "type": "json",
                    "null": "sql",
                    "target": {"name": "JsonSearch", "options": {"ordered": ordered}}
                }
            });
            let frame = dynamic::frame::serde::to_vec(&wire).expect("plan frame");
            let plan =
                record::Plan::from_frame_with(frame.as_protected_ref(), &EqlTargets).expect("plan");
            dynamic::field_operators(&plan, "profile", &EqlTargets)
                .expect("operators")
                .into_iter()
                .map(|(op, _)| op)
                .collect::<Vec<_>>()
        };
        let ordered = field_operators(&["$.contacts[*].relationship"]);
        for present in [Op::ElementMatch, Op::Match] {
            assert!(ordered.contains(&present), "{present:?}: {ordered:?}");
        }
        let unordered = field_operators(&[]);
        assert!(unordered.contains(&Op::Match), "{unordered:?}");
        assert!(!unordered.contains(&Op::ElementMatch), "{unordered:?}");
    }

    #[test]
    fn a_refusal_converts_with_the_field_name_left_to_the_engine() {
        assert!(matches!(
            dynamic::TargetError::from(TargetError::Context {
                label: "tenant/users/email".into()
            }),
            dynamic::TargetError::Column { name, label, .. }
                if name.is_empty() && label == "tenant/users/email"
        ));
        // A two-segment label is refused too when a name is longer than
        // PostgreSQL's limit, so the reason names the limit as well.
        let long = "a".repeat(Identifier::MAX_NAME_BYTES + 1);
        let label = Label::new(&["users", long.as_str()]).unwrap();
        let refusal = Identifier::from_label(&label).unwrap_err();
        assert!(matches!(
            dynamic::TargetError::from(refusal),
            dynamic::TargetError::Column { reason, .. } if reason ==
                "an EQL column is a two-segment label, table and column, each at most 63 bytes"
        ));
        assert!(matches!(
            dynamic::TargetError::from(TargetError::Plaintext {
                target: "TextEq",
                expected: ValueKind::String,
                found: Some(ValueKind::UInt64),
            }),
            dynamic::TargetError::Plaintext {
                target,
                expected: Some(ValueKind::String),
                found: Some(ValueKind::UInt64),
                ..
            } if target == "TextEq"
        ));
        assert!(matches!(
            dynamic::TargetError::from(TargetError::Unknown { name: "Nope".into() }),
            dynamic::TargetError::Unknown { name } if name == "Nope"
        ));
        assert!(matches!(
            dynamic::TargetError::from(TargetError::NoQuery { name: "Text" }),
            dynamic::TargetError::NoQuery { name } if name == "Text"
        ));
        assert!(matches!(
            dynamic::TargetError::from(TargetError::Unproducible {
                name: "Waiting",
                reason: "not yet",
            }),
            dynamic::TargetError::Unproducible { name, reason }
                if name == "Waiting" && reason == "not yet"
        ));
        // A value that is not a document keeps the engine's code, and no
        // byte of the value.
        let Err(source) = dynamic::read_json(OwnedFrame::of(r#"{"secret": "#).unwrap().frame())
        else {
            panic!("the text is not a JSON document");
        };
        let code = source.code();
        let error = dynamic::TargetError::from(TargetError::Json {
            target: "JsonSearch",
            source,
        });
        assert!(matches!(
            &error,
            dynamic::TargetError::Json { name, target, reason }
                if name.is_empty() && target == "JsonSearch" && *reason == code
        ));
        let shown = format!("{error} {:?}", stack_encrypt::ErrorPayload::payload(&error));
        assert!(!shown.contains("secret"), "{shown}");
        // The engine refuses these three before it calls the resolver, so
        // reaching one is the engine's failure, not the caller's input.
        for refusal in [
            TargetError::NoIndex {
                name: "TextEq",
                index: "ope",
            },
            TargetError::DocumentQuery { name: "JsonSearch" },
            TargetError::Options { name: "TextEq" },
        ] {
            assert!(matches!(
                dynamic::TargetError::from(refusal),
                dynamic::TargetError::Other(_)
            ));
        }
    }

    /// Why `Options` converts to `Other`: the engine refuses options on a
    /// type with no JSON index when it builds the plan, so the resolver is
    /// never asked to encrypt under them.
    #[test]
    fn the_engine_refuses_options_on_a_type_without_a_json_index() {
        let wire = serde_json::json!({
            "email": {
                "context": ["users", "email"],
                "target": {"name": "TextEq", "options": {"ordered": []}}
            }
        });
        let frame = dynamic::frame::serde::to_vec(&wire).expect("plan frame");
        let error =
            record::Plan::from_frame_with(frame.as_protected_ref(), &EqlTargets).unwrap_err();
        assert_eq!(
            error.reason(),
            Some(dynamic::Reason::TargetOptions),
            "{error:?}"
        );
    }

    /// `serde_json` quotes the value it refused, and a stored EQL value
    /// holds ciphertext and index terms. Only the error's kind and position
    /// cross.
    #[test]
    fn a_stored_value_that_does_not_parse_quotes_none_of_it() {
        let source = serde_json::from_str::<u8>(r#""marker-ciphertext""#).unwrap_err();
        let error = dynamic::TargetError::from(TargetError::Stored {
            target: "TextEq",
            source,
        });
        let dynamic::TargetError::Stored { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(reason, "unexpected data at line 1 column 19");
        let shown = format!("{error} {:?}", stack_encrypt::ErrorPayload::payload(&error));
        assert!(!shown.contains("marker"), "{shown}");
    }
}
