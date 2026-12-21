//! Classification of the derive input into the record it describes.

use proc_macro2::{Span, TokenStream};
use quote::{quote, quote_spanned, ToTokens};
use syn::spanned::Spanned;
use syn::{
    parse_quote, Data, DeriveInput, Expr, Fields, Generics, Ident, Lifetime, LitStr, Member, Path,
    PathArguments, Result, Type,
};

use crate::attrs::{ContainerAttrs, FieldAttrs, JsonAttr};
use crate::json_paths::AccessorNames;
use crate::names::Names;

/// One field of a record.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Field {
    /// How the field is reached (`name` or `0`); usable in a struct literal
    /// either way (`Self { 0: value }` is legal Rust).
    pub(crate) member: Member,
    /// A local binding name, unique per field, for the generated bodies.
    pub(crate) local: Ident,
    pub(crate) ty: Type,
    pub(crate) kind: Kind,
    /// `#[stash(decrypt)]`: decryption opens this field.
    pub(crate) decrypt: bool,
}

/// How a field gets its value when the record is encrypted.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Kind {
    /// Derived from the source through the field type's own `EncryptTarget`.
    Derived {
        /// With `struct = ..`: the plaintext field this one is derived from
        /// and the context it is keyed under, which come together. `None`
        /// for every field of a `plaintext` record: it is derived from the
        /// whole value, under the caller's context.
        by_field: Option<ByField>,
    },
    /// Not derived: `Default::default()` or the given expression.
    Default(Option<Expr>),
    Context,
    /// `#[stash(passthrough)]`, on a field of a `struct = ..` record with the
    /// owned derives. The plaintext field `from` is moved into the record as
    /// it is, and moved back on decryption. It is not encrypted and not
    /// authenticated.
    Passthrough {
        /// The plaintext field that is carried through. This is the field's
        /// own name, or the field that `#[stash(from = field)]` names.
        from: Member,
    },
}

/// What a field of a `struct = ..` derive has and a field of a `plaintext`
/// record does not: a plaintext field to be derived from, and a context of
/// its own.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct ByField {
    /// The plaintext field this one is derived from — its own name, or the
    /// `#[stash(from = field)]` override.
    pub(crate) from: Member,
    /// The `(prefix, segment)` pair it is derived under, extended by a
    /// context the caller passes.
    pub(crate) context: OwnContext,
    /// `#[stash(query = T)]`: the type a query of the field takes, for its
    /// field reference.
    pub(crate) query: Option<Type>,
    /// `#[stash(json(..))]`: the JSON index's options the field is sealed
    /// and queried under.
    pub(crate) json: Option<Box<JsonAttr>>,
}

impl Field {
    pub(crate) fn is_derived(&self) -> bool {
        matches!(self.kind, Kind::Derived { .. })
    }

    pub(crate) fn is_passthrough(&self) -> bool {
        matches!(self.kind, Kind::Passthrough { .. })
    }

    /// The `from` member, if this is a derived or passthrough field with one.
    pub(crate) fn from(&self) -> Option<&Member> {
        match &self.kind {
            Kind::Derived { by_field } => by_field.as_ref().map(|by_field| &by_field.from),
            Kind::Passthrough { from } => Some(from),
            Kind::Default(_) | Kind::Context => None,
        }
    }

    /// How this derived field gets its context — the one classification both
    /// derives project their where clauses and bodies from.
    ///
    /// Every field of a `struct` derive has a context of its own, the one the
    /// derive infers: it is derived under it as it is when the caller passes
    /// `()`, and under it *extended* with the caller's (`(("users", "age"), id)`)
    /// when the caller passes a `NonEmpty<_>`. Every field of a `plaintext`
    /// record has none and is handed the caller's context as it is (a
    /// record of one value has one context source), and its type decides what
    /// that means: a record field composes it with its own contexts; a leaf
    /// accepts it only as a `NonEmpty<_>`.
    ///
    /// Only called for derived fields: a `default` field is not derived from
    /// the source and is never handed a context at all.
    pub(crate) fn field_context(&self) -> FieldContext<'_> {
        match &self.kind {
            Kind::Derived {
                by_field: Some(by_field),
            } => FieldContext::Own(&by_field.context),
            Kind::Derived { by_field: None } => FieldContext::Caller,
            Kind::Default(_) | Kind::Context | Kind::Passthrough { .. } => {
                unreachable!("a `default` or `passthrough` field has no context")
            }
        }
    }
}

/// A derived field's own context, which only a `struct` derive's fields
/// have: the pair (container `scope`, segment), two parts, so it
/// renders `prefix/field` without the field name having to be joined into,
/// or kept out of, a string. The segment is the plaintext field's name or
/// the field's `identity`. The derive knows no tables; a consumer
/// whose prefix is a table gets EQL's `(table, column)` shape from it.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct OwnContext {
    pub(crate) prefix: LitStr,
    pub(crate) field: LitStr,
}
impl OwnContext {
    /// The `NonEmpty` the derive hands `under`.
    fn expr(&self, krate: &Path) -> TokenStream {
        let Self { prefix, field } = self;
        quote!(#krate::__private::nonempty!(#prefix).with(#field))
    }
}

/// Where a derived field's context comes from. See [`Field::field_context`].
#[cfg_attr(test, derive(Debug))]
pub(crate) enum FieldContext<'a> {
    /// A context of the field's own, the `(prefix, field)` pair a `struct`
    /// derive infers: as it is under `()`, extended with the caller's
    /// context under `NonEmpty<_>`.
    Own(&'a OwnContext),
    /// No context of its own: handed the caller's as it is — `()`, or the
    /// record's associated context.
    Caller,
}

/// The record a derive input describes.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Record {
    pub(crate) krate: Path,
    /// The plaintext types, one impl each; empty means one impl generic over
    /// the plaintext. Exactly one for a `struct = ..` derive.
    pub(crate) plaintexts: Vec<Type>,
    /// `struct = ..`: the plaintext is encrypted field by field, every
    /// derived field from one field of it (`Field::from`).
    pub(crate) by_field: bool,
    /// `context_type = ..`: what the caller passes, in place of the
    /// `CallerContext` a record whose fields take the caller's context
    /// declares by default.
    pub(crate) context_type: Option<Type>,
    /// The scope and the binding a `struct = ..` record lists beside its
    /// name, each supplied by the caller or stored in the row.
    pub(crate) parts: Parts,
    pub(crate) fields: Vec<Field>,
    /// The names that the derives write into the scope of the record.
    pub(crate) written: Written,
}

/// The names that the derives write into the scope of the record: generic
/// parameters, a lifetime, and bindings. Each one is a name that the input
/// does not use, as [`Names`] picks it. The comment of each field gives the
/// name when the input does not use it.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Written {
    /// The plaintext type of a generic `DecryptSource` impl: `__P`.
    pub(crate) plaintext: Ident,
    /// The type of the context that `DecryptField` is given: `__Ctx`.
    pub(crate) field_context: Ident,
    /// The key source of an encryption or a decryption: `__K`.
    pub(crate) key_source: Ident,
    /// The plaintext type of a generic `EncryptTarget` impl: `__S`.
    pub(crate) source: Ident,
    /// The type that `query = ..` names: `__V`.
    pub(crate) query: Ident,
    /// The type of the plaintext field that `query = ..` is checked
    /// against: `__F`.
    pub(crate) query_field: Ident,
    /// The function that checks `query = ..` against the plaintext field:
    /// `__query_field`.
    pub(crate) query_check: Ident,
    /// The lifetime of an encryption: `'__source`.
    pub(crate) source_lifetime: Lifetime,
    /// The plaintext, in a closure of an encryption: `__source`.
    pub(crate) source_value: Ident,
    /// The parts of a struct that a `split` has not given out yet:
    /// `__parts`.
    pub(crate) parts: Ident,
    /// The context of a decryption: `__context`.
    pub(crate) context: Ident,
    /// The context that `DecryptField` is given, and the context that a
    /// check of the stored context gives: `context`.
    pub(crate) given_context: Ident,
    /// The error of a check of the context: `error`.
    pub(crate) context_error: Ident,
    /// The description of a record before its indexes are checked:
    /// `__described`.
    pub(crate) described: Ident,
    /// The error of a check of the indexes: `__error`.
    pub(crate) index_error: Ident,
    /// The indexes of a record: `__indexes`.
    pub(crate) indexes: Ident,
    /// The context that a record stores: `__stored`.
    pub(crate) stored: Ident,
    /// The count of the decryptable fields: `__decryptable`.
    pub(crate) decryptable: Ident,
    /// The ordered paths of a JSON field: `paths`.
    pub(crate) json_paths: Ident,
    /// The options of a JSON field: `options`.
    pub(crate) json_options: Ident,
    /// The names that the accessors of declared JSON paths write.
    pub(crate) accessors: AccessorNames,
    names: Names,
}

impl Written {
    /// The names that the derives write, for an input with these
    /// identifiers.
    fn of(names: Names) -> Self {
        Self {
            plaintext: names.ident("__P"),
            field_context: names.ident("__Ctx"),
            key_source: names.ident("__K"),
            source: names.ident("__S"),
            query: names.ident("__V"),
            query_field: names.ident("__F"),
            query_check: names.ident("__query_field"),
            source_lifetime: names.lifetime("__source"),
            source_value: names.ident("__source"),
            parts: names.ident("__parts"),
            context: names.ident("__context"),
            given_context: names.ident("context"),
            context_error: names.ident("error"),
            described: names.ident("__described"),
            index_error: names.ident("__error"),
            indexes: names.ident("__indexes"),
            stored: names.ident("__stored"),
            decryptable: names.ident("__decryptable"),
            json_paths: names.ident("paths"),
            json_options: names.ident("options"),
            accessors: AccessorNames::of(&names),
            names,
        }
    }

    /// The binding of the field at `index`: `__field_0`.
    pub(crate) fn field_binding(&self, index: usize) -> Ident {
        self.names.indexed("__field", index)
    }

    /// The binding of the group of fields at `index` that a decryption
    /// opens: `__group_0`.
    pub(crate) fn group_binding(&self, index: usize) -> Ident {
        self.names.indexed("__group", index)
    }

    /// The binding of the field at `index` that a decryption may open:
    /// `__candidate_0`.
    pub(crate) fn candidate_binding(&self, index: usize) -> Ident {
        self.names.indexed("__candidate", index)
    }
}

/// The parts a record lists with `scope(..)` and `bind(..)`.
#[derive(Default)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct Parts {
    /// `scope(tenant: u64)`: the caller's scope, by name and type.
    pub(crate) caller_scope: Option<(Ident, Type)>,
    /// `scope(field = "tenant")`: the stored scope, as the record field
    /// that stores it and the plaintext field it comes from.
    pub(crate) stored_scope: Option<StoredPart>,
    /// `bind(row: u128)`: the caller's binding, by name and type.
    pub(crate) caller_bind: Option<(Ident, Type)>,
    /// `bind(field = "id")`: the stored binding.
    pub(crate) stored_bind: Option<StoredPart>,
}

/// A part stored in the row: the `passthrough` field of the record that
/// holds it, the plaintext field it is read from, and its type.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct StoredPart {
    /// The record field.
    pub(crate) member: Member,
    /// The plaintext field.
    pub(crate) from: Member,
    /// The name shown in `contexts()`: the plaintext field's name.
    pub(crate) name: String,
    pub(crate) ty: Type,
}

impl Parts {
    /// Whether the record lists any part.
    pub(crate) fn any(&self) -> bool {
        self.caller_scope.is_some()
            || self.stored_scope.is_some()
            || self.caller_bind.is_some()
            || self.stored_bind.is_some()
    }
    /// Whether the caller supplies a part on every call.
    pub(crate) fn caller_any(&self) -> bool {
        self.caller_scope.is_some() || self.caller_bind.is_some()
    }
    /// Whether a part is stored in the row.
    pub(crate) fn stored_any(&self) -> bool {
        self.stored_scope.is_some() || self.stored_bind.is_some()
    }
}

/// Resolve `scope(field = "..")` or `bind(field = "..")` to the record's
/// `passthrough` field derived from that plaintext field.
fn stored_part(kind: &str, field: &LitStr, fields: &[Field]) -> Result<StoredPart> {
    let wanted = field.value();
    let found = fields.iter().find(|f| {
        f.is_passthrough()
            && f.from()
                .is_some_and(|from| from.to_token_stream().to_string() == wanted)
    });
    match found {
        Some(f) => Ok(StoredPart {
            member: f.member.clone(),
            from: f
                .from()
                .cloned()
                .unwrap_or_else(|| unreachable!("a passthrough has a `from`")),
            name: wanted,
            ty: f.ty.clone(),
        }),
        None => Err(syn::Error::new(
            field.span(),
            format!(
                "`{kind}(field = \"{wanted}\")` names a part stored in the row, so the record \
                 needs a `#[stash(passthrough)]` field derived from the plaintext field `{wanted}`"
            ),
        )),
    }
}

impl Record {
    /// The fields that are derived from the plaintext, in declaration order.
    pub(crate) fn derived(&self) -> Vec<&Field> {
        self.fields.iter().filter(|f| f.is_derived()).collect()
    }

    pub(crate) fn parse(input: &DeriveInput) -> Result<Self> {
        let attrs = ContainerAttrs::parse(&input.attrs)?;

        let data = match &input.data {
            Data::Struct(data) => data,
            Data::Enum(_) => return Err(syn::Error::new_spanned(
                &input.ident,
                "EncryptTarget/DecryptSource cannot be derived for enums: a record is a fixed set of \
                     fields derived from one source, and a variant choice has no field to be \
                     derived into. Model the choice explicitly instead, e.g. as a struct of \
                     `Option` fields.",
            )),
            Data::Union(_) => {
                return Err(syn::Error::new_spanned(
                    &input.ident,
                    "EncryptTarget/DecryptSource cannot be derived for unions",
                ))
            }
        };

        // `ContainerAttrs::parse` has established that `scope` is present
        // exactly when `struct` is.
        let written = Written::of(Names::of(input, &attrs.krate));
        let fields = collect(&data.fields, attrs.scope.as_ref(), &written)?;
        if fields
            .iter()
            .filter(|f| matches!(f.kind, Kind::Context))
            .count()
            > 1
        {
            return Err(syn::Error::new_spanned(
                &input.ident,
                "a record has exactly one `context_field`",
            ));
        }
        if fields.iter().any(|f| matches!(f.kind, Kind::Context)) && attrs.scope.is_some() {
            return Err(syn::Error::new_spanned(
                &input.ident,
                "`context_field` supplies the complete context; a literal prefix does not apply",
            ));
        }
        let by_field = attrs.by_field.is_some();
        if by_field {
            one_output_per_plaintext_field(&fields)?;
        }
        let plaintexts = match attrs.by_field {
            Some(plaintext) => vec![plaintext],
            None => attrs.plaintexts,
        };

        if !fields.iter().any(Field::is_derived) {
            return Err(syn::Error::new_spanned(
                &input.ident,
                "nothing to derive: a record needs at least one field that is not `default`",
            ));
        }

        let parts = Parts {
            stored_scope: attrs
                .stored_scope
                .as_ref()
                .map(|field| stored_part("scope", field, &fields))
                .transpose()?,
            stored_bind: attrs
                .stored_bind
                .as_ref()
                .map(|field| stored_part("bind", field, &fields))
                .transpose()?,
            caller_scope: attrs.caller_scope,
            caller_bind: attrs.caller_bind,
        };
        let record = Self {
            krate: attrs.krate,
            plaintexts,
            by_field,
            context_type: attrs.context_type,
            parts,
            fields,
            written,
        };
        // `ContainerAttrs::parse` has refused `context_type` beside `struct`;
        // the other shape that settles the context itself is checked here,
        // where the fields are known. (A `plaintext` record's derived fields
        // all take the caller's context, so no third shape remains.)
        if let Some(context_type) = &record.context_type {
            if record.context_field().is_some() {
                return Err(syn::Error::new_spanned(
                    context_type,
                    "`context_field` supplies the complete context, so the caller passes a \
                     `NonEmpty<T>` of that field's type; `context_type` does not apply",
                ));
            }
        }
        Ok(record)
    }
}

/// A `struct` derive's fields: each plaintext field has one
/// output, and each output one segment. A second output from one plaintext
/// field (a term beside its ciphertext) is one field of type
/// `Encrypted<Terms>` instead; two fields keyed under one segment would
/// share their data's identity.
fn one_output_per_plaintext_field(fields: &[Field]) -> Result<()> {
    let derived: Vec<&Field> = fields
        .iter()
        .filter(|f| f.is_derived() || f.is_passthrough())
        .collect();
    for (at, field) in derived.iter().enumerate() {
        let name = |f: &Field| f.member.to_token_stream().to_string();
        for earlier in &derived[..at] {
            if let (Some(from), Some(earlier_from)) = (field.from(), earlier.from()) {
                if from == earlier_from {
                    return Err(syn::Error::new(
                        from.span(),
                        format!(
                            "`{}` and `{}` are both derived from the plaintext field `{}`: a \
                             plaintext field has one output. For a ciphertext with search terms \
                             beside it, make it one field of type `Encrypted<Terms>`, e.g. \
                             `{}: Encrypted<(EqualityTerm, MatchTerms)>`",
                            name(earlier),
                            name(field),
                            from.to_token_stream(),
                            name(earlier),
                        ),
                    ));
                }
            }
            if field.is_passthrough() || earlier.is_passthrough() {
                continue;
            }
            if let (FieldContext::Own(own), FieldContext::Own(earlier_own)) =
                (field.field_context(), earlier.field_context())
            {
                let (segment, earlier_segment) = (&own.field, &earlier_own.field);
                if segment.value() == earlier_segment.value() {
                    return Err(syn::Error::new(
                        field.member.span(),
                        format!(
                            "`{}` and `{}` are both keyed under the segment `{}`, so their data \
                             would share one identity: give one of them another \
                             `identity = \"..\"`",
                            name(earlier),
                            name(field),
                            segment.value(),
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn trait_impl(
    input: &DeriveInput,
    generics: &Generics,
    trait_path: TokenStream,
    content: TokenStream,
) -> TokenStream {
    let name = &input.ident;
    let (_, ty_generics, _) = input.generics.split_for_impl();
    let (impl_generics, _, where_clause) = generics.split_for_impl();
    quote! {
        #[automatically_derived]
        impl #impl_generics #trait_path for #name #ty_generics #where_clause {
            #content
        }
    }
}

/// The fields, with what a `struct` derive (`prefix` is the container's
/// `scope`) fills in: `from` is the field's own name and `context` is
/// the pair `("<prefix>", "<from>")`; `identity` replaces the second half.
/// `from` and `identity` reach into the plaintext, so they exist only with
/// `struct = ..`.
fn collect(fields: &Fields, prefix: Option<&LitStr>, written: &Written) -> Result<Vec<Field>> {
    fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let attrs = FieldAttrs::parse(&field.attrs)?;
            let member = match &field.ident {
                Some(ident) => Member::Named(ident.clone()),
                None => Member::Unnamed(syn::Index::from(index)),
            };
            if prefix.is_none() {
                if let Some(from) = &attrs.from {
                    return Err(syn::Error::new(
                        from.span(),
                        "`from = ..` reaches into a field of the plaintext, which is what \
                         `#[stash(struct = ..)]` does: a `plaintext` record derives every field \
                         from the whole value",
                    ));
                }
                if let Some(identity) = &attrs.identity {
                    return Err(syn::Error::new(
                        identity.span(),
                        "`identity` names the segment a field of a `struct = ..` derive is keyed \
                         under, after the record's `scope`; a `plaintext` record's fields are \
                         all derived from the whole value and have no segment of their own",
                    ));
                }
            }
            // A query type is for a field's reference, and only a derived
            // field of a `struct = ..` record has one.
            if let Some(query) = &attrs.query {
                if prefix.is_none()
                    || attrs.context_field
                    || attrs.passthrough
                    || attrs.default.is_some()
                {
                    return Err(syn::Error::new_spanned(
                        query,
                        "`query = ..` names the type a query of the field takes, for the \
                         field's reference; only a sealed field of a `struct = ..` record has a \
                         field reference, so it does not apply to a `plaintext` record's field, or to a \
                         `context_field`, `passthrough` or `default` field",
                    ));
                }
            }
            // JSON options are a sealed document field's, and only a field
            // of a `struct = ..` record has a field reference to query it with.
            if let Some(json) = &attrs.json {
                if prefix.is_none()
                    || attrs.context_field
                    || attrs.passthrough
                    || attrs.default.is_some()
                {
                    return Err(syn::Error::new(
                        json.span,
                        "`json(..)` names the JSON index's options a sealed document field is \
                         sealed and queried under; only a sealed field of a `struct = ..` record \
                         has them, so it does not apply to a `plaintext` record's field, or to a \
                         `context_field`, `passthrough` or `default` field",
                    ));
                }
            }
            // An identity is one label segment: non-empty, and plain so the
            // descriptor names the field.
            if let Some(identity) = &attrs.identity {
                if !crate::attrs::is_plain_segment(&identity.value()) {
                    return Err(syn::Error::new(
                        identity.span(),
                        "an `identity` is the one label segment the field is keyed under, so it \
                         must be plain: not empty, no `/`, `(`, `)`, control or invisible \
                         character, and not beginning with `b64:`, a digit or `-` (e.g. \
                         `identity = \"email\"`)",
                    ));
                }
            }
            if attrs.context_field
                && (attrs.default.is_some()
                    || attrs.identity.is_some()
                    || attrs.from.is_some()
                    || attrs.decrypt
                    || attrs.passthrough)
            {
                return Err(syn::Error::new_spanned(
                    &field.ty,
                    "`context_field` is metadata and cannot also be derived, defaulted or \
                     passed through",
                ));
            }
            if attrs.passthrough {
                if prefix.is_none() {
                    return Err(syn::Error::new_spanned(
                        &field.ty,
                        "`passthrough` carries one field of the plaintext struct into the record \
                         in the clear, which is what `#[stash(struct = ..)]` reaches: a \
                         `plaintext` record derives every field from the whole value",
                    ));
                }
                if attrs.default.is_some() || attrs.identity.is_some() || attrs.decrypt {
                    return Err(syn::Error::new_spanned(
                        &field.ty,
                        "a `passthrough` field is moved through as it is, so `identity`, \
                         `default` and `decrypt` do not apply to it: it is keyed under nothing, \
                         filled from the plaintext and moved back on decryption",
                    ));
                }
            }
            let kind = if attrs.context_field {
                Kind::Context
            } else if attrs.passthrough {
                Kind::Passthrough {
                    from: attrs.from.unwrap_or_else(|| member.clone()),
                }
            } else {
                match attrs.default {
                    Some(default) => {
                        if attrs.identity.is_some() || attrs.from.is_some() || attrs.decrypt {
                            return Err(syn::Error::new_spanned(
                                &field.ty,
                                "a `default` field is not derived from the source, so `identity`, \
                                 `from` and `decrypt` do not apply to it",
                            ));
                        }
                        Kind::Default(default)
                    }
                    None => match prefix {
                        Some(prefix) => {
                            let from = attrs.from.unwrap_or_else(|| member.clone());
                            let context = if let Some(identity) = attrs.identity {
                                // Checked plain above.
                                OwnContext {
                                    prefix: prefix.clone(),
                                    field: identity,
                                }
                            } else {
                                // The inferred second segment must render
                                // verbatim, or the descriptor would not name
                                // the field. A named field is a Rust identifier
                                // and plain unless raw; a tuple index begins with
                                // a digit, which the descriptor reserves.
                                let field = match &from {
                                    Member::Named(ident) => ident.to_string(),
                                    Member::Unnamed(index) => {
                                        return Err(syn::Error::new(
                                            member.span(),
                                            format!(
                                                "a tuple field has no name to infer a context \
                                                 from: its index `{0}` begins with a digit, \
                                                 which a descriptor reserves, so `(\"{1}\", \
                                                 \"{0}\")` would render escaped; give the \
                                                 field `#[stash(identity = \"..\")]`",
                                                index.index,
                                                prefix.value()
                                            ),
                                        ));
                                    }
                                };
                                if !crate::attrs::is_plain_segment(&field) {
                                    return Err(syn::Error::new(
                                        member.span(),
                                        format!(
                                            "the field name `{field}` is not a plain descriptor \
                                             segment, so `(\"{}\", \"{field}\")` would render \
                                             escaped; give the field `#[stash(identity = \"..\")]`",
                                            prefix.value()
                                        ),
                                    ));
                                }
                                OwnContext {
                                    prefix: prefix.clone(),
                                    field: LitStr::new(&field, member.span()),
                                }
                            };
                            Kind::Derived {
                                by_field: Some(ByField {
                                    from,
                                    context,
                                    query: attrs.query,
                                    json: attrs.json.map(Box::new),
                                }),
                            }
                        }
                        // Every output of a `plaintext` record takes the
                        // caller's context: a record of one value has one
                        // source.
                        None => Kind::Derived { by_field: None },
                    },
                }
            };
            Ok(Field {
                member,
                local: written.field_binding(index),
                ty: field.ty.clone(),
                kind,
                decrypt: attrs.decrypt,
            })
        })
        .collect()
}

impl Record {
    pub(crate) fn context_field(&self) -> Option<&Field> {
        self.fields.iter().find(|f| matches!(f.kind, Kind::Context))
    }
    /// The `Parts<S, B>` a record with `scope(..)` or `bind(..)` takes from
    /// its caller. On the encrypt side a stored part is read from the
    /// plaintext, so its slot is empty. On the decrypt side a stored part
    /// may be passed to check it, so its slot is an `Option`.
    pub(crate) fn parts_type(&self, decrypt: bool) -> Type {
        let krate = &self.krate;
        let scope: Type = match (&self.parts.caller_scope, &self.parts.stored_scope) {
            (Some((_, ty)), _) => parse_quote!(#krate::__private::Scope<#ty>),
            (None, Some(stored)) if decrypt => {
                let ty = &stored.ty;
                parse_quote!(::core::option::Option<#krate::__private::Scope<#ty>>)
            }
            (None, _) => parse_quote!(#krate::__private::NoScope),
        };
        let bind: Type = match (&self.parts.caller_bind, &self.parts.stored_bind) {
            (Some((_, ty)), _) => parse_quote!(#krate::__private::Bind<#ty>),
            (None, Some(stored)) if decrypt => {
                let ty = &stored.ty;
                parse_quote!(::core::option::Option<#krate::__private::Bind<#ty>>)
            }
            (None, _) => parse_quote!(#krate::__private::NoBind),
        };
        parse_quote!(#krate::__private::Parts<#scope, #bind>)
    }

    /// The context a field is opened under, from the record's `__context`,
    /// on the decrypt side: the caller's as it is, or the field's own
    /// extended by it.
    pub(crate) fn context_expr(&self, field: &Field) -> TokenStream {
        let krate = &self.krate;
        let context = &self.written.context;
        match field.field_context() {
            FieldContext::Caller => quote!(::core::clone::Clone::clone(&#context)),
            FieldContext::Own(own) => {
                let own = own.expr(krate);
                quote!(::core::clone::Clone::clone(&#context).under(#own))
            }
        }
    }
    pub(crate) fn sources(&self, generic: Type) -> (Vec<Type>, bool) {
        if self.plaintexts.is_empty() {
            (vec![generic], true)
        } else {
            (self.plaintexts.clone(), false)
        }
    }
}
/// The chain zipping `operations` into one description, and the nested
/// tuple pattern that binds each operation's output to its local in the
/// closure that maps the chain's output.
fn zip_chain(operations: Vec<(TokenStream, Ident)>, method: &str) -> (TokenStream, TokenStream) {
    let method = Ident::new(method, proc_macro2::Span::call_site());
    let mut chain = TokenStream::new();
    let mut pattern = TokenStream::new();
    for (index, (operation, local)) in operations.into_iter().enumerate() {
        if index == 0 {
            chain = operation;
            pattern = quote!(#local);
        } else {
            chain = quote!(#chain.#method(#operation));
            pattern = quote!((#pattern, #local));
        }
    }
    (chain, pattern)
}

/// The zipped `operations` over recovered plaintext, mapped to `result`.
/// Each field opened before a later field fails is wiped, not dropped as it
/// is (`Decryption::zip_wiping`). A record's fields open through this.
pub(crate) fn zip_wiping(
    operations: Vec<(TokenStream, Ident)>,
    result: TokenStream,
) -> TokenStream {
    let (chain, pattern) = zip_chain(operations, "zip_wiping");
    quote!(#chain.map(move |#pattern| #result))
}

/// `Decryptable` for the record: whether one of its derived fields holds
/// recoverable ciphertext. A record that marks a field `decrypt` is
/// decryptable.
pub(crate) fn decryptable_impl(
    input: &DeriveInput,
    record: &Record,
    derived: &[&Field],
) -> TokenStream {
    let krate = &record.krate;
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let value = if record.fields.iter().any(|f| f.decrypt) {
        quote!(true)
    } else {
        let terms = derived.iter().map(|field| {
            let ty = &field.ty;
            // Spanned at the field type: a type that is not `Decryptable`
            // is reported there, not at the derive.
            quote_spanned!(ty.span()=> || <#ty as #krate::__private::Decryptable>::DECRYPTABLE)
        });
        quote!(false #(#terms)*)
    };
    quote! {
        #[automatically_derived]
        impl #impl_generics #krate::__private::Decryptable for #name #ty_generics #where_clause {
            const DECRYPTABLE: bool = #value;
        }
    }
}

/// The plaintext struct's path as a struct literal and a pattern write it,
/// with a turbofish on its generic arguments.
pub(crate) fn struct_literal_path(plaintext: &Type) -> Result<Path> {
    let Type::Path(type_path) = plaintext else {
        return Err(syn::Error::new_spanned(
            plaintext,
            "field-by-field decryption rebuilds the plaintext as a struct literal, so \
             `plaintext` must name a struct",
        ));
    };
    if type_path.qself.is_some() {
        return Err(syn::Error::new_spanned(
            plaintext,
            "field-by-field decryption rebuilds the plaintext as a struct literal, so \
             `plaintext` must name a struct directly, not through a qualified path",
        ));
    }
    let mut path = type_path.path.clone();
    for segment in &mut path.segments {
        if let PathArguments::AngleBracketed(args) = &mut segment.arguments {
            args.colon2_token = Some(Default::default());
        }
    }
    Ok(path)
}

/// The compile-time check that a record, or one plaintext field of it, has
/// exactly one field that decryption opens.
pub(crate) fn check(
    record: &Record,
    name: &Ident,
    from: Option<&Member>,
    fields: &[&Field],
) -> TokenStream {
    let krate = &record.krate;
    let decryptable = &record.written.decryptable;
    let terms = fields.iter().map(|field| {
        let ty = &field.ty;
        // Spanned at the field type: a type that is not `Decryptable` is
        // reported there, not at the derive.
        quote_spanned!(ty.span()=> + (<#ty as #krate::__private::Decryptable>::DECRYPTABLE as usize))
    });
    // A plaintext field has one output in a `struct` derive, so only the
    // whole-value shape can hold several candidates.
    let several = match from {
        None => {
            let several = LitStr::new(
                &format!(
                    "`{name}` has several decryptable fields: mark the one decryption opens \
                     `#[stash(decrypt)]`"
                ),
                Span::call_site(),
            );
            quote!(::core::assert!(#decryptable <= 1, #several);)
        }
        Some(_) => TokenStream::new(),
    };
    let none = match from {
        None => format!(
            "`{name}` has no decryptable field: every derived field is a one-way index term, so \
             there is nothing for DecryptSource to open"
        ),
        Some(from) => format!(
            "no field of `{name}` can recover the plaintext field `{}`: the field derived from \
             it is a one-way index term. To store its ciphertext with the term, make it \
             `Encrypted<Terms>`",
            from.to_token_stream()
        ),
    };
    let none = LitStr::new(&none, Span::call_site());
    // A `let`, not a nested `const` item: an item could not see the
    // record's generics from inside an inline `const`.
    quote! {
        {
            let #decryptable: usize = 0 #(#terms)*;
            ::core::assert!(#decryptable >= 1, #none);
            #several
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    fn parse(input: DeriveInput) -> Result<Record> {
        Record::parse(&input)
    }

    /// The field's own context, for assertions.
    fn own(field: &Field) -> String {
        match field.field_context() {
            FieldContext::Own(OwnContext { prefix, field }) => {
                format!("({}, {})", prefix.value(), field.value())
            }
            other => panic!("expected a context of the field's own, got {other:?}"),
        }
    }

    #[test]
    fn enums_are_rejected() {
        let err = parse(parse_quote! {
            enum Choice { A(String), B(u32) }
        })
        .unwrap_err();
        assert!(err.to_string().contains("cannot be derived for enums"));
    }

    #[test]
    fn all_default_is_rejected() {
        let err = parse(parse_quote! {
            struct Empty {
                #[stash(default)]
                v: u8,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("nothing to derive"));
    }

    #[test]
    fn from_applies_only_with_struct() {
        // `from` reaches into the plaintext, which is what `struct = ..`
        // means; a `plaintext` record derives every field from the whole
        // value, named or not.
        for input in [
            parse_quote! {
                struct Row {
                    #[stash(from = age)]
                    age: EncryptedAge,
                }
            },
            parse_quote! {
                #[stash(plaintext = User)]
                struct Row {
                    #[stash(from = age)]
                    age: EncryptedAge,
                }
            },
        ] {
            let err = parse(input).unwrap_err();
            assert!(
                err.to_string()
                    .contains("what `#[stash(struct = ..)]` does"),
                "{err}"
            );
        }
    }

    #[test]
    fn default_excludes_the_derived_attributes() {
        let err = parse(parse_quote! {
            struct Rec {
                c: StackCipherText,
                #[stash(default, decrypt)]
                v: u8,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`default` field is not derived"));
    }

    #[test]
    fn unknown_attributes_are_rejected() {
        let err = parse(parse_quote! {
            struct Rec {
                #[stash(rename = "x")]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("unsupported field attribute"));

        let err = parse(parse_quote! {
            #[stash(source = i32)]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("unsupported container attribute"));
    }

    #[test]
    fn repeated_singleton_attributes_are_rejected() {
        // A silently-winning second `from` would encrypt the wrong (same-
        // typed) plaintext field — the crossed-field failure the derive
        // exists to prevent — so every singular attribute rejects a repeat.
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(from = expected, from = other)]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`from` is given twice"));

        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(identity = "email", identity = "name")]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`identity` is given twice"));

        // Also across two `#[stash(..)]` attributes on the same field.
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(identity = "email")]
                #[stash(identity = "name")]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`identity` is given twice"));

        let err = parse(parse_quote! {
            struct Rec {
                c: StackCipherText,
                #[stash(default, default = 3)]
                v: u8,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`default` is given twice"));

        let err = parse(parse_quote! {
            struct Rec {
                #[stash(decrypt, decrypt)]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`decrypt` is given twice"));

        let err = parse(parse_quote! {
            #[stash(crate = "stack_encrypt", crate = "stack_encrypt")]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`crate` is given twice"));

        let err = parse(parse_quote! {
            #[stash(struct = User, struct = User, scope = "users")]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`struct` is given twice"));
    }

    #[test]
    fn a_field_context_is_refused_on_every_derive_form() {
        // A record of one value has one context source, the caller's, and
        // a `struct` record's fields all sit under the record's scope. So a
        // field cannot be sealed under a literal of its own, whatever the
        // literal: the attribute itself is the mistake. Even an empty or
        // non-plain one.
        for context in ["nickname", "users/nickname", ""] {
            let inputs: [DeriveInput; 3] = [
                parse_quote! {
                    #[stash(struct = User, scope = "users")]
                    struct Rec {
                        #[stash(context = #context)]
                        name: StackCipherText,
                    }
                },
                parse_quote! {
                    #[stash(plaintext = String)]
                    struct Rec {
                        c: StackCipherText,
                        #[stash(context = #context)]
                        shadow: StackCipherText,
                    }
                },
                parse_quote! {
                    struct Rec {
                        #[stash(decrypt, context = #context)]
                        c: StackCipherText,
                    }
                },
            ];
            for input in inputs {
                let message = parse(input).unwrap_err().to_string();
                assert!(
                    message.contains("field-level `context = \"..\"` is no longer accepted"),
                    "{message}"
                );
                assert!(
                    message.contains(
                        "All outputs of a `plaintext = T` record share the caller's context"
                    ),
                    "{message}"
                );
                // A 0.2.0 user is told the replacement moves their data.
                assert!(
                    message.contains("a different context from the old literal"),
                    "{message}"
                );
                assert!(message.contains("re-encrypt that data"), "{message}");
                assert!(message.contains("identity = \"..\""), "{message}");
                assert!(
                    message.contains("encrypt it twice, once under each context"),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn a_query_type_belongs_to_a_sealed_field_of_a_struct_record() {
        let record = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(query = String)]
                email: Encrypted<EqualityTerm>,
                name: StackCipherText,
            }
        })
        .unwrap();
        let queries: Vec<Option<String>> = record
            .fields
            .iter()
            .map(|field| match &field.kind {
                Kind::Derived {
                    by_field: Some(by_field),
                } => by_field
                    .query
                    .as_ref()
                    .map(|ty| ty.to_token_stream().to_string()),
                _ => unreachable!("both fields are derived"),
            })
            .collect();
        assert_eq!(queries, [Some("String".to_owned()), None]);

        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(query = String, query = u64)]
                email: Encrypted<EqualityTerm>,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("`query` is given twice"), "{err}");

        for refused in [
            parse_quote! {
                #[stash(plaintext = String)]
                struct Rec {
                    #[stash(query = String)]
                    c: StackCipherText,
                }
            },
            parse_quote! {
                #[stash(struct = User, scope = "users")]
                struct Rec {
                    name: StackCipherText,
                    #[stash(default, query = String)]
                    v: u8,
                }
            },
            parse_quote! {
                #[stash(struct = User, scope = "users")]
                struct Rec {
                    name: StackCipherText,
                    #[stash(passthrough, query = u64)]
                    tenant: u64,
                }
            },
            parse_quote! {
                #[stash(plaintext = String)]
                struct Rec {
                    c: StackCipherText,
                    #[stash(context_field, query = String)]
                    ctx: String,
                }
            },
        ] {
            let err = parse(refused).unwrap_err();
            assert!(
                err.to_string()
                    .contains("only a sealed field of a `struct = ..` record"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_identity_is_one_plain_segment_of_a_struct_field() {
        for identity in ["", "users/name", "0name", "b64:x"] {
            let err = parse(parse_quote! {
                #[stash(struct = User, scope = "users")]
                struct Rec {
                    #[stash(identity = #identity)]
                    name: StackCipherText,
                }
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("must be plain"),
                "{identity:?}: {err}"
            );
        }

        let err = parse(parse_quote! {
            #[stash(plaintext = String)]
            struct Rec {
                #[stash(identity = "name")]
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("have no segment"), "{err}");

        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(identity = "a", identity = "b")]
                name: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("`identity` is given twice"),
            "{err}"
        );

        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                name: StackCipherText,
                #[stash(default, identity = "v")]
                v: u8,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("`default` field is not derived"),
            "{err}"
        );

        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(context_field, identity = "v")]
                tenant: String,
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("`context_field` is metadata"),
            "{err}"
        );
    }

    #[test]
    fn a_reference_plaintext_is_rejected() {
        let err = parse(parse_quote! {
            #[stash(plaintext = &str)]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("must be an owned type"));
    }

    #[test]
    fn a_repeated_plaintext_is_rejected() {
        let err = parse(parse_quote! {
            #[stash(plaintext = u32, plaintext = u32)]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("listed twice"));
    }

    #[test]
    fn a_struct_fills_in_from_and_context() {
        let record = parse(parse_quote! {
            #[stash(struct = crate::model::UserProfile<T>, scope = "user_profiles")]
            struct EncryptedUser {
                age: EncryptedAge,
                #[stash(from = email_address)]
                email: StackCipherText,
                #[stash(identity = "full_name")]
                name: StackCipherText,
                address: EncryptedAddress,
                #[stash(default)]
                version: u8,
            }
        })
        .unwrap();
        assert!(record.by_field);
        assert_eq!(record.plaintexts.len(), 1);
        let (age, email, name, address, version) = (
            &record.fields[0],
            &record.fields[1],
            &record.fields[2],
            &record.fields[3],
            &record.fields[4],
        );
        // Own name under the container's prefix.
        assert!(matches!(age.from(), Some(Member::Named(m)) if m == "age"));
        assert_eq!(own(age), "(user_profiles, age)");
        // `from` overrides the field; the context follows the plaintext field.
        assert!(matches!(email.from(), Some(Member::Named(m)) if m == "email_address"));
        assert_eq!(own(email), "(user_profiles, email_address)");
        // `identity` replaces the segment, never the prefix above it.
        assert!(matches!(name.from(), Some(Member::Named(m)) if m == "name"));
        assert_eq!(own(name), "(user_profiles, full_name)");
        // A record-typed field is an ordinary field: the inferred pair.
        assert!(matches!(address.from(), Some(Member::Named(m)) if m == "address"));
        assert_eq!(own(address), "(user_profiles, address)");
        assert!(!version.is_derived());
    }

    #[test]
    fn a_tuple_struct_is_reached_by_index_and_must_name_its_contexts() {
        // An index is no name for a context: it begins with a digit, which a
        // descriptor reserves, so the bare form is refused…
        let err = parse(parse_quote! {
            #[stash(struct = Reading, scope = "readings")]
            struct EncryptedReading(EncryptedAge, StackCipherText);
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("index `0` begins with a digit"),
            "{err}"
        );
        // …and each field names its own, still reached by index.
        let record = parse(parse_quote! {
            #[stash(struct = Reading, scope = "readings")]
            struct EncryptedReading(
                #[stash(identity = "value")] EncryptedAge,
                #[stash(identity = "unit")] StackCipherText,
            );
        })
        .unwrap();
        assert!(matches!(record.fields[1].from(), Some(Member::Unnamed(i)) if i.index == 1));
        assert_eq!(own(&record.fields[0]), "(readings, value)");
        assert_eq!(own(&record.fields[1]), "(readings, unit)");
    }

    #[test]
    fn a_plaintext_field_has_one_output() {
        for input in [
            // The field named `email` reaches `email`, and so does the term.
            parse_quote! {
                #[stash(struct = User, scope = "users")]
                struct Rec {
                    email: StackCipherText,
                    #[stash(from = email)]
                    email_hm: EqualityTerm,
                }
            },
            parse_quote! {
                #[stash(struct = User, scope = "users")]
                struct Rec {
                    #[stash(from = email, identity = "a")]
                    a: StackCipherText,
                    #[stash(from = email, identity = "b")]
                    b: EqualityTerm,
                }
            },
            parse_quote! {
                #[stash(struct = Reading, scope = "readings")]
                struct Rec {
                    #[stash(from = 0, identity = "value")]
                    value: StackCipherText,
                    #[stash(from = 0, identity = "value_hm")]
                    value_hm: EqualityTerm,
                }
            },
        ] {
            let message = parse(input).unwrap_err().to_string();
            assert!(message.contains("has one output"), "{message}");
            assert!(message.contains("Encrypted<Terms>"), "{message}");
        }

        // One output per plaintext field, with `from` as a rename, is fine;
        // so is a `default` field beside it.
        let record = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                #[stash(from = email)]
                address: Encrypted<(EqualityTerm, MatchTerms)>,
                name: StackCipherText,
                #[stash(default)]
                version: u8,
            }
        })
        .unwrap();
        assert_eq!(own(&record.fields[0]), "(users, email)");
        assert_eq!(own(&record.fields[1]), "(users, name)");
    }

    #[test]
    fn two_fields_are_never_keyed_under_one_segment() {
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users")]
            struct Rec {
                email: StackCipherText,
                #[stash(identity = "email")]
                name: StackCipherText,
            }
        })
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("`email` and `name`"), "{message}");
        assert!(message.contains("segment `email`"), "{message}");
    }

    #[test]
    fn a_container_prefix_that_is_not_plain_is_refused() {
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "public/users")]
            struct Encrypted {
                email: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("must be plain"), "{err}");
    }

    #[test]
    fn a_struct_requires_a_container_context() {
        // The prefix is part of the stored data's identity, so it is never
        // inferred from the Rust type's name: two types named `Account` in
        // different modules would otherwise silently share every field
        // context.
        let err = parse(parse_quote! {
            #[stash(struct = User)]
            struct EncryptedUser {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("needs a `scope = \"..\"`"), "{message}");
        assert!(message.contains("naming the stored data"), "{message}");
    }

    #[test]
    fn a_container_scope_requires_a_struct() {
        let err = parse(parse_quote! {
            #[stash(plaintext = User, scope = "users")]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("applies only with `struct = ..`"));

        let err = parse(parse_quote! {
            #[stash(scope = "users")]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("applies only with `struct = ..`"));
    }

    #[test]
    fn the_old_container_context_names_its_replacement() {
        let err = parse(parse_quote! {
            #[stash(struct = User, context = "users")]
            struct EncryptedUser {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("now `scope = \"..\"`"), "{message}");
        assert!(message.contains("stored data does not change"), "{message}");
    }

    #[test]
    fn an_empty_container_scope_is_rejected() {
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "")]
            struct EncryptedUser {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("name the stored data"));
    }

    #[test]
    fn nested_is_refused_and_the_message_says_to_omit_it() {
        for input in [
            parse_quote! {
                #[stash(struct = Account, scope = "accounts")]
                struct Rec {
                    #[stash(nested)]
                    user: EncryptedUser,
                }
            },
            parse_quote! {
                #[stash(plaintext = User)]
                struct Rec {
                    #[stash(nested)]
                    user: EncryptedUser,
                }
            },
        ] {
            let message = parse(input).unwrap_err().to_string();
            assert!(
                message.contains("`nested` is no longer accepted"),
                "{message}"
            );
            assert!(message.contains("Omit `nested`"), "{message}");
            assert!(
                message.contains("a different context from the one `nested` gave"),
                "{message}"
            );
            assert!(message.contains("re-encrypt that data"), "{message}");
        }
    }

    #[test]
    fn struct_and_plaintext_are_exclusive() {
        let err = parse(parse_quote! {
            #[stash(struct = User, plaintext = User)]
            struct Rec {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("give one of them"));
    }

    #[test]
    fn a_struct_must_name_a_struct_directly() {
        let err = parse(parse_quote! {
            #[stash(struct = &User)]
            struct Rec {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("must name a struct directly"));

        let err = parse(parse_quote! {
            #[stash(struct = <T as Trait>::Row)]
            struct Rec {
                age: EncryptedAge,
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("must name a struct directly"));
    }

    #[test]
    fn context_type_replaces_the_default_caller_context() {
        let record = parse(parse_quote! {
            #[stash(plaintext = String, context_type = AeadContext)]
            struct Rec {
                c: StackCipherText,
                shadow: StackCipherText,
            }
        })
        .unwrap();
        // The type as text, without the spaces `quote` puts between tokens.
        let ty = |ty: &Type| quote!(#ty).to_string().replace(' ', "");
        // The record requires the caller's type, and every field is handed
        // that type as it is.
        assert_eq!(
            ty(&crate::owned_encrypt::encrypt_input(&record)),
            "::stack_encrypt::__private::RequiredContext<AeadContext>"
        );
        assert_eq!(
            ty(&crate::owned_encrypt::threaded_input(&record)),
            "::stack_encrypt::__private::RequiredContext<AeadContext>"
        );

        let record = parse(parse_quote! {
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap();
        assert!(record.context_type.is_none());
        assert_eq!(
            ty(&crate::owned_encrypt::encrypt_input(&record)),
            "::stack_encrypt::__private::RequiredContext<::stack_encrypt::__private::CallerContext>"
        );
    }

    #[test]
    fn context_type_applies_only_where_the_caller_settles_the_context() {
        let err = parse(parse_quote! {
            #[stash(struct = User, scope = "users", context_type = AeadContext)]
            struct Rec {
                name: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("a `struct` derive's fields carry their own"),
            "{err}"
        );

        let err = parse(parse_quote! {
            #[stash(context_type = AeadContext)]
            struct Rec {
                #[stash(context_field)]
                tenant: String,
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("`context_type` does not apply"),
            "{err}"
        );

        let err = parse(parse_quote! {
            #[stash(context_type = AeadContext, context_type = AeadContext)]
            struct Rec {
                c: StackCipherText,
            }
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("`context_type` is given twice"),
            "{err}"
        );
    }

    #[test]
    fn plaintext_fields_classify() {
        let record = parse(parse_quote! {
            #[stash(plaintext = u32, plaintext = u64)]
            struct Rec {
                #[stash(decrypt)]
                c: StackCipherText,
                hm: EqualityTerm,
                #[stash(default = SchemaVersion::V3)]
                v: SchemaVersion,
            }
        })
        .unwrap();
        assert!(!record.by_field);
        assert_eq!(record.plaintexts.len(), 2);
        assert_eq!(record.fields.len(), 3);
        // Nothing is derived from a field of the plaintext.
        assert!(record.fields.iter().all(|f| f.from().is_none()));
        // Every derived field takes the caller's context: a record of one
        // value has one source.
        assert!(record.fields[0].decrypt);
        assert!(record.fields[1].is_derived());
        for field in &record.fields[..2] {
            assert!(matches!(field.field_context(), FieldContext::Caller));
        }
        assert!(!record.fields[2].is_derived());
    }
}
