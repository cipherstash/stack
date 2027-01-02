//! The code for a stored record: a struct with `#[stash(record = User)]`.
//!
//! Each encrypted field of a stored record stores the encrypted form of the
//! plaintext field of the same name. The type of an encrypted field is a
//! stored struct, such as `Email`. A field marked `#[stash(passthrough)]`
//! stores its value in the clear.
//!
//! The declaration is a record with the path of the struct. Each encrypted
//! field of the record is the declaration of its stored struct, with one
//! segment. The partition and the bind of the struct are on the record.
//!
//! The segment of an encrypted field is written on the field. It is the
//! text of `#[stash(path = "..")]` on the field, or the name of the field.
//! The `path` of the stored struct is only checked:
//!
//! - A field with a `path` attribute takes the attribute as its segment,
//!   whatever the path of its type.
//! - A field with no attribute takes its name as its segment. Its type
//!   states no `path`, or a `path` of the same text. A `const` item checks
//!   it through `StoredStruct::SEGMENT`.
//! - Two encrypted fields of one record have two segments. The derive
//!   checks it, because each segment is written in the record.
//!
//! ```text
//! #[derive(EncryptTarget)]
//! #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
//! pub struct EncryptedUser {
//!     #[stash(passthrough)]
//!     pub id: u64,
//!     pub email: Email,
//!     #[stash(path = "user_note")]
//!     pub note: Notes,
//! }
//! ```
//!
//! The derive writes:
//!
//! - a `Declared<User>` impl, whose declaration is
//!   `record().path(..).partition(..).field("id", passthrough().of::<u64>()).field("email", ..).field("note", ..)`.
//!   The passthrough states the type of its field, so the value of `id`
//!   stays a `u64`, with no frame;
//! - a visitor, and a `Transcode` impl. The visitor reads the entry of
//!   each field with the visitor of its type;
//! - an `IntoOutput` impl. The impl gives the output of each field back.
//!   It takes the path and the labels of the record off each field. The
//!   record has the labels of its first encrypted field.
//!
//! The record stores its path and its labels once, around its map. The
//! reader of the map gives them to the visitor of each field, so the type
//! of an encrypted field stores them.
//!
//! The error of a stored record is always `TranscodeError`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, Group, Span, TokenStream, TokenTree};
use quote::{format_ident, quote, quote_spanned, ToTokens};
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Fields, Ident, LitStr, Result, Type};

use crate::declared::{ContextAttributes, Item, PathItem};
use crate::names::Names;
use crate::stored::self_named;

/// The refusal of an unknown key of `#[stash(..)]` on the struct of a
/// stored record. A key is a name inside `#[stash(..)]`, such as `path`.
/// The message names each key that the struct takes.
const RECORD_CONTAINER_KEYS: &str = "unsupported attribute for a stored record: a struct with \
     `#[stash(record = Type)]` takes `record = Type`, `path = \"..\"`, \
     `partition(..)`, `bind(..)`, and `crate = \"..\"`";

/// The refusal of an unknown key of `#[stash(..)]` on a field of a stored
/// record. The message names each key that a field takes.
const RECORD_FIELD_KEYS: &str = "unsupported attribute on a field of a stored record: a field \
     takes `passthrough`, `path = \"..\"`, or no attribute. A field with no `passthrough` is a \
     stored struct, such as `Email`";

/// What one field of a stored record stores.
enum Stores {
    /// An encrypted value, from a field with no `passthrough`. The type is
    /// a stored struct.
    Encrypted {
        /// The type of the field.
        ty: Type,
        /// The text of `#[stash(path = "..")]` on the field, when it has
        /// one.
        path: Option<LitStr>,
    },
    /// The plaintext field of the same name and type, as a passthrough
    /// value, from `#[stash(passthrough)]`. The type is the type of the
    /// field.
    Passthrough(Type),
}

impl Stores {
    /// What a field stores, from its `#[stash(..)]` attributes and its
    /// type.
    fn parse(attrs: &[syn::Attribute], ty: &Type) -> Result<Self> {
        let mut passthrough: Option<Span> = None;
        let mut path: Option<LitStr> = None;
        for attr in attrs.iter().filter(|a| a.path().is_ident("stash")) {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("passthrough") {
                    if passthrough.is_some() {
                        return Err(meta.error("`passthrough` is given twice"));
                    }
                    passthrough = Some(meta.path.span());
                    return Ok(());
                }
                if meta.path.is_ident("path") {
                    if path.is_some() {
                        return Err(meta.error(
                            "`path` is given twice: a field of a stored record has one segment. \
                             Keep one",
                        ));
                    }
                    path = Some(ContextAttributes::parse_path(&meta, PathItem::RecordField)?);
                    return Ok(());
                }
                Err(meta.error(RECORD_FIELD_KEYS))
            })?;
        }
        match (passthrough, path) {
            (Some(_), Some(path)) => Err(syn::Error::new_spanned(
                path,
                "a passthrough field has no path: its value is stored in the clear, with no key \
                 context. Remove `path`, or remove `passthrough` to encrypt the field",
            )),
            (Some(_), None) => Ok(Stores::Passthrough(ty.clone())),
            (None, path) => Ok(Stores::Encrypted {
                ty: ty.clone(),
                path,
            }),
        }
    }

    /// The type of the field.
    fn ty(&self) -> &Type {
        match self {
            Stores::Encrypted { ty, .. } | Stores::Passthrough(ty) => ty,
        }
    }
}

/// One field of a stored record.
struct RecordField {
    /// The name of the field.
    ident: Ident,
    /// The visibility of the field, and so of its field reference.
    vis: syn::Visibility,
    /// What the field stores.
    stores: Stores,
}

impl RecordField {
    /// The field `field` of the stored record `record`, or the refusal of
    /// its attributes or its name.
    ///
    /// The type of the field names `record` in place of each `Self`. The
    /// derive copies the type into the visitor, where `Self` is the visitor.
    fn parse(record: &Ident, field: &syn::Field) -> Result<Self> {
        let ident = field
            .ident
            .clone()
            .ok_or_else(|| syn::Error::new_spanned(field, "a named field has a name"))?;
        let name = ident.to_string();
        if let Some(unraw) = name.strip_prefix("r#") {
            return Err(syn::Error::new_spanned(
                &ident,
                format!(
                    "the field `{name}` of the stored record `{record}` is a raw identifier. A \
                     stored record stores each field under its name, and `#[derive(Encrypt)]` \
                     keys the plaintext field `{name}` with its `r#`. Name the field without \
                     `r#`, such as `{unraw}_value`. Then give the plaintext field the same name, \
                     or mark it `#[aead(rename = \"{unraw}_value\")]`"
                ),
            ));
        }
        let ty: Type = syn::parse2(self_named(field.ty.to_token_stream(), record))?;
        Ok(RecordField {
            stores: Stores::parse(&field.attrs, &ty)?,
            ident,
            vis: field.vis.clone(),
        })
    }

    /// The name of the field as text: the name of the entry in the record,
    /// and of the field of the plaintext.
    fn name(&self) -> String {
        self.ident.to_string()
    }

    /// The segment of an encrypted field. `None` for a passthrough field.
    /// A passthrough field has no path.
    fn segment(&self) -> Option<LitStr> {
        match &self.stores {
            Stores::Encrypted { path, .. } => Some(self.encrypted_segment(path.as_ref())),
            Stores::Passthrough(_) => None,
        }
    }

    /// The segment of this field when it is encrypted, with the `path`
    /// attribute `path`: the text of the attribute, or the name of the
    /// field at the span of the name.
    fn encrypted_segment(&self, path: Option<&LitStr>) -> LitStr {
        match path {
            Some(path) => path.clone(),
            None => LitStr::new(&self.name(), self.ident.span()),
        }
    }

    /// The name of the field reference of this field: the name of the
    /// field in capitals, at the span of the name.
    fn constant(&self) -> Ident {
        format_ident!("{}", self.name().to_uppercase(), span = self.ident.span())
    }

    /// `tokens` with the span of the name of this field on every token.
    fn spanned(&self, tokens: TokenStream) -> TokenStream {
        respanned(tokens, self.ident.span())
    }
}

/// The call of `function` with `arguments`. The function and the
/// parentheses have the location of `span`. The arguments keep their own
/// spans.
fn spanned_call(span: Span, function: TokenStream, arguments: TokenStream) -> TokenStream {
    let mut parentheses = Group::new(Delimiter::Parenthesis, arguments);
    parentheses.set_span(parentheses.span().located_at(span));
    let mut call = respanned(function, span);
    call.extend([TokenTree::Group(parentheses)]);
    call
}

/// The type `ty` as a program writes it, for a message: `Option<Text>`,
/// not `Option < Text >`.
fn written(ty: &Type) -> String {
    ty.to_token_stream()
        .to_string()
        .replace(" < ", "<")
        .replace("< ", "<")
        .replace(" >", ">")
        .replace(" :: ", "::")
        .replace(":: ", "::")
        .replace(" ,", ",")
}

/// `text` as the text of a format string: each brace doubled. The message
/// of an `assert!` is a format string.
fn format_text(text: &str) -> String {
    text.replace('{', "{{").replace('}', "}}")
}

/// `tokens` with each token, in each group too, at the location of
/// `span`.
///
/// The derive gives code the location of a part of the struct. Then the
/// compiler points at that part when the code does not compile. Each token
/// keeps the hygiene of its own span. So a name resolves where it was
/// written. A `$crate` that a `macro_rules!` macro wrote in a field type
/// still names the crate of the macro.
fn respanned(tokens: TokenStream, span: Span) -> TokenStream {
    tokens
        .into_iter()
        .map(|token| match token {
            TokenTree::Group(group) => {
                let mut spanned = Group::new(group.delimiter(), respanned(group.stream(), span));
                spanned.set_span(group.span().located_at(span));
                TokenTree::Group(spanned)
            }
            mut other => {
                other.set_span(other.span().located_at(span));
                other
            }
        })
        .collect()
}

/// A stored record, as its attributes declare it.
pub(crate) struct StoredRecord {
    /// The name of the struct.
    ident: Ident,
    /// The visibility of the struct, and so of its visitor.
    vis: syn::Visibility,
    /// The names that the code of the derive binds. No identifier of the
    /// struct has one.
    names: Names,
    /// The path to `stack_encrypt`, from `#[stash(crate = "..")]`.
    krate: syn::Path,
    /// The plaintext struct, from `#[stash(record = T)]`.
    plaintext: Type,
    /// The path, the partition, and the bind of the record.
    context: ContextAttributes,
    /// Each field, in the order of the struct.
    fields: Vec<RecordField>,
    /// The index of the first encrypted field in `fields`. The derive
    /// refuses a stored record with none.
    first: usize,
}

/// The code of `#[derive(EncryptTarget)]` for a stored record.
pub(crate) fn encrypt_target(input: &DeriveInput) -> Result<TokenStream> {
    let record = StoredRecord::parse(input)?;
    let mut code = record.visitor();
    // The way back, the declaration of the record, and its field
    // references each name the segments. So the segments are `const` items
    // in one block with the three, and a segment that breaks the rule is
    // one error.
    let segments = record.segments();
    let output = record.output_impl();
    let declared = record.declared_impl();
    let references = record.field_references();
    code.extend(quote! {
        const _: () = {
            #segments
            #output
            #declared
            #references
        };
    });
    Ok(code)
}

/// The refusal of `#[derive(DecryptSource)]` on a stored record.
pub(crate) fn decrypt_source_refusal(input: &DeriveInput) -> syn::Error {
    let name = &input.ident;
    syn::Error::new(
        Span::call_site(),
        format!(
            "`DecryptSource` writes nothing for the stored record `{name}`. \
             `#[derive(EncryptTarget)]` writes both ways of a stored record: the `Transcode` impl \
             that builds it, and the `IntoOutput` impl that gives the output back. Remove \
             `DecryptSource`, and derive `EncryptTarget` alone"
        ),
    )
}

impl StoredRecord {
    /// The stored record that `input` declares, or the first refusal.
    pub(crate) fn parse(input: &DeriveInput) -> Result<Self> {
        let name = &input.ident;
        if !input.generics.params.is_empty() {
            return Err(syn::Error::new_spanned(
                &input.generics,
                format!(
                    "the stored record `{name}` has generic parameters: a stored record names the \
                     type of each field. Remove the parameters"
                ),
            ));
        }
        let Data::Struct(data) = &input.data else {
            return Err(syn::Error::new_spanned(
                name,
                "a stored record is a struct with named fields",
            ));
        };
        let Fields::Named(named) = &data.fields else {
            return Err(syn::Error::new_spanned(
                &data.fields,
                format!(
                    "the stored record `{name}` has fields with no names: each field of a stored \
                     record stores the encrypted form of the plaintext field of the same name. Give \
                     each field a name"
                ),
            ));
        };

        let mut krate: Option<syn::Path> = None;
        let mut plaintext: Option<Type> = None;
        let mut context = ContextAttributes::default();
        for attr in input.attrs.iter().filter(|a| a.path().is_ident("stash")) {
            attr.parse_nested_meta(|meta| {
                if context.read(&meta, PathItem::StoredRecord)? == Item::Read {
                    return Ok(());
                }
                if meta.path.is_ident("crate") {
                    if krate.is_some() {
                        return Err(meta.error("`crate` is given twice"));
                    }
                    let lit: LitStr = meta.value()?.parse()?;
                    krate = Some(lit.parse()?);
                    return Ok(());
                }
                if meta.path.is_ident("record") {
                    if plaintext.is_some() {
                        return Err(meta.error(
                            "`record` is given twice: a stored record stores the encrypted form \
                             of one plaintext struct. Keep one",
                        ));
                    }
                    // The derive writes the plaintext in `const` items too,
                    // where `Self` names nothing. So each `Self` names the
                    // record.
                    let written: Type = meta.value()?.parse()?;
                    plaintext = Some(syn::parse2(self_named(written.to_token_stream(), name))?);
                    return Ok(());
                }
                if meta.path.is_ident("plaintext") {
                    return Err(meta.error(
                        "a stored record names its plaintext struct with `record = Type` alone. \
                         `plaintext = Type` names the plaintext of a stored struct, which stores \
                         one value. Remove `plaintext`",
                    ));
                }
                if meta.path.is_ident("error") {
                    return Err(meta.error(
                        "a stored record takes no `error`: its error is always `TranscodeError`. \
                         The error of each field type converts into it. Remove `error`",
                    ));
                }
                Err(meta.error(RECORD_CONTAINER_KEYS))
            })?;
        }

        let fields = named
            .named
            .iter()
            .map(|field| RecordField::parse(name, field))
            .collect::<Result<Vec<_>>>()?;

        let plaintext = plaintext.ok_or_else(|| {
            syn::Error::new_spanned(
                name,
                format!(
                    "the stored record `{name}` names no plaintext: add `#[stash(record = Type)]` \
                     for the plaintext struct it stores, such as `#[stash(record = User)]`"
                ),
            )
        })?;
        if !context.is_declared() {
            return Err(syn::Error::new_spanned(
                &plaintext,
                format!(
                    "the stored record `{name}` has no `path`: a stored record names its data. \
                     Add `#[stash(path = \"..\")]`, such as `#[stash(path = \"users\")]`"
                ),
            ));
        }
        if fields.is_empty() {
            return Err(syn::Error::new_spanned(
                name,
                format!(
                    "the stored record `{name}` has no field: a stored record stores at least \
                     one field of its plaintext. Add a field, such as `email: Email`"
                ),
            ));
        }
        let Some(first) = fields
            .iter()
            .position(|field| matches!(field.stores, Stores::Encrypted { .. }))
        else {
            return Err(syn::Error::new_spanned(
                name,
                format!(
                    "no field of the stored record `{name}` would be encrypted: every field is \
                     `#[stash(passthrough)]`. The record would store each value with no \
                     encryption, and request no key. Give at least one field a stored type, such \
                     as `email: Email`, or do not derive a stored record for this struct"
                ),
            ));
        };

        let krate = krate.unwrap_or_else(|| syn::parse_quote!(::stack_encrypt));
        let record = Self {
            ident: name.clone(),
            vis: input.vis.clone(),
            names: Names::of(input, &krate),
            krate,
            plaintext,
            context,
            fields,
            first,
        };
        record.check_segments()?;
        record.check_field_references()?;
        record.check_fields_read()?;
        Ok(record)
    }

    /// The refusal of a partition or a bind that reads a field the record
    /// does not have, or a field that is encrypted. A value read from a
    /// field is part of the key context of every other field, so the field
    /// is stored in the clear.
    fn check_fields_read(&self) -> Result<()> {
        let record = &self.ident;
        for read in self.context.fields_read() {
            let (key, name) = (read.key(), read.field);
            match self.fields.iter().find(|field| &field.ident == name) {
                None => {
                    return Err(syn::Error::new_spanned(
                        name,
                        format!(
                            "the {key} reads the field `{name}`, and the stored record `{record}` \
                             has no field `{name}`. Add the field `{name}` with \
                             `#[stash(passthrough)]`, or read another field"
                        ),
                    ));
                }
                Some(RecordField {
                    stores: Stores::Encrypted { .. },
                    ..
                }) => {
                    return Err(syn::Error::new_spanned(
                        name,
                        format!(
                            "the {key} reads the field `{name}`, and `{name}` is encrypted. A {key} \
                             reads a passthrough field. Mark the field `{name}` \
                             `#[stash(passthrough)]`"
                        ),
                    ));
                }
                Some(RecordField {
                    stores: Stores::Passthrough(_),
                    ..
                }) => {}
            }
        }
        Ok(())
    }

    /// The type check of each partition and bind that reads a field, in a
    /// `const` item. The field has the type of the value of the kind. The
    /// check has
    /// the location of the name in `field(..)`, so the compiler refuses a
    /// field of another type there.
    ///
    /// `Self` names nothing in a `const` item. So each `Self` of the kind
    /// names the stored record, as in the type of a field.
    fn field_read_checks(&self) -> TokenStream {
        let record = self.record_module();
        self.context
            .fields_read()
            .filter_map(|read| {
                let field = self
                    .fields
                    .iter()
                    .find(|field| &field.ident == read.field)?;
                let ty = field.stores.ty();
                let kind = self_named(read.kind().to_token_stream(), &self.ident);
                let check = respanned(
                    quote!(#record::check_field_read::<#ty, #kind>),
                    read.field.span(),
                );
                Some(quote!(const _: fn() = #check;))
            })
            .collect()
    }

    /// The path of the module of the names that the code of a stored
    /// record uses: `__private`.
    fn private_module(&self) -> TokenStream {
        let krate = &self.krate;
        quote!(#krate::__private)
    }

    /// The path of the module of the names of the code of a stored record
    /// only: `__private::record`.
    fn record_module(&self) -> TokenStream {
        let private = self.private_module();
        quote!(#private::record)
    }

    /// The refusal of the second of two encrypted fields with one field
    /// reference.
    ///
    /// The field reference is a constant with the name of the field in
    /// capitals. So `email` and `eMail` would both have `EMAIL`. Such a
    /// record would not compile. A passthrough field has no field
    /// reference.
    fn check_field_references(&self) -> Result<()> {
        let mut first_with: HashMap<String, &Ident> = HashMap::new();
        for field in &self.fields {
            if let Stores::Passthrough(_) = field.stores {
                continue;
            }
            let constant = field.constant().to_string();
            if let Some(first) = first_with.insert(constant.clone(), &field.ident) {
                let second = &field.ident;
                return Err(syn::Error::new(
                    second.span(),
                    format!(
                        "the fields `{first}` and `{second}` have the same field reference, \
                         `{constant}`. The field reference of an encrypted field is a constant \
                         with the name of the field in capitals. Give the field `{second}` \
                         another name"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// The refusal of the second of two encrypted fields with one segment.
    ///
    /// Two such fields would have one context, so a sealed value of one would
    /// open as the value of the other. Each segment is written in the record:
    /// a `path` attribute, or the name of the field. So the derive compares
    /// the texts.
    fn check_segments(&self) -> Result<()> {
        let mut first_with: HashMap<String, &Ident> = HashMap::new();
        for field in &self.fields {
            let Some(segment) = field.segment() else {
                continue;
            };
            let text = segment.value();
            if let Some(first) = first_with.insert(text.clone(), &field.ident) {
                let second = &field.ident;
                return Err(syn::Error::new(
                    segment.span(),
                    format!(
                    "the fields `{first}` and `{second}` have the same segment, `{text}`. Each \
                     encrypted field of a stored record has a segment of its own. Give the field \
                     `{second}` another segment with `#[stash(path = \"..\")]`"
                ),
                ));
            }
        }
        Ok(())
    }

    /// The name of the visitor: the name of the struct and `Visitor`.
    fn visitor_name(&self) -> Ident {
        format_ident!("{}Visitor", self.ident, span = self.ident.span())
    }

    /// The first encrypted field. The derive refuses a stored record with
    /// none, so every stored record that reaches the code has one.
    fn first_encrypted(&self) -> &RecordField {
        &self.fields[self.first]
    }

    /// The type of the plaintext field of `field`: its type as `FieldOf`
    /// states it, by the key of its name. The whole type has the span of
    /// the name of the field.
    fn plaintext_field(&self, field: &RecordField) -> TokenStream {
        let record = self.record_module();
        let plaintext = &self.plaintext;
        let name = field.name();
        quote_spanned! {field.ident.span()=>
            #record::PlaintextFieldType<#plaintext, { #record::field_key(#name) }>
        }
    }

    /// The labels of the record, as the declaration states them.
    fn labels(&self) -> TokenStream {
        let record = self.record_module();
        let ident = &self.ident;
        let plaintext = &self.plaintext;
        quote!(#record::RecordLabelsOf<#ident, #plaintext>)
    }

    /// The output of the encrypted field `field`, of the stored struct
    /// `ty`, as a field of the record. That output has the labels of the
    /// record. The span is the span of the field type.
    fn field_output(&self, field: &RecordField, ty: &Type) -> TokenStream {
        let record = self.record_module();
        let plaintext_field = self.plaintext_field(field);
        let labels = self.labels();
        quote_spanned!(ty.span()=> #record::FieldOutputOf<#ty, #plaintext_field, #labels>)
    }

    /// The function that makes a segment of the declaration of the stored
    /// struct `ty`, the type of `field`: `segment_of`. The segment is a
    /// label when `ty` stores the path.
    fn segment_of(&self, field: &RecordField, ty: &Type) -> TokenStream {
        let record = self.record_module();
        let plaintext_field = self.plaintext_field(field);
        quote_spanned!(ty.span()=> #record::segment_of::<#ty, #plaintext_field>)
    }

    /// The type of the declaration of `field`, and the statement that adds
    /// the field to `record`. An encrypted field is the declaration of its
    /// stored struct, with one segment: the segment of the field. A
    /// passthrough field is a passthrough of the record.
    fn field_declaration(
        &self,
        field: &RecordField,
        record: &Ident,
        record_type: TokenStream,
    ) -> (TokenStream, TokenStream) {
        let items = self.record_module();
        let entry = field.name();
        let ty = match &field.stores {
            Stores::Encrypted { ty, .. } => ty,
            Stores::Passthrough(ty) => {
                // The passthrough states the type of the field, so its value
                // keeps that type: no frame is written or parsed.
                return (
                    quote!(#items::WithField<#record_type, #items::Passthrough<#ty>>),
                    quote! {
                        let #record = #items::RecordDeclaration::field(
                            #record,
                            #entry,
                            #items::passthrough().of::<#ty>()
                        );
                    },
                );
            }
        };
        let (declaration_type, path) = self.encrypted_declaration(field, ty);
        let span = ty.span();
        let call = spanned_call(
            span,
            quote!(#items::RecordDeclaration::field),
            quote!(#record, #entry, #path),
        );
        (
            quote!(#items::WithField<#record_type, #declaration_type>),
            quote! {
                let #record = #call;
            },
        )
    }

    /// The type and the value of the declaration of the encrypted field
    /// `field`: the declaration of its stored struct `ty`, with one
    /// segment. The segment is the `const` item of the field that
    /// [`segments`](Self::segments) writes.
    fn encrypted_declaration(&self, field: &RecordField, ty: &Type) -> (TokenStream, TokenStream) {
        let items = self.record_module();
        let private = self.private_module();
        let declared = quote!(#private::declared);
        let plaintext_field = self.plaintext_field(field);
        // The type has the span of the field type too. So a field type that
        // is not a stored struct of its plaintext field is refused there.
        let declaration_type = respanned(
            quote! {
                #declared::Path<#declared::IndexedOf<#ty, #plaintext_field>, #declared::SegmentOf<#ty, #plaintext_field>>
            },
            ty.span(),
        );
        // The call has the span of the field type. A field may not fit the
        // record, such as a field that stores the path in a record whose
        // path is not a label. Then the compiler points at the field type.
        let span = ty.span();
        let segment = self.field_segment(field).to_token_stream();
        let segment = spanned_call(span, self.segment_of(field, ty), segment);
        let indexed = respanned(
            quote!(#items::declaration_of::<#ty, #plaintext_field>()),
            span,
        );
        let path = spanned_call(
            span,
            quote!(#declared::Declaration::path),
            quote!(#indexed, #segment),
        );
        (declaration_type, path)
    }

    /// The checks of `field`, each in a `const` item. The plaintext has the
    /// field of its name. An encrypted field is a stored struct of the
    /// plaintext field. A passthrough field has the type of the plaintext
    /// field: the plaintext field is assigned to a value of its type.
    ///
    /// An encrypted field with no `path` attribute takes its name as its
    /// segment. One more check refuses it when its type states a path of
    /// another text. The program could read the name as the segment, and
    /// the path of the type as the segment too.
    ///
    /// A last check refuses an encrypted field whose type states a
    /// partition or a bind. A field takes the partition and the bind of
    /// its record.
    ///
    /// Each token of the first check has the span of the name of the field.
    /// So the compiler points at that name when the plaintext lacks it, and
    /// at the segment check. The other checks point at the type of the
    /// field.
    fn field_checks(&self, field: &RecordField) -> TokenStream {
        let private = self.private_module();
        let record = self.record_module();
        let plaintext = &self.plaintext;
        let name = field.name();
        let has_field = field.spanned(quote! {
            #record::check_plaintext_field::<#plaintext, { #record::field_key(#name) }>
        });
        let plaintext_field = self.plaintext_field(field);
        let checks = match &field.stores {
            Stores::Encrypted { ty, path } => {
                let stored = quote_spanned!(ty.span()=> #record::check_stored_field::<#ty, #plaintext_field>);
                let segment = path.is_none().then(|| {
                    let message = format_text(&format!(
                        "the field `{name}` has the type `{ty}`, and `{ty}` states a path of its \
                         own. A field of such a type states its segment, unless its name is \
                         that path. Add `#[stash(path = \"{name}\")]` to the field",
                        ty = written(ty),
                    ));
                    field.spanned(quote! {
                        const _: () = ::core::assert!(
                            #record::takes_field_name(
                                <#ty as #private::StoredStruct<#plaintext_field>>::SEGMENT,
                                #name,
                            ),
                            #message,
                        );
                    })
                });
                let message = format_text(&format!(
                    "the field `{name}` has the type `{ty}`, and `{ty}` states a partition or a \
                     bind of its own. A field of a stored record takes the partition and the bind \
                     of its record. Give the field a type with no `partition(..)` or `bind(..)`, \
                     and state them on the record",
                    ty = written(ty),
                ));
                let own_labels = respanned(
                    quote! {
                        const _: () = ::core::assert!(
                            !<#ty as #private::StoredStruct<#plaintext_field>>::HAS_PARTITION_OR_BIND,
                            #message,
                        );
                    },
                    ty.span(),
                );
                quote! {
                    const _: fn() = #stored;
                    #segment
                    #own_labels
                }
            }
            Stores::Passthrough(ty) => {
                let check = respanned(
                    quote!(#record::check_passthrough::<#plaintext_field, #ty>),
                    ty.span(),
                );
                quote!(const _: fn() = #check;)
            }
        };
        quote! {
            const _: fn() = #has_field;
            #checks
        }
    }

    /// The visitor of the stored record, and the `Transcode` impl.
    fn visitor(&self) -> TokenStream {
        let private = self.private_module();
        let record = self.record_module();
        let names = &self.names;
        let reader_type = names.ident("READER");
        let reader = names.ident("reader");
        let key = names.ident("key");
        let read = names.ident("read");
        let value_type = names.ident("VALUE");

        let name = &self.ident;
        let plaintext = &self.plaintext;
        let vis = &self.vis;
        let visitor = self.visitor_name();
        let error = quote!(#record::TranscodeError);

        // Each field of the visitor: the value read so far, if any.
        let visitor_fields = self.fields.iter().map(|field| {
            let ident = &field.ident;
            let ty = field.stores.ty();
            quote!(#ident: ::core::option::Option<#ty>)
        });
        let new_fields = self.fields.iter().map(|field| {
            let ident = &field.ident;
            quote!(#ident: ::core::option::Option::None)
        });
        let built = self.fields.iter().map(|field| {
            let ident = &field.ident;
            let entry = field.name();
            quote! {
                #ident: self.#ident.ok_or(#error::FieldMissing { field: #entry })?
            }
        });

        // A record of one field names every field, so `..self` would have no effect.
        let rest = (self.fields.len() > 1).then(|| quote!(..self));
        let arms = self.fields.iter().map(|field| {
            let ident = &field.ident;
            let entry = field.name();
            let value = match &field.stores {
                Stores::Encrypted { ty, .. } => {
                    let output = self.field_output(field, ty);
                    quote_spanned! {ty.span()=>
                        #record::Reader::read(
                            #reader,
                            <#ty as #private::Transcode<#private::SealedValue, #output>>::visitor(),
                        )?
                    }
                }
                Stores::Passthrough(ty) => {
                    quote! {
                        #record::Reader::read(#reader, #record::PassthroughVisitor::<#ty>::new(#entry))?
                    }
                }
            };
            quote! {
                #entry => {
                    if self.#ident.is_some() {
                        return ::core::result::Result::Err(#error::EntryRepeated { field: #entry });
                    }
                    let #read = #value;
                    ::core::result::Result::Ok(Self {
                        #ident: ::core::option::Option::Some(#read),
                        #rest
                    })
                }
            }
        });

        let visitor_doc = format!(
            "The visitor that builds a [`{name}`] from the output of its record. \
             `#[derive(EncryptTarget)]` writes it.\n\n\
             The visitor reads each entry with the visitor of the type of its field. It refuses \
             an entry that no field takes, a second entry for one field, and a field with no \
             entry."
        );

        quote! {
            #[doc = #visitor_doc]
            #vis struct #visitor {
                #(#visitor_fields,)*
            }

            impl #visitor {
                /// A visitor that has read no entry of the output.
                #vis fn new() -> Self {
                    Self {
                        #(#new_fields,)*
                    }
                }

                /// The stored record of each entry that the visitor read.
                fn into_stored(self) -> ::core::result::Result<#name, #error> {
                    ::core::result::Result::Ok(#name {
                        #(#built,)*
                    })
                }
            }

            impl ::core::default::Default for #visitor {
                fn default() -> Self {
                    Self::new()
                }
            }

            impl #private::Visitor<#private::SealedValue> for #visitor {
                type Value = #name;
                type Error = #error;

                fn encrypted<#reader_type>(self, _: #reader_type) -> ::core::result::Result<#name, #error>
                where
                    #reader_type: #private::OutputsReader<#private::SealedValue>,
                {
                    ::core::result::Result::Err(#error::NotARecord)
                }

                fn sequence<#reader_type>(self, _: #reader_type) -> ::core::result::Result<#name, #error>
                where
                    #reader_type: #record::SequenceReader<#private::SealedValue>,
                {
                    ::core::result::Result::Err(#error::NotARecord)
                }

                fn map<#reader_type>(self, #reader: #reader_type) -> ::core::result::Result<#name, #error>
                where
                    #reader_type: #record::MapReader<#private::SealedValue>,
                {
                    #record::MapReader::read_entries(#reader, self)?.into_stored()
                }

                fn passthrough<#value_type>(self, _: #value_type) -> ::core::result::Result<#name, #error>
                where
                    #value_type: #record::Encrypt,
                {
                    ::core::result::Result::Err(#error::NotARecord)
                }
            }

            impl #record::EntryVisitor<#private::SealedValue> for #visitor {
                type Error = #error;

                fn entry<#reader_type>(
                    self,
                    #key: &::core::primitive::str,
                    #reader: #reader_type,
                ) -> ::core::result::Result<Self, #error>
                where
                    #reader_type: #record::Reader<#private::SealedValue>,
                {
                    match #key {
                        #(#arms)*
                        _ => ::core::result::Result::Err(#error::EntryNotAField {
                            key: ::std::borrow::ToOwned::to_owned(#key),
                        }),
                    }
                }
            }

            impl #private::Transcode<#private::SealedValue, #record::DeclaredOutputOf<#name, #plaintext>> for #name {
                type Visitor = #visitor;

                fn visitor() -> #visitor {
                    #visitor::new()
                }
            }
        }
    }

    /// The `IntoOutput` impl: the way back.
    ///
    /// The derive refuses a stored record with no encrypted field. So the
    /// first encrypted field gives the labels of the record.
    fn output_impl(&self) -> TokenStream {
        let private = self.private_module();
        let record = self.record_module();
        let names = &self.names;
        let parts = names.ident("parts");

        let name = &self.ident;
        let plaintext = &self.plaintext;
        let error = quote!(#record::TranscodeError);
        let first = self.first_encrypted();
        let first_segment_of = self.segment_of(first, first.stores.ty());
        let record_segment = self.record_segment();
        let segment = self
            .context
            .segment()
            .map(|segment| quote_spanned!(segment.span()=> #first_segment_of(#record_segment)));

        let steps = self.fields.iter().enumerate().map(|(index, field)| {
            let local = names.indexed("field", index);
            let ident = &field.ident;
            let entry = field.name();
            match &field.stores {
                Stores::Passthrough(_) => quote! {
                    let #local = #record::output::Passthrough::new(self.#ident);
                },
                Stores::Encrypted { ty, .. } => {
                    let output = self.field_output(field, ty);
                    let output = quote_spanned! {ty.span()=>
                        <#ty as #private::IntoOutput<#output>>::into_output(self.#ident)?
                    };
                    if index == self.first {
                        quote! {
                            let (#parts, #local) = #record::RecordParts::first(#segment, #entry, #output)?;
                        }
                    } else {
                        quote! {
                            let #local = #parts.take(#entry, #output)?;
                        }
                    }
                }
            }
        });
        let entries = self.fields.iter().enumerate().rev().fold(
            quote!(#record::HNil),
            |rest, (index, field)| {
                let local = names.indexed("field", index);
                let entry = field.name();
                quote!(#record::HCons(#record::Entry::new(#entry, #local), #rest))
            },
        );

        quote! {
            impl #private::IntoOutput<#record::DeclaredOutputOf<#name, #plaintext>> for #name {
                type Error = #error;

                fn into_output(self) -> ::core::result::Result<#record::DeclaredOutputOf<#name, #plaintext>, #error> {
                    #(#steps)*
                    ::core::result::Result::Ok(#parts.into_output(#entries))
                }
            }
        }
    }

    /// The type and the value of the record before its fields, as
    /// `context` declares it: its path, its partition, and its bind. The
    /// segment of the path has the kind of the segment of the first
    /// encrypted field: a label when that field stores the path.
    fn record_before_its_fields(&self, context: &ContextAttributes) -> (TokenStream, TokenStream) {
        let private = self.private_module();
        let record = self.record_module();
        let declared = quote!(#private::declared);
        let first = self.first_encrypted();
        let first_type = first.stores.ty();
        let first_plaintext = self.plaintext_field(first);
        let segment_type = respanned(
            quote!(#declared::SegmentOf<#first_type, #first_plaintext>),
            first_type.span(),
        );
        let segment_value = self.segment_of(first, first_type);
        let path_segment = self.record_segment().to_token_stream();
        (
            context.declaration_type(&declared, quote!(#record::Record), &segment_type),
            context.declaration_value_of(
                &declared,
                quote!(#record::record()),
                &segment_value,
                Some(&path_segment),
            ),
        )
    }

    /// The name of the `const` item of the segment of the record.
    fn record_segment(&self) -> Ident {
        self.names.ident("RECORD_SEGMENT")
    }

    /// The name of the `const` item of the segment of the encrypted field
    /// `field`.
    fn field_segment(&self, field: &RecordField) -> Ident {
        let index = self
            .fields
            .iter()
            .position(|each| each.ident == field.ident)
            .unwrap_or_else(|| unreachable!("`field` is a field of this record"));
        self.names.indexed("SEGMENT", index)
    }

    /// The segment of the record and of each encrypted field, each in a
    /// `const` item. The declaration of the record and each field
    /// reference name the items. So `segment!` refuses a segment that
    /// breaks the rule once, at the string.
    fn segments(&self) -> TokenStream {
        let private = self.private_module();
        let declared = quote!(#private::declared);
        let record = self.context.segment_call(&declared).map(|call| {
            let name = self.record_segment();
            quote!(const #name: #declared::PathSegment = #call;)
        });
        let fields = self.fields.iter().filter_map(|field| {
            let segment = field.segment()?;
            let name = self.field_segment(field);
            let call = respanned(quote!(#declared::segment!(#segment)), segment.span());
            Some(quote!(const #name: #declared::PathSegment = #call;))
        });
        quote! {
            #record
            #(#fields)*
        }
    }

    /// The field reference of each encrypted field, such as
    /// `EncryptedUser::EMAIL` for the field `email`. A passthrough field
    /// has none.
    ///
    /// Each is a constant of the struct, with the visibility of the field.
    /// Its name is the name of the field in capitals. Its type names the
    /// declaration of the field alone, then the stored type of the field.
    ///
    /// The record part of each field reference states a `given` value in
    /// place of each value that the record reads from a field. A field
    /// alone has no other field to read it from, so the caller gives it.
    ///
    /// The declaration of the record adds each field with
    /// `RecordDeclaration::field`. It has the bounds on the field that
    /// `only` has. So a field reference builds its field alone with
    /// no bound, and a field that does not fit its record is one error.
    /// One `const` item checks the record part of the field references.
    fn field_references(&self) -> TokenStream {
        let items = self.record_module();
        let name = &self.ident;
        let (record_type, record_value) =
            self.record_before_its_fields(&self.context.with_fields_read_given());
        let constants = self.fields.iter().filter_map(|field| {
            let Stores::Encrypted { ty, .. } = &field.stores else {
                return None;
            };
            let (field_type, field_value) = self.encrypted_declaration(field, ty);
            let entry = field.name();
            let vis = &field.vis;
            let constant = field.constant();
            let doc = format!(
                "The field `{entry}` of this record, alone: the first argument of \
                 `encrypt_with` and `decrypt_with`."
            );
            Some(quote! {
                #[doc = #doc]
                #vis const #constant: #items::FieldReference<
                    #items::OnlyField<#record_type, #field_type>,
                    #ty,
                > = #items::FieldReference::new(#entry, || {
                    #items::only_field(#record_value, #field_value)
                });
            })
        });
        // A program uses the field references that it needs. One that it
        // does not use is not dead code of the program, so the compiler
        // does not warn on it.
        // The check is outside the impl, where `Self` names nothing. So it
        // names the record in place of each `Self`.
        let checked = self_named(record_type.clone(), name);
        quote! {
            const _: fn() = #items::check_only_field_record::<#checked>;

            #[allow(dead_code)]
            impl #name {
                #(#constants)*
            }
        }
    }

    /// The `Declared` impl, and the `const` items beside it that check the
    /// plaintext, each field, and the agreement of the struct with its
    /// declaration.
    fn declared_impl(&self) -> TokenStream {
        let private = self.private_module();
        let record = self.record_module();
        let declared = quote!(#private::declared);
        let local = self.names.ident("record");
        let name = &self.ident;
        let plaintext = &self.plaintext;

        let (record_type, record_value) = self.record_before_its_fields(&self.context);
        let (ty, steps) = self.fields.iter().fold(
            (record_type, Vec::new()),
            |(record_type, mut steps), field| {
                let (ty, step) = self.field_declaration(field, &local, record_type);
                steps.push(step);
                (ty, steps)
            },
        );

        // The plaintext names its fields only when the program compiles. So
        // a `const fn` compares them with the fields of the record. A
        // plaintext that is not a struct with named fields has no `NAMES`.
        let record_name = name.to_string();
        let field_names = self.fields.iter().map(RecordField::name);
        let plaintext_text = written(plaintext);
        let fields_check = respanned(
            quote! {
                #record::check_record_fields(
                    #record_name,
                    &[#(#field_names),*],
                    #plaintext_text,
                    <#plaintext as #record::NamedFields>::NAMES,
                )
            },
            plaintext.span(),
        );
        let field_checks = self.fields.iter().map(|field| self.field_checks(field));
        let field_read_checks = self.field_read_checks();
        let check = quote_spanned!(name.span()=> #declared::check_declared::<#name, #plaintext>);

        quote! {
            impl #declared::Declared<#plaintext> for #name {
                type Declaration = #ty;

                fn declaration() -> Self::Declaration {
                    let #local = #record_value;
                    #(#steps)*
                    #local
                }
            }

            // The plaintext is a struct with named fields. The record has
            // each field of the plaintext, and the plaintext has each field
            // of the record. Each field type fits its plaintext field. The
            // struct is built from the typed output of its declaration.
            const _: () = #fields_check;
            #(#field_checks)*
            #field_read_checks
            const _: fn() = #check;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    /// The code that the derive writes for `input`, as text.
    fn expand(input: DeriveInput) -> String {
        encrypt_target(&input)
            .unwrap_or_else(|error| panic!("the derive should take the input: {error}"))
            .to_string()
    }

    /// The refusal of `input`.
    fn refusal(input: DeriveInput) -> String {
        match encrypt_target(&input) {
            Ok(_) => panic!("the derive should refuse the input"),
            Err(error) => error.to_string(),
        }
    }

    /// `text` with no whitespace.
    fn squeezed(text: &str) -> String {
        text.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// True when `text` has `fragment`, spaces aside.
    fn has(text: &str, fragment: &str) -> bool {
        squeezed(text).contains(&squeezed(fragment))
    }

    /// The stored record of the tests: one passthrough field and three
    /// encrypted fields, under a labelled partition. The field `note` has
    /// a `path` attribute.
    fn users() -> DeriveInput {
        parse_quote! {
            #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
            pub struct EncryptedUser {
                #[stash(passthrough)]
                pub id: u64,
                pub email: Email,
                pub nickname: Text,
                #[stash(path = "user_note")]
                pub note: Notes,
            }
        }
    }

    mod given_a_stored_record {
        use super::*;

        #[test]
        fn declares_a_record_with_the_path_and_the_partition() {
            let text = expand(users());

            assert!(
                has(
                    &text,
                    "let record1 = :: stack_encrypt :: __private :: declared :: Declaration :: \
                     partition (:: stack_encrypt :: __private :: declared :: Declaration :: path \
                     (:: stack_encrypt :: __private :: record :: record (),"
                ),
                "the record should take the path, then the partition: {text}"
            );
            assert!(
                has(
                    &text,
                    ":: stack_encrypt :: __private :: record :: segment_of :: < Email , :: \
                     stack_encrypt :: __private :: record :: PlaintextFieldType < User , { :: \
                     stack_encrypt :: __private :: record :: field_key (\"email\") } > > \
                     (RECORD_SEGMENT)"
                ),
                "the segment of the record should take the role of the first encrypted field: \
                 {text}"
            );
            assert!(
                has(
                    &text,
                    "const RECORD_SEGMENT : :: stack_encrypt :: __private :: declared :: \
                     PathSegment = :: stack_encrypt :: __private :: declared :: segment ! \
                     (\"users\") ;"
                ),
                "the segment of the record should be written once, in a `const` item: {text}"
            );
        }

        #[test]
        fn gives_each_encrypted_field_its_own_segment() {
            let text = expand(users());

            for (ty, entry, segment, index) in [
                ("Email", "email", "email", 1),
                ("Text", "nickname", "nickname", 2),
                ("Notes", "note", "user_note", 3),
            ] {
                assert!(
                    has(
                        &text,
                        &format!(
                            "let record1 = :: stack_encrypt :: __private :: record :: \
                             RecordDeclaration :: field (record1 , \"{entry}\" , :: stack_encrypt \
                             :: __private :: declared :: Declaration :: path (:: stack_encrypt :: \
                             __private :: record :: declaration_of :: < {ty} ,"
                        )
                    ),
                    "the field `{entry}` should be the declaration of its type: {text}"
                );
                assert!(
                    has(
                        &text,
                        &format!(
                            "{{ :: stack_encrypt :: __private :: record :: field_key \
                             (\"{entry}\") }} > > (SEGMENT_{index}))) ;"
                        )
                    ),
                    "the field `{entry}` should have the segment `{segment}`: {text}"
                );
                assert!(
                    has(
                        &text,
                        &format!(
                            "const SEGMENT_{index} : :: stack_encrypt :: __private :: declared :: \
                             PathSegment = :: stack_encrypt :: __private :: declared :: segment ! \
                             (\"{segment}\") ;"
                        )
                    ),
                    "the segment `{segment}` should be written once, in a `const` item: {text}"
                );
            }
        }

        #[test]
        fn declares_the_passthrough_field_as_a_passthrough_of_its_type() {
            let text = expand(users());

            assert!(
                has(
                    &text,
                    "let record1 = :: stack_encrypt :: __private :: record :: RecordDeclaration :: \
                     field (record1 , \"id\" , :: stack_encrypt :: __private :: record :: \
                     passthrough () . of :: < u64 > ()) ;"
                ),
                "the passthrough field should state the type of the field: {text}"
            );
        }

        #[test]
        fn checks_the_plaintext_and_each_field() {
            let text = expand(users());

            for fragment in [
                "const _ : () = :: stack_encrypt :: __private :: record :: check_record_fields \
                 (\"EncryptedUser\" , & [\"id\" , \"email\" , \"nickname\" , \"note\"] , \
                 \"User\" , < User as :: stack_encrypt :: __private :: record :: NamedFields > :: \
                 NAMES ,) ;",
                ":: stack_encrypt :: __private :: record :: check_plaintext_field :: < User , { \
                 :: stack_encrypt :: __private :: record :: field_key (\"id\") } >",
                ":: stack_encrypt :: __private :: record :: check_passthrough :: < :: \
                 stack_encrypt :: __private :: record :: PlaintextFieldType < User , { :: \
                 stack_encrypt :: __private :: record :: field_key (\"id\") } > , u64 >",
                ":: stack_encrypt :: __private :: record :: check_stored_field :: < Email ,",
                ":: stack_encrypt :: __private :: record :: check_stored_field :: < Notes ,",
                ":: stack_encrypt :: __private :: declared :: check_declared :: < EncryptedUser , \
                 User >",
            ] {
                assert!(
                    has(&text, fragment),
                    "the derive should write the check `{fragment}`: {text}"
                );
            }
        }

        #[test]
        fn takes_the_path_and_the_labels_of_the_record_from_the_first_encrypted_field() {
            let text = expand(users());

            assert!(
                has(
                    &text,
                    "let (parts , field_1) = :: stack_encrypt :: __private :: record :: \
                     RecordParts :: first ("
                ),
                "the first encrypted field should give the parts of the record: {text}"
            );
            assert!(
                has(&text, "let field_2 = parts . take (\"nickname\" ,"),
                "a later encrypted field should be compared with the first: {text}"
            );
            assert!(
                has(
                    &text,
                    "let field_0 = :: stack_encrypt :: __private :: record :: output :: \
                     Passthrough :: new (self . id) ;"
                ),
                "the passthrough field should give its value as it is: {text}"
            );
        }

        #[test]
        fn writes_a_visitor_with_the_visibility_of_the_struct() {
            let text = expand(users());

            assert!(
                has(&text, "pub struct EncryptedUserVisitor {"),
                "the visitor should have the visibility of the struct: {text}"
            );
            assert!(
                has(
                    &text,
                    "\"email\" => { if self . email . is_some () { return :: core :: result :: \
                     Result :: Err (:: stack_encrypt :: __private :: record :: TranscodeError :: \
                     EntryRepeated { field : \"email\" }) ; }"
                ),
                "the visitor should refuse a second entry for a field: {text}"
            );
        }

        #[test]
        fn the_visitor_names_the_record_in_a_field_type() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users")]
                pub struct EncryptedUser {
                    #[stash(passthrough)]
                    pub id: <Self as HasId>::Id,
                    pub email: <Self as HasEmail>::Email,
                }
            });

            assert!(
                has(
                    &text,
                    "id : :: core :: option :: Option < < EncryptedUser as HasId > :: Id >"
                ),
                "the passthrough field type should name the record: {text}"
            );
            assert!(
                has(&text, "< EncryptedUser as HasEmail > :: Email"),
                "the encrypted field type should name the record: {text}"
            );
            assert!(
                !has(&text, "< Self as HasId >") && !has(&text, "< Self as HasEmail >"),
                "no field type should name `Self`: {text}"
            );
        }

        #[test]
        fn names_the_record_in_its_plaintext() {
            let text = expand(parse_quote! {
                #[stash(record = <Self as HasRecord>::Record, path = "users")]
                pub struct EncryptedUser {
                    pub email: Email,
                }
            });

            for fragment in [
                ":: stack_encrypt :: __private :: record :: check_plaintext_field :: < < \
                 EncryptedUser as HasRecord > :: Record , { :: stack_encrypt :: __private :: \
                 record :: field_key (\"email\") } >",
                ":: stack_encrypt :: __private :: declared :: check_declared :: < EncryptedUser , \
                 < EncryptedUser as HasRecord > :: Record >",
            ] {
                assert!(
                    has(&text, fragment),
                    "the derive should name the record in `{fragment}`: {text}"
                );
            }
            assert!(
                !has(&text, "< Self as HasRecord >"),
                "the plaintext should not name `Self`: {text}"
            );
        }
    }

    mod given_the_field_references {
        use super::*;

        #[test]
        fn writes_one_for_each_encrypted_field_with_its_visibility() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users", partition(label, TenantId<u64>))]
                pub struct EncryptedUser {
                    #[stash(passthrough)]
                    pub id: u64,
                    pub email: Email,
                    note: Notes,
                }
            });

            assert!(
                has(
                    &text,
                    "pub const EMAIL : :: stack_encrypt :: __private :: record :: FieldReference <"
                ),
                "the public field `email` should have a public field reference: {text}"
            );
            assert!(
                has(
                    &text,
                    "const NOTE : :: stack_encrypt :: __private :: record :: FieldReference <"
                ) && !has(&text, "pub const NOTE"),
                "the private field `note` should have a private field reference: {text}"
            );
            assert!(
                !has(&text, "const ID"),
                "the passthrough field `id` should have no field reference: {text}"
            );
        }

        #[test]
        fn names_the_stored_type_of_the_field() {
            let text = squeezed(&expand(users()));

            assert!(
                text.contains(
                    ",Email,>=::stack_encrypt::__private::record::FieldReference::new(\"email\""
                ),
                "the type of the field reference should end with the stored type of the field: {text}"
            );
        }

        #[test]
        fn builds_the_field_alone_under_the_record() {
            let text = expand(users());

            assert!(
                has(
                    &text,
                    ":: stack_encrypt :: __private :: record :: FieldReference :: new (\"email\" , \
                     || { :: stack_encrypt :: __private :: record :: only_field (:: \
                     stack_encrypt :: __private :: declared :: Declaration :: \
                     partition (:: stack_encrypt :: __private :: declared :: Declaration :: path \
                     (:: stack_encrypt :: __private :: record :: record () ,"
                ),
                "the field reference should build the record, then the field alone: {text}"
            );
            assert!(
                has(
                    &text,
                    "const _ : fn () = :: stack_encrypt :: __private :: record :: \
                     check_only_field_record :: < :: stack_encrypt :: __private :: declared :: \
                     Partition <"
                ),
                "one item should check the record part of the field references: {text}"
            );
            assert!(
                has(&text, "\"email\" , :: stack_encrypt :: __private :: declared :: Declaration :: path (:: stack_encrypt :: __private :: record :: declaration_of :: < Email ,"),
                "the field alone should be the declaration of its type: {text}"
            );
        }

        #[test]
        fn gives_each_value_that_the_record_reads_from_a_field() {
            let text = expand(parse_quote! {
                #[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
                pub struct EncryptedAccount {
                    #[stash(passthrough)]
                    pub id: u64,
                    pub email: Email,
                }
            });
            let start = squeezed(&text)
                .find("constEMAIL")
                .expect("the derive should write the field reference");
            let reference = &squeezed(&text)[start..];

            assert!(
                reference.contains("given::<UniqueId<u64>>()"),
                "the field reference should take the bind from the caller: {text}"
            );
            assert!(
                !reference.contains("from_field"),
                "the field reference should read no field: {text}"
            );
        }
    }

    mod given_the_segment_of_each_field {
        use super::*;

        #[test]
        fn checks_the_path_of_the_type_of_each_field_with_no_path_attribute() {
            let text = expand(users());

            for (ty, entry) in [("Email", "email"), ("Text", "nickname")] {
                assert!(
                    has(
                        &text,
                        &format!(
                            "const _ : () = :: core :: assert ! (:: stack_encrypt :: __private :: \
                             record :: takes_field_name (< {ty} as :: stack_encrypt :: __private \
                             :: StoredStruct < :: stack_encrypt :: __private :: record :: \
                             PlaintextFieldType < User , {{ :: stack_encrypt :: __private :: \
                             record :: field_key (\"{entry}\") }} > >> :: SEGMENT , \"{entry}\" ,) ,"
                        )
                    ),
                    "the field `{entry}` should check the path of its type: {text}"
                );
                assert!(
                    has(
                        &text,
                        &format!(
                            "\"the field `{entry}` has the type `{ty}`, and `{ty}` states a path \
                             of its own."
                        )
                    ),
                    "the check of `{entry}` should name the field and its type: {text}"
                );
            }
        }

        #[test]
        fn does_not_check_the_path_of_the_type_of_a_field_with_a_path_attribute() {
            let text = expand(users());

            assert_eq!(
                squeezed(&text).matches("takes_field_name").count(),
                2,
                "only the two fields with no path attribute should be checked: {text}"
            );
            assert!(
                !has(&text, "`Notes` states a path of its own"),
                "the field `note` should not be checked: {text}"
            );
        }

        #[test]
        fn names_a_type_in_the_message_as_a_program_writes_it() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    email: eql::TextEq<u8>,
                }
            });

            assert!(
                text.contains("the field `email` has the type `eql::TextEq<u8>`"),
                "the message should name the type with no spaces: {text}"
            );
        }

        #[test]
        fn refuses_two_fields_with_one_segment() {
            for input in [
                parse_quote! {
                    #[stash(record = User, path = "users")]
                    struct EncryptedUser {
                        email: Email,
                        #[stash(path = "email")]
                        mail: Email,
                    }
                },
                parse_quote! {
                    #[stash(record = User, path = "users")]
                    struct EncryptedUser {
                        #[stash(path = "email")]
                        email: Email,
                        #[stash(path = "email")]
                        mail: Email,
                    }
                },
            ] {
                let text = refusal(input);

                assert!(
                    has(
                        &text,
                        "the fields `email` and `mail` have the same segment, `email`."
                    ) && has(
                        &text,
                        "Give the field `mail` another segment with `#[stash(path = \"..\")]`"
                    ),
                    "the refusal should name both fields and the segment: {text}"
                );
            }
        }

        #[test]
        fn refuses_two_fields_with_one_field_reference() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    email: Email,
                    eMail: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "the fields `email` and `eMail` have the same field reference, `EMAIL`."
                ),
                "the refusal should name both fields and the constant: {text}"
            );
        }

        #[test]
        fn takes_a_passthrough_field_named_like_an_encrypted_field() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    email: Email,
                    #[stash(passthrough)]
                    eMail: String,
                }
            });

            assert_eq!(
                squeezed(&text).matches("constEMAIL:").count(),
                1,
                "only the encrypted field should have a field reference: {text}"
            );
        }

        #[test]
        fn takes_a_passthrough_field_named_as_the_segment_of_another_field() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(passthrough)]
                    id: u64,
                    #[stash(path = "id")]
                    email: Email,
                }
            });

            assert!(
                has(&text, "segment ! (\"id\")"),
                "a passthrough field has no segment, so the segment `id` should be free: {text}"
            );
        }
    }

    mod given_the_partition_and_the_bind_of_a_field_type {
        use super::*;

        #[test]
        fn refuses_a_partition_or_a_bind_of_the_type_of_each_encrypted_field() {
            let text = expand(users());

            for (ty, entry) in [("Email", "email"), ("Text", "nickname"), ("Notes", "note")] {
                assert!(
                    has(
                        &text,
                        &format!(
                            "const _ : () = :: core :: assert ! (! < {ty} as :: stack_encrypt :: \
                             __private :: StoredStruct < :: stack_encrypt :: __private :: record \
                             :: PlaintextFieldType < User , {{ :: stack_encrypt :: __private :: \
                             record :: field_key (\"{entry}\") }} > >> :: HAS_PARTITION_OR_BIND ,"
                        )
                    ),
                    "the field `{entry}` should refuse a partition or a bind of its type: {text}"
                );
                assert!(
                    has(
                        &text,
                        &format!(
                            "\"the field `{entry}` has the type `{ty}`, and `{ty}` states a \
                             partition or a bind of its own."
                        )
                    ),
                    "the refusal of `{entry}` should name the field and its type: {text}"
                );
            }
        }

        #[test]
        fn does_not_check_a_passthrough_field() {
            let text = expand(users());

            assert_eq!(
                squeezed(&text).matches("HAS_PARTITION_OR_BIND").count(),
                3,
                "only the three encrypted fields should be checked: {text}"
            );
        }
    }

    mod given_the_attributes_of_a_field {
        use super::*;

        #[test]
        fn refuses_a_path_on_a_passthrough_field() {
            for input in [
                parse_quote! {
                    #[stash(record = User, path = "users")]
                    struct EncryptedUser {
                        #[stash(passthrough, path = "id")]
                        id: u64,
                        email: Email,
                    }
                },
                parse_quote! {
                    #[stash(record = User, path = "users")]
                    struct EncryptedUser {
                        #[stash(path = "id")]
                        #[stash(passthrough)]
                        id: u64,
                        email: Email,
                    }
                },
            ] {
                let text = refusal(input);

                assert!(
                    has(&text, "a passthrough field has no path"),
                    "the refusal should say that a passthrough field has no path: {text}"
                );
            }
        }

        #[test]
        fn refuses_a_path_that_is_a_list() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(path = ["profile", "email"])]
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "`path` takes one string: a field of a stored record has one segment. The \
                     record states the segment of the parent. Name the field with one segment, \
                     such as `path = \"email\"`"
                ),
                "the refusal should be the refusal of a list on a field: {text}"
            );
        }

        #[test]
        fn refuses_passthrough_twice() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(passthrough, passthrough)]
                    id: u64,
                    email: Email,
                }
            });

            assert!(
                has(&text, "`passthrough` is given twice"),
                "the refusal should name the second `passthrough`: {text}"
            );
        }

        #[test]
        fn refuses_a_path_that_is_not_a_string() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(path = email)]
                    email: Email,
                }
            });

            assert!(
                has(&text, "`path` is a string"),
                "the refusal should ask for a string: {text}"
            );
        }

        #[test]
        fn refuses_a_second_path() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(path = "email", path = "mail")]
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "`path` is given twice: a field of a stored record has one segment"
                ),
                "the refusal should name the second `path`: {text}"
            );
        }

        #[test]
        fn makes_the_segment_of_the_attribute_with_segment() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(path = "mail")]
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    ":: stack_encrypt :: __private :: declared :: segment ! (\"mail\")"
                ),
                "the segment of the attribute should be made with `segment!`: {text}"
            );
        }
    }

    mod given_the_attributes_of_a_struct {
        use super::*;

        #[test]
        fn refuses_plaintext_beside_record() {
            let text = refusal(parse_quote! {
                #[stash(record = User, plaintext = User, path = "users")]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "names its plaintext struct with `record = Type` alone"
                ),
                "the refusal should say to keep `record` alone: {text}"
            );
        }

        #[test]
        fn refuses_record_twice() {
            let text = refusal(parse_quote! {
                #[stash(record = User, record = Admin, path = "users")]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "`record` is given twice: a stored record stores the encrypted form of one \
                     plaintext struct"
                ),
                "the refusal should name the second `record`: {text}"
            );
        }

        #[test]
        fn refuses_an_error() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users", error = MyError)]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(&text, "its error is always `TranscodeError`"),
                "the refusal should say that the error is fixed: {text}"
            );
        }

        #[test]
        fn refuses_fields_with_no_names() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser(Email);
            });

            assert!(
                has(
                    &text,
                    "each field of a stored record stores the encrypted form of the plaintext \
                     field of the same name"
                ),
                "the refusal should say what each field stores: {text}"
            );
        }

        #[test]
        fn refuses_a_record_with_no_path() {
            let text = refusal(parse_quote! {
                #[stash(record = User)]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(&text, "the stored record `EncryptedUser` has no `path`"),
                "the refusal should ask for a path: {text}"
            );
        }

        #[test]
        fn refuses_a_path_of_two_segments() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = ["tenants", "users"])]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "a path has one segment for each node, and a stored record is one node. Name \
                     it with one segment, such as `path = \"users\"`"
                ) && !has(&text, "a value under a parent"),
                "the refusal should say that a stored record is one node: {text}"
            );
        }

        #[test]
        fn refuses_a_second_path_on_the_struct() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users", path = "people")]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "`path` is given twice: a path has one segment for each node, and a stored \
                     record is one node"
                ),
                "the refusal should name the second `path`: {text}"
            );
        }

        #[test]
        fn refuses_generic_parameters() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser<T> {
                    email: T,
                }
            });

            assert!(
                has(
                    &text,
                    "the stored record `EncryptedUser` has generic parameters: a stored record \
                     names the type of each field. Remove the parameters"
                ),
                "the refusal should say to remove the parameters: {text}"
            );
        }

        #[test]
        fn refuses_an_enum() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                enum EncryptedUser {
                    Email(Email),
                }
            });

            assert!(
                has(&text, "a stored record is a struct with named fields"),
                "the refusal should say what a stored record is: {text}"
            );
        }

        #[test]
        fn refuses_crate_twice() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users", crate = "::a", crate = "::b")]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(&text, "`crate` is given twice"),
                "the refusal should name the second `crate`: {text}"
            );
        }

        #[test]
        fn refuses_an_unknown_key() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users", scope = "users")]
                struct EncryptedUser {
                    email: Email,
                }
            });

            assert!(
                has(
                    &text,
                    "unsupported attribute for a stored record: a struct with `#[stash(record = \
                     Type)]` takes `record = Type`, `path = \"..\"`, `partition(..)`, `bind(..)`, \
                     and `crate = \"..\"`"
                ),
                "the refusal should list the keys of the struct: {text}"
            );
        }

        #[test]
        fn refuses_a_record_with_no_field() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {}
            });

            assert!(
                has(
                    &text,
                    "the stored record `EncryptedUser` has no field: a stored record stores at \
                     least one field of its plaintext. Add a field, such as `email: Email`"
                ),
                "the refusal should ask for a field: {text}"
            );
        }

        #[test]
        fn writes_each_path_under_the_path_of_crate() {
            let text = expand(parse_quote! {
                #[stash(record = User, path = "users", crate = "::my_crate::encryption")]
                struct EncryptedUser {
                    #[stash(passthrough)]
                    id: u64,
                    email: Email,
                }
            });

            assert!(
                !has(&text, ":: stack_encrypt"),
                "no path should name stack_encrypt: {text}"
            );
            assert!(
                has(
                    &text,
                    ":: my_crate :: encryption :: __private :: record :: TranscodeError"
                ),
                "each path should be under the path of `crate`: {text}"
            );
        }

        #[test]
        fn refuses_a_record_whose_every_field_is_a_passthrough() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(passthrough)]
                    id: u64,
                }
            });

            assert!(
                has(
                    &text,
                    "no field of the stored record `EncryptedUser` would be encrypted"
                ),
                "the refusal should say that nothing is encrypted: {text}"
            );
        }

        #[test]
        fn refuses_a_raw_field_name() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    r#type: Email,
                }
            });

            assert!(
                has(&text, "is a raw identifier"),
                "the refusal should name the raw identifier: {text}"
            );
        }

        #[test]
        fn refuses_a_field_attribute_other_than_passthrough() {
            let text = refusal(parse_quote! {
                #[stash(record = User, path = "users")]
                struct EncryptedUser {
                    #[stash(ciphertext)]
                    email: Email,
                }
            });

            assert!(
                has(&text, "unsupported attribute on a field of a stored record"),
                "the refusal should list the attributes of a field: {text}"
            );
        }
    }
}
