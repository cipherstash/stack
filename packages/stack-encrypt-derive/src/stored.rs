//! The typed half of the derives: the code for a stored struct.
//!
//! A stored struct is a struct with `#[stash(error = E)]`. It stores one
//! encrypted value: its sealed value, and the encrypted components beside
//! it.
//!
//! The derive `EncryptTarget` writes both ways of the typed half. The way
//! in is a visitor that builds the struct from a typed output, and a
//! `Transcode` impl. The way back is an `IntoOutput` impl. That impl gives
//! the typed output back. The derive `DecryptSource` writes nothing of the
//! typed half.
//!
//! A struct with no `error` takes the older half of the derives, in
//! `owned_encrypt` and `owned_decrypt`. This module does not change it.
//!
//! A stored struct can have the older half too. It has it when a field is
//! marked `#[stash(context_field)]`, an attribute that only the older half
//! reads. Each half then ignores the attributes of the other. The older
//! half is given the struct without `error`, `path`, `partition`, and
//! `bind` ([`older_half`]), so its code is the code of that struct. An EQL
//! type is such a struct: the older
//! target and the typed output both build it.
//!
//! `DecryptSource` writes the decrypt code of the older half of such a
//! struct. With no `context_field`, `DecryptSource` has nothing to write,
//! and [`decrypt_source_refusal`] refuses it.
//!
//! The type of each field says which encrypted component the field stores,
//! through `<F as EncryptedFrom<T>>::Component`. So the derive never reads a
//! type by its name, and a field needs no attribute for its component. The code
//! that the derive writes is generic over the plaintext `T`, but for the
//! impls written for each plaintext: `StoredStruct<T>`, and `Declared<T>`
//! on a struct with a `path`. `StoredStruct<T>` names the components of the
//! fields, so the compiler reports a field that does not fit there, once.

use proc_macro2::{Delimiter, Group, Span, TokenStream, TokenTree};
use quote::{format_ident, quote, quote_spanned, ToTokens};
use syn::buffer::Cursor;
use syn::ext::IdentExt;
use syn::parse::{ParseBuffer, ParseStream, Parser};
use syn::spanned::Spanned;
use syn::{Attribute, Data, DeriveInput, Expr, Fields, Ident, LitStr, Result, Token, Type};

use crate::declared::{ContextAttributes, Item, PathItem};
use crate::names::Names;

/// The key on the struct that gives it the typed half. The older half does
/// not read it.
const TYPED_STRUCT_KEY: &str = "error";

/// The key of `#[stash(..)]` on the struct that makes it a stored record:
/// `record`, as in `#[stash(record = User)]`. A key is a name inside
/// `#[stash(..)]`. A stored record takes no `error`. A struct with
/// `record` is a stored record, whatever its other keys are.
const RECORD_STRUCT_KEY: &str = "record";

/// The keys of the typed half on the struct. The older half refuses
/// `error`, `path`, and `partition`, and reads `bind` in a grammar of its
/// own. So the older half of a struct with both halves is given the struct
/// without these keys.
const TYPED_STRUCT_KEYS: [&str; 4] = [TYPED_STRUCT_KEY, "path", "partition", "bind"];

/// The keys that a field of a stored struct took before the type of the
/// field said its encrypted component. The typed half refuses each one, and says to
/// remove it.
const REMOVED_FIELD_KEYS: [&str; 4] = ["ciphertext", "path", "labels", "label"];

/// The keys on the struct that only a declaration reads. A struct with one
/// of them and no `error` is refused. `bind` is not one of them, because
/// the older half reads `bind` too.
const DECLARATION_KEYS: [&str; 2] = ["path", "partition"];

/// The key on a field that only the older half reads. A stored struct with
/// it gets both halves.
pub(crate) const OLDER_FIELD_KEY: &str = "context_field";

/// The halves of the derives that a struct gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Halves {
    /// The struct has no `#[stash(error = E)]`: the older half only.
    /// `EncryptTarget` writes its encrypt code, and `DecryptSource` writes
    /// its decrypt code.
    Older,
    /// The struct has `#[stash(error = E)]`. No field is marked
    /// `#[stash(context_field)]`. The struct gets the typed half only.
    /// `EncryptTarget` writes both ways of it. `DecryptSource` has nothing
    /// to write, so `DecryptSource` refuses the struct.
    Typed,
    /// The struct has `#[stash(record = T)]`: a stored record.
    /// `EncryptTarget` writes both ways of it, in `record`. `DecryptSource`
    /// has nothing to write, so `DecryptSource` refuses the struct.
    Record,
    /// The struct has `#[stash(error = E)]`. A field is marked
    /// `#[stash(context_field)]`. The struct gets the older half and the
    /// typed half. `EncryptTarget` writes the encrypt code of the older
    /// half, and both ways of the typed half. `DecryptSource` writes the
    /// decrypt code of the older half.
    Both,
}

impl Halves {
    /// The halves that `input` gets.
    ///
    /// Each key is found in the items of the attributes alone, before the
    /// struct is parsed. So a struct with an attribute that the typed half
    /// refuses still takes the typed half. The refusal there is about a
    /// stored struct. A field key that the typed half took before, such as
    /// `ciphertext`, starts the typed half too. Its refusal says to remove
    /// the key.
    ///
    /// # Errors
    ///
    /// The refusal of a struct with `path` or `partition(..)`, and neither
    /// `error` nor `record`. Only a stored struct or a stored record has a
    /// declaration. A stored struct names its error, and a stored record
    /// names the struct of its plaintext. The older half would refuse each key as a key that
    /// it does not know. That refusal does not say what is missing.
    pub(crate) fn of(input: &DeriveInput) -> Result<Self> {
        let field_has = |key: &str| {
            field_attributes(input).any(|attr| {
                stash_items(attr).iter().any(
                    |item| matches!(item.as_slice(), [TokenTree::Ident(ident)] if ident == key),
                )
            })
        };
        let struct_key = |keys: &[&str]| {
            input
                .attrs
                .iter()
                .filter(|attr| attr.path().is_ident("stash"))
                .flat_map(stash_items)
                .find_map(|item| match item.first() {
                    Some(TokenTree::Ident(ident)) if keys.iter().any(|key| ident == key) => {
                        Some(ident.clone())
                    }
                    _ => None,
                })
        };
        if struct_key(&[RECORD_STRUCT_KEY]).is_some() {
            return Ok(Halves::Record);
        }
        let struct_has_error = struct_key(&[TYPED_STRUCT_KEY]).is_some();
        if !struct_has_error {
            if let Some(key) = struct_key(&DECLARATION_KEYS) {
                return Err(syn::Error::new(
                    key.span(),
                    format!(
                        "`{key}` needs `error` on the struct: a stored struct with a declaration \
                         names the error of its visitor. Add `error = ..`, such as \
                         `#[stash(error = TranscodeError)]`. A stored record takes \
                         `record = ..` in place of `error`"
                    ),
                ));
            }
        }
        let typed = struct_has_error || REMOVED_FIELD_KEYS.iter().any(|key| field_has(key));
        Ok(match (typed, field_has(OLDER_FIELD_KEY)) {
            (false, _) => Halves::Older,
            (true, false) => Halves::Typed,
            (true, true) => Halves::Both,
        })
    }
}

/// The `#[stash(..)]` attributes of each field of `input`, or none for an
/// enum or a union.
fn field_attributes(input: &DeriveInput) -> impl Iterator<Item = &Attribute> {
    let fields = match &input.data {
        Data::Struct(data) => Some(&data.fields),
        Data::Enum(_) | Data::Union(_) => None,
    };
    fields
        .into_iter()
        .flatten()
        .flat_map(|field| &field.attrs)
        .filter(|attr| attr.path().is_ident("stash"))
}

/// The tokens of each item of a `#[stash(..)]` attribute, between the
/// commas that end its items. An attribute that is not a list has no items.
///
/// The value of `key = value` is read as a type, or else as an expression.
/// The comma after that value ends the item. So a comma in
/// `error = Either<A, B>` ends no item, and the comma after
/// `default = 1 < 2` does. Every other item ends at the next comma outside
/// a group. A group, such as `json(..)`, is one token.
fn stash_items(attr: &Attribute) -> Vec<Vec<TokenTree>> {
    let Ok(list) = attr.meta.require_list() else {
        return Vec::new();
    };
    let items = |input: ParseStream| {
        let mut items = Vec::new();
        while !input.is_empty() {
            let end = item_end(input);
            items.push(input.step(|cursor| {
                let mut tokens = Vec::new();
                let mut rest = *cursor;
                while rest != end {
                    let Some((token, next)) = rest.token_tree() else {
                        break;
                    };
                    tokens.push(token);
                    rest = next;
                }
                Ok((tokens, rest))
            })?);
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(items)
    };
    items.parse2(list.tokens.clone()).unwrap_or_default()
}

/// The end of the item that starts at `input`: the comma after it, or the
/// end of the attribute. See [`stash_items`].
fn item_end<'a>(input: ParseStream<'a>) -> Cursor<'a> {
    let value = input.fork();
    if Ident::parse_any(&value).is_ok() && value.parse::<Token![=]>().is_ok() {
        let ends_an_item = |rest: &ParseBuffer| rest.is_empty() || rest.peek(Token![,]);
        let as_type = value.fork();
        if as_type.parse::<Type>().is_ok() && ends_an_item(&as_type) {
            return as_type.cursor();
        }
        let as_expr = value.fork();
        if as_expr.parse::<Expr>().is_ok() && ends_an_item(&as_expr) {
            return as_expr.cursor();
        }
    }
    let mut rest = input.cursor();
    while let Some((token, next)) = rest.token_tree() {
        if matches!(&token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            break;
        }
        rest = next;
    }
    rest
}

/// `attrs` without each item of a `#[stash(..)]` attribute whose key is
/// one of `keys`. An attribute left with no item is dropped. Every other
/// attribute is kept as it is.
pub(crate) fn without_keys(attrs: &[Attribute], keys: &[&str]) -> Vec<Attribute> {
    attrs
        .iter()
        .filter_map(|attr| {
            if !attr.path().is_ident("stash") {
                return Some(attr.clone());
            }
            let items = stash_items(attr);
            let kept: Vec<TokenStream> = items
                .iter()
                .filter(|item| {
                    !matches!(item.first(), Some(TokenTree::Ident(ident)) if keys.iter().any(|key| ident == key))
                })
                .map(|item| item.iter().cloned().collect())
                .collect();
            if kept.len() == items.len() {
                return Some(attr.clone());
            }
            if kept.is_empty() {
                return None;
            }
            Some(syn::parse_quote_spanned!(attr.span()=> #[stash(#(#kept),*)]))
        })
        .collect()
}

/// `input` without the keys of the typed half on the struct: the input of
/// the older half of a struct with [`Halves::Both`].
///
/// The older half refuses `error`, `path`, and `partition`, and reads
/// `bind` in a grammar of its own. Given this input, it writes the code of
/// the struct as it is without them. A field has no key of the typed half:
/// its type says its component.
pub(crate) fn older_half(input: &DeriveInput) -> DeriveInput {
    let mut older = input.clone();
    older.attrs = without_keys(&input.attrs, &TYPED_STRUCT_KEYS);
    older
}

/// The code of `#[derive(EncryptTarget)]` for a stored struct: both ways of
/// the typed half. The code is the visitor, the `Transcode` impl, one
/// `StoredStruct` impl for each plaintext, and the `IntoOutput` impl. A
/// struct with a `path` also gets one `Declared` impl for each plaintext.
pub(crate) fn encrypt_target(input: &DeriveInput) -> Result<TokenStream> {
    let stored = Stored::parse(input)?;
    let mut code = stored.visitor(input);
    code.extend(stored.output_impls(input));
    code.extend(stored.declared_impls(input));
    Ok(code)
}

/// The refusal of `#[derive(DecryptSource)]` on a stored struct with the
/// typed half only.
///
/// `EncryptTarget` writes both ways of such a struct, so `DecryptSource`
/// has nothing to write. The refusal points at `DecryptSource` in the list
/// of derives. The refusal says to derive `EncryptTarget` alone. That is
/// the fix when the struct derives both names, and when it derives
/// `DecryptSource` alone.
pub(crate) fn decrypt_source_refusal(input: &DeriveInput) -> syn::Error {
    let name = &input.ident;
    syn::Error::new(
        Span::call_site(),
        format!(
            "`DecryptSource` writes nothing for the stored struct `{name}`. \
             `#[derive(EncryptTarget)]` writes both ways of a stored struct: the `Transcode` \
             impl that builds it, and the `IntoOutput` impl that gives the output back. Remove \
             `DecryptSource`, and derive `EncryptTarget` alone"
        ),
    )
}

/// What one field of a stored struct is built from.
enum Component {
    /// No attribute: the encrypted component that the type of the field
    /// stores, through `<F as EncryptedFrom<T>>::Component`.
    Stored,
    /// `#[stash(default)]`, or `#[stash(default = expr)]`: no component. The
    /// field is built with `Default::default()`, or with `expr`.
    Default(Option<Box<Expr>>),
}

impl Component {
    /// This field's source with each `Self` of its default expression named
    /// `name`.
    /// See [`self_named`].
    fn self_named(self, name: &Ident) -> Result<Self> {
        match self {
            Component::Default(Some(expr)) => Ok(Component::Default(Some(Box::new(syn::parse2(
                self_named(expr.to_token_stream(), name),
            )?)))),
            other => Ok(other),
        }
    }
}

/// One field of a stored struct.
struct StoredField {
    /// The name of the field.
    ident: Ident,
    /// The type of the field.
    ty: Type,
    /// What the field is built from.
    component: Component,
}

/// A stored struct, as its attributes declare it.
pub(crate) struct Stored {
    /// The path to `stack_encrypt`, from `#[stash(crate = "..")]`.
    krate: syn::Path,
    /// Each plaintext, from `#[stash(plaintext = T)]`, in order.
    plaintexts: Vec<Type>,
    /// The error of the struct, from `#[stash(error = E)]`.
    error: Type,
    /// The path, the partition, and the bind of the declaration.
    context: ContextAttributes,
    /// Each field, in the order of the struct.
    fields: Vec<StoredField>,
}

/// The keys that a stored struct takes on the struct.
const STORED_CONTAINER_KEYS: &str = "unsupported attribute for a stored struct: a struct with \
     `#[stash(error = Type)]` takes `plaintext = Type`, `error = Type`, `path = \"..\"`, \
     `partition(..)`, `bind(..)`, and `crate = \"..\"`";

/// The refusal of `passthrough` on a field of a stored struct.
const PASSTHROUGH_ON_A_STORED_STRUCT: &str = "`passthrough` marks a field of a stored record: a \
     struct with `#[stash(record = Type)]`. A stored struct stores one value, and takes no \
     `passthrough`";

/// The keys that a stored struct takes on a field.
const STORED_FIELD_KEYS: &str = "unsupported attribute on a field of a stored struct: a field \
     takes `default`, or no attribute. The type of a field says which component of the output it \
     stores";

impl Stored {
    /// The stored struct that `input` declares, or the first refusal.
    pub(crate) fn parse(input: &DeriveInput) -> Result<Self> {
        let name = &input.ident;
        if !input.generics.params.is_empty() {
            return Err(syn::Error::new_spanned(
                &input.generics,
                format!(
                    "the stored struct `{name}` has generic parameters: a stored struct names the \
                     type of each field. Remove the parameters"
                ),
            ));
        }
        let Data::Struct(data) = &input.data else {
            return Err(syn::Error::new_spanned(
                name,
                "a stored struct is a struct with named fields",
            ));
        };
        let Fields::Named(named) = &data.fields else {
            return Err(syn::Error::new_spanned(
                &data.fields,
                format!(
                    "the stored struct `{name}` has fields with no names: a stored struct names \
                     each field. Give each field a name"
                ),
            ));
        };

        let mut krate: Option<syn::Path> = None;
        let mut plaintexts: Vec<Type> = Vec::new();
        let mut error: Option<Type> = None;
        let mut context = ContextAttributes::default();
        for attr in input.attrs.iter().filter(|a| a.path().is_ident("stash")) {
            attr.parse_nested_meta(|meta| {
                if context.read(&meta, PathItem::StoredStruct)? == Item::Read {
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
                if meta.path.is_ident(TYPED_STRUCT_KEY) {
                    if error.is_some() {
                        return Err(meta.error(
                            "`error` is given twice: a stored struct has one error. Keep one",
                        ));
                    }
                    error = Some(meta.value()?.parse()?);
                    return Ok(());
                }
                if meta.path.is_ident("plaintext") {
                    // The derive writes the plaintext in `const` items too,
                    // where `Self` names nothing. So each `Self` names the
                    // struct.
                    let written: Type = meta.value()?.parse()?;
                    let plaintext: Type = syn::parse2(self_named(written.to_token_stream(), name))?;
                    if let Type::Reference(_) = plaintext {
                        return Err(syn::Error::new_spanned(
                            &plaintext,
                            "`plaintext` must be an owned type: an output states an owned \
                             plaintext. Name the owned type, such as `String` for `&str`",
                        ));
                    }
                    if plaintexts.contains(&plaintext) {
                        return Err(syn::Error::new_spanned(
                            &plaintext,
                            "this `plaintext` is listed twice: each listed type gets one impl",
                        ));
                    }
                    plaintexts.push(plaintext);
                    return Ok(());
                }
                Err(meta.error(STORED_CONTAINER_KEYS))
            })?;
        }

        let halves = Halves::of(input)?;
        let fields = named
            .named
            .iter()
            .map(|field| {
                let ident = field
                    .ident
                    .clone()
                    .ok_or_else(|| syn::Error::new_spanned(field, "a named field has a name"))?;
                let component = parse_component(&ident, &field.attrs, halves)?;
                Ok(StoredField {
                    ident,
                    ty: syn::parse2(self_named(field.ty.to_token_stream(), name))?,
                    component: component.self_named(name)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        context.check()?;
        context.check_label_order(
            fields
                .iter()
                .filter(|field| matches!(field.component, Component::Stored))
                .map(|field| (&field.ident, &field.ty)),
        )?;

        let error = error.ok_or_else(|| {
            syn::Error::new_spanned(
                name,
                format!(
                    "the stored struct `{name}` names no error: add `#[stash(error = Type)]`. The \
                     type implements `VisitorError`, and the visitor and the way back return it"
                ),
            )
        })?;
        if plaintexts.is_empty() {
            return Err(syn::Error::new_spanned(
                name,
                format!(
                    "the stored struct `{name}` names no plaintext: add `#[stash(plaintext = \
                     Type)]` for each plaintext it stores, such as `#[stash(plaintext = String)]`"
                ),
            ));
        }

        Ok(Self {
            krate: krate.unwrap_or_else(|| syn::parse_quote!(::stack_encrypt)),
            plaintexts,
            error,
            context,
            fields,
        })
    }

    /// Each field that stores an encrypted component, in the order of the
    /// struct.
    fn stored_fields(&self) -> impl DoubleEndedIterator<Item = &StoredField> {
        self.fields
            .iter()
            .filter(|field| matches!(field.component, Component::Stored))
    }

    /// The path of the names that the code of a stored struct uses.
    fn private(&self) -> TokenStream {
        let krate = &self.krate;
        quote!(#krate::__private)
    }

    /// The name of the visitor: the name of the struct and `Visitor`.
    fn visitor_name(input: &DeriveInput) -> Ident {
        format_ident!("{}Visitor", input.ident, span = input.ident.span())
    }

    /// `<E as VisitorError>::refusal(arguments)`.
    fn refusal(&self, refusal: &str, arguments: TokenStream) -> TokenStream {
        let private = self.private();
        let error = &self.error;
        let refusal = Ident::new(refusal, Span::call_site());
        quote_spanned!(error.span()=> <#error as #private::VisitorError>::#refusal(#arguments))
    }

    /// `<F as EncryptedFrom<plaintext>>::Component`, for the field type `ty`.
    fn component_of(&self, ty: &Type, plaintext: &impl ToTokens) -> TokenStream {
        let private = self.private();
        quote_spanned!(ty.span()=> #private::ComponentOf<#ty, #plaintext>)
    }

    /// The kind of the encrypted component of the field type `ty`, as
    /// `TakesComponent<Component>`.
    fn kind_of(&self, ty: &Type, plaintext: &impl ToTokens) -> TokenStream {
        let private = self.private();
        let component = self.component_of(ty, plaintext);
        quote_spanned!(ty.span()=> <#private::KindOf<#ty, #plaintext> as #private::TakesComponent<#component>>)
    }

    /// The bounds of each generic impl of the struct, over the plaintext
    /// `plaintext`. Each stored field type stores an encrypted component of
    /// it. The error converts the error of each field and of each kind.
    fn bounds(&self, plaintext: &Ident) -> TokenStream {
        let private = self.private();
        let error = &self.error;
        let stores = self.stored_fields().map(
            |StoredField { ty, .. }| quote_spanned!(ty.span()=> #ty: #private::EncryptedFrom<#plaintext>,),
        );
        let converts = self.stored_fields().map(|StoredField { ty, .. }| {
            let kind = self.kind_of(ty, plaintext);
            quote_spanned!(ty.span()=>
                + ::core::convert::From<<#ty as #private::EncryptedFrom<#plaintext>>::Error>
                + ::core::convert::From<#kind::Error>
            )
        });
        quote! {
            #(#stores)*
            #error: #private::VisitorError #(#converts)*,
        }
    }

    /// The visitor of the struct, its two visitor impls, and its
    /// `Transcode` impl.
    fn visitor(&self, input: &DeriveInput) -> TokenStream {
        let private = self.private();
        let names = Names::of(input, &self.krate);
        let plaintext = names.ident("T");
        let phantom = names.ident("__plaintext");
        let reader_type = names.ident("READER");
        let reader = names.ident("reader");
        let label_type = names.ident("LABEL");
        let label = names.ident("label");
        let term_type = names.ident("TERM");
        let term = names.ident("term");
        let leaf = names.ident("leaf");
        let path = names.ident("path");
        let labels_type = names.ident("LABELS");

        let name = &input.ident;
        let vis = &input.vis;
        let visitor = Self::visitor_name(input);
        let error = &self.error;
        let bounds = self.bounds(&plaintext);

        let stored: Vec<&StoredField> = self.stored_fields().collect();
        let idents: Vec<&Ident> = stored.iter().map(|field| &field.ident).collect();
        let slots: Vec<Ident> = (0..stored.len())
            .map(|index| names.indexed("__slot", index))
            .collect();

        let visitor_fields = stored.iter().map(|StoredField { ident, ty, .. }| {
            let component = self.component_of(ty, &plaintext);
            quote!(#ident: ::core::option::Option<#component>)
        });
        let stores_bounds = stored.iter().map(
            |StoredField { ty, .. }| quote_spanned!(ty.span()=> #ty: #private::EncryptedFrom<#plaintext>,),
        );

        // Each field of the struct, in its order, from the visitor.
        let built = self.fields.iter().map(
            |StoredField {
                 ident,
                 ty,
                 component,
             }| {
                let value = match component {
                    Component::Stored => {
                        let kind = self.kind_of(ty, &plaintext);
                        let field = ident.unraw().to_string();
                        quote! {
                            <#ty as #private::EncryptedFrom<#plaintext>>::from_component(
                                #kind::into_component::<#error>(self.#ident, #field)?
                            )?
                        }
                    }
                    Component::Default(None) => {
                        quote!(<#ty as ::core::default::Default>::default())
                    }
                    Component::Default(Some(expr)) => quote!(#expr),
                };
                quote!(#ident: #value)
            },
        );

        // The method of `OutputVisitor` that offers `value` to each field
        // in turn, through `offer`, and refuses it when no field takes it.
        // `offer_label` returns a `Result`, so `then` is `?` for it. The
        // slot can take a label that it cannot store.
        let offer_to_each =
            |offer: TokenStream, then: TokenStream, value: &Ident, refusal: TokenStream| {
                let steps = stored
                    .iter()
                    .zip(&slots)
                    .map(|(StoredField { ty, .. }, slot)| {
                        let kind = self.kind_of(ty, &plaintext);
                        quote! {
                            let (#slot, #value) = match #kind::#offer(#slot, #value)#then {
                                #private::Offer::Taken(#slot) => {
                                    return ::core::result::Result::Ok(Self {
                                        #(#idents: #slots,)*
                                        #phantom: ::core::marker::PhantomData,
                                    });
                                }
                                #private::Offer::Declined(#slot, #value) => (#slot, #value),
                            };
                        }
                    });
                quote! {
                    let Self { #(#idents: #slots,)* #phantom: _ } = self;
                    #(#steps)*
                    let _ = (#(#slots,)* #value);
                    ::core::result::Result::Err(#refusal)
                }
            };
        let ciphertext_body = offer_to_each(
            quote!(offer_ciphertext),
            quote!(),
            &leaf,
            quote!(<#error as ::core::convert::From<#private::UnsupportedShape>>::from(#private::UnsupportedShape)),
        );
        let path_body = offer_to_each(
            quote!(offer_path),
            quote!(),
            &path,
            self.refusal("path_not_stored", quote!()),
        );
        let term_body = offer_to_each(
            quote!(offer_term),
            quote!(),
            &term,
            self.refusal(
                "term_not_stored",
                quote!(::core::any::type_name::<#term_type>()),
            ),
        );
        let label_body = offer_to_each(
            quote!(offer_label),
            quote!(?),
            &label,
            self.refusal(
                "label_not_stored",
                quote!(<#label_type as #private::Label>::KEY),
            ),
        );

        let visitor_doc = format!(
            "The visitor that builds a [`{name}`] from one encrypted value, for the plaintext \
             `{plaintext}`. `#[derive(EncryptTarget)]` writes it.\n\n\
             `output.transcode::<{name}>()` reads an output with it. That route is checked: an \
             output of another plaintext, or with its terms in another order, does not \
             compile.\n\n\
             `output.read({visitor}::<{plaintext}>::new())` takes an output of any type. The \
             visitor makes no check of the plaintext of the output. The visitor stores each term \
             in the field of its kind, in any order. The visitor refuses a term or a label that \
             no field takes. Either no field stores its kind, or each field of its kind already \
             has one.\n\n\
             Two later checks find a sealed value of another plaintext. `into_output` checks \
             the width of the sealed value for a plaintext of a fixed width, before any key \
             request. Decryption checks the opened value, after the key request. Neither check \
             refuses a plaintext with the same sealed form, such as a `String` and an \
             `Option<String>` that is not a null."
        );

        quote! {
            #[doc = #visitor_doc]
            #vis struct #visitor<#plaintext>
            where
                #(#stores_bounds)*
            {
                #(#visitor_fields,)*
                #phantom: ::core::marker::PhantomData<fn() -> #plaintext>,
            }

            impl<#plaintext> #visitor<#plaintext>
            where
                #bounds
            {
                /// A visitor that has read no component of an output.
                #vis fn new() -> Self {
                    Self {
                        #(#idents: ::core::option::Option::None,)*
                        #phantom: ::core::marker::PhantomData,
                    }
                }

                /// The struct of each component that the visitor read.
                fn into_stored(self) -> ::core::result::Result<#name, #error> {
                    ::core::result::Result::Ok(#name {
                        #(#built,)*
                    })
                }
            }

            impl<#plaintext> ::core::default::Default for #visitor<#plaintext>
            where
                #bounds
            {
                fn default() -> Self {
                    Self::new()
                }
            }

            impl<#plaintext> #private::Visitor<#private::SealedValue> for #visitor<#plaintext>
            where
                #bounds
            {
                type Value = #name;
                type Error = #error;

                fn encrypted<#reader_type>(
                    self,
                    #reader: #reader_type,
                ) -> ::core::result::Result<#name, #error>
                where
                    #reader_type: #private::OutputsReader<#private::SealedValue>,
                {
                    #private::OutputsReader::read_outputs(#reader, self)?.into_stored()
                }
            }

            impl<#plaintext> #private::OutputVisitor<#private::SealedValue> for #visitor<#plaintext>
            where
                #bounds
            {
                type Error = #error;

                fn ciphertext(self, #leaf: #private::SealedValue) -> ::core::result::Result<Self, #error> {
                    #ciphertext_body
                }

                fn path(self, #path: #private::Path) -> ::core::result::Result<Self, #error> {
                    #path_body
                }

                fn label<#label_type>(self, #label: &#label_type) -> ::core::result::Result<Self, #error>
                where
                    #label_type: #private::Label,
                {
                    #label_body
                }

                fn term<#term_type>(self, #term: #term_type) -> ::core::result::Result<Self, #error>
                where
                    #term_type: #private::Term,
                {
                    #term_body
                }
            }

            impl<#plaintext, #labels_type> #private::Transcode<
                #private::SealedValue,
                #private::Encrypted<#plaintext, #private::TermsOf<#name, #plaintext>, #labels_type>,
            > for #name
            where
                #name: #private::StoredStruct<#plaintext>,
                #labels_type: #private::SameLabels<#private::LabelsOf<#name, #plaintext>>,
                #bounds
            {
                type Visitor = #visitor<#plaintext>;

                fn visitor() -> #visitor<#plaintext> {
                    #visitor::new()
                }
            }
        }
    }

    /// One `StoredStruct` impl for each plaintext, and the `IntoOutput`
    /// impl.
    fn output_impls(&self, input: &DeriveInput) -> TokenStream {
        let private = self.private();
        let names = Names::of(input, &self.krate);
        let plaintext = names.ident("T");
        let labels_type = names.ident("LABELS");
        let components = names.ident("components");
        let leaf = names.ident("leaf");
        let ciphertext = names.ident("ciphertext");
        let path = names.ident("path");
        let terms = names.ident("terms");
        let labels = names.ident("labels");

        let name = &input.ident;
        let error = &self.error;
        let no_components = quote!(#private::NoComponents);
        let none = quote!(<#no_components>::none());

        let stored_structs = self.plaintexts.iter().map(|each| {
            let components_type =
                self.stored_fields()
                    .fold(no_components.clone(), |before, StoredField { ty, .. }| {
                        let component = self.component_of(ty, each);
                        quote_spanned!(ty.span()=>
                            <#private::KindOf<#ty, #each> as #private::AddComponent<#component, #before>>::Components
                        )
                    });
            let puts = self.stored_fields().map(|StoredField { ident, ty, .. }| {
                let component = self.component_of(ty, each);
                quote_spanned! {ty.span()=>
                    let #components = #components.with_component::<#private::KindOf<#ty, #each>, #component>(
                        <#ty as #private::EncryptedFrom<#each>>::try_into_component(self.#ident)?,
                    );
                }
            });
            let check = quote_spanned!(each.span()=> #private::check_stored_plaintext::<#each>);
            let segment = match self.context.segment() {
                Some(text) => quote!(::core::option::Option::Some(#text)),
                None => quote!(::core::option::Option::None),
            };
            let has_partition_or_bind = self.context.has_partition_or_bind();
            quote! {
                // The plaintext is a scalar type, or an `Option` of one.
                const _: fn() = #check;

                impl #private::StoredStruct<#each> for #name {
                    type Components = #components_type;
                    type Error = #error;
                    const SEGMENT: ::core::option::Option<&'static ::core::primitive::str> = #segment;
                    const HAS_PARTITION_OR_BIND: ::core::primitive::bool = #has_partition_or_bind;

                    fn try_into_components(self) -> ::core::result::Result<Self::Components, #error> {
                        let #components = #none;
                        #(#puts)*
                        ::core::result::Result::Ok(#components)
                    }
                }
            }
        });

        let labels_of = quote!(#private::LabelsOf<#name, #plaintext>);
        let output = quote! {
            #private::Encrypted<#plaintext, #private::TermsOf<#name, #plaintext>, #labels_type>
        };

        quote! {
            #(#stored_structs)*

            impl<#plaintext, #labels_type> #private::IntoOutput<#output> for #name
            where
                #name: #private::StoredStruct<#plaintext, Error = #error>,
                #plaintext: #private::AsValueKind,
                #labels_type: #private::SameLabels<#labels_of> + #private::LabelsFromStored<#labels_of>,
                #error: #private::VisitorError
                    + ::core::convert::From<<#labels_type as #private::LabelsFromStored<#labels_of>>::Error>,
            {
                type Error = #error;

                fn into_output(self) -> ::core::result::Result<#output, #error> {
                    let (#leaf, #path, #terms, #labels) = #private::OutputComponents::into_components(
                        #private::StoredStruct::<#plaintext>::try_into_components(self)?,
                    );
                    // The width of the sealed value for the plaintext is
                    // checked here, before any key request.
                    let #ciphertext = #private::Ciphertext::<#plaintext, #private::SealedValue>::try_from_leaf(#leaf)?;
                    let #labels = <#labels_type as #private::LabelsFromStored<#labels_of>>::from_stored(#labels)?;
                    ::core::result::Result::Ok(<#output>::from_parts(#ciphertext, #path, #terms, #labels))
                }
            }
        }
    }

    /// One `Declared` impl for each plaintext, when the struct has a
    /// `path`. Each impl has a `const` item beside it that checks that the
    /// struct and the declaration agree.
    ///
    /// The derive cannot see which field is a term, or which stores the
    /// path. So the code names what the fields add through the
    /// `StoredStruct` impl of the same plaintext. `IndexedOf` names the
    /// indexes, and `SegmentOf` names a segment of the path.
    fn declared_impls(&self, input: &DeriveInput) -> TokenStream {
        if !self.context.is_declared() {
            return TokenStream::new();
        }
        let private = self.private();
        let declared = quote!(#private::declared);
        let name = &input.ident;

        let impls = self.plaintexts.iter().map(|each| {
            let components = quote! {
                <<#name as #private::StoredStruct<#each>>::Components as #declared::DeclaredComponents<#each>>
            };
            let declaration_type = self.context.declaration_type(
                &declared,
                quote!(#declared::IndexedOf<#name, #each>),
                &quote!(#declared::SegmentOf<#name, #each>),
            );
            let declaration = self.context.declaration_value(
                &declared,
                quote!(#components::indexed_ciphertext()),
                &quote!(#components::segment),
            );
            let check = quote_spanned!(name.span()=> #declared::check_declared::<#name, #each>);

            quote! {
                impl #declared::Declared<#each> for #name {
                    type Declaration = #declaration_type;

                    fn declaration() -> Self::Declaration {
                        #declaration
                    }
                }

                // The struct is built from the typed output of its
                // declaration.
                const _: fn() = #check;
            }
        });

        quote!(#(#impls)*)
    }
}

/// `tokens` with each identifier `Self` replaced by `name`, the name of the
/// stored struct or of the stored record.
///
/// The derive copies each field type and each default expression into the
/// visitor, where `Self` is the visitor. So `PhantomData<Self>` and
/// `Self::VERSION` would name the visitor. Named for the struct, they mean
/// what they mean on the struct.
///
/// Every `Self` is replaced, as in `Self::X`, `<Self as Trait>::X`, and
/// `Option<Self>`. Text in a literal, such as `"Self"`, is kept. The
/// tokens of a macro call, such as `m!(Self)`, are kept as they are: the
/// macro decides what they mean.
///
/// An item declared inside a default expression keeps each of its tokens.
/// The `Self` of such an item is the item itself, as in
/// `{ struct L; impl L { fn make() -> Self { L } } L::make() }`. An item
/// starts at `impl`, `trait`, `struct`, `enum`, or `union` and a name. The
/// item ends after its body in braces, or after a `;`.
pub(crate) fn self_named(tokens: TokenStream, name: &Ident) -> TokenStream {
    let mut named = Vec::new();
    // A `!` after an identifier starts a macro call, and the next group is
    // its tokens.
    let mut macro_call = false;
    let mut after_ident = false;
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        if starts_an_item(&token, tokens.peek()) {
            named.push(token);
            for token in tokens.by_ref() {
                let ends_the_item = match &token {
                    TokenTree::Group(group) => group.delimiter() == Delimiter::Brace,
                    TokenTree::Punct(punct) => punct.as_char() == ';',
                    TokenTree::Ident(_) | TokenTree::Literal(_) => false,
                };
                named.push(token);
                if ends_the_item {
                    break;
                }
            }
            macro_call = false;
            after_ident = false;
            continue;
        }
        let token = match token {
            TokenTree::Ident(ident) if ident == "Self" => {
                let mut renamed = name.clone();
                renamed.set_span(ident.span());
                TokenTree::Ident(renamed)
            }
            TokenTree::Group(group) if !macro_call => {
                let mut renamed = Group::new(group.delimiter(), self_named(group.stream(), name));
                renamed.set_span(group.span());
                TokenTree::Group(renamed)
            }
            other => other,
        };
        macro_call =
            after_ident && matches!(&token, TokenTree::Punct(bang) if bang.as_char() == '!');
        after_ident = matches!(token, TokenTree::Ident(_));
        named.push(token);
    }
    named.into_iter().collect()
}

/// True when `token` starts an item: `impl`, `trait`, `struct`, or `enum`.
/// `union` starts an item only before a name, since a variable can be
/// named `union`. `next` is the token after `token`.
fn starts_an_item(token: &TokenTree, next: Option<&TokenTree>) -> bool {
    let TokenTree::Ident(ident) = token else {
        return false;
    };
    ident == "impl"
        || ident == "trait"
        || ident == "struct"
        || ident == "enum"
        || (ident == "union" && matches!(next, Some(TokenTree::Ident(_))))
}

/// What a field is built from, from its `#[stash(..)]` attributes.
///
/// A struct with [`Halves::Both`] has the attributes of the older half too.
/// This half ignores `context_field` and `default` there: the older half
/// reads them. Each field of such a struct stores an encrypted component.
/// A field of the older half that stores none, such as the version of an
/// EQL type, has a type whose encrypted component is `Nothing`.
fn parse_component(ident: &Ident, attrs: &[syn::Attribute], halves: Halves) -> Result<Component> {
    let both = halves == Halves::Both;
    let mut component = Component::Stored;
    for attr in attrs.iter().filter(|a| a.path().is_ident("stash")) {
        attr.parse_nested_meta(|meta| {
            if let Some(key) = REMOVED_FIELD_KEYS
                .iter()
                .find(|key| meta.path.is_ident(key))
            {
                return Err(meta.error(format!(
                    "the type of the field `{ident}` says which component of the output it stores: \
                     remove `#[stash({key})]`. A field type implements `EncryptedFrom`, as \
                     `SealedValue` does for the sealed value and `Path` for the path"
                )));
            }
            if meta.path.is_ident("default") {
                let expr = if meta.input.peek(Token![=]) {
                    Some(Box::new(meta.value()?.parse()?))
                } else {
                    None
                };
                if both {
                    return Ok(());
                }
                if let Component::Default(_) = component {
                    return Err(meta.error(format!(
                        "`default` is given twice on the field `{ident}`: a field has one \
                         default. Keep one"
                    )));
                }
                component = Component::Default(expr);
                return Ok(());
            }
            if both && meta.path.is_ident(OLDER_FIELD_KEY) {
                return Ok(());
            }
            if meta.path.is_ident("passthrough") {
                return Err(meta.error(PASSTHROUGH_ON_A_STORED_STRUCT));
            }
            Err(meta.error(STORED_FIELD_KEYS))
        })?;
    }
    Ok(component)
}

#[cfg(test)]
mod tests {
    use quote::ToTokens as _;
    use syn::parse_quote;

    use super::*;
    use crate::tests::squeezed;

    /// The code of `#[derive(EncryptTarget)]` for `input`: both ways of the
    /// typed half.
    fn expand(input: DeriveInput) -> String {
        encrypt_target(&input)
            .unwrap_or_else(|error| panic!("the derive should take the input: {error}"))
            .to_string()
    }

    /// True when `text` has `fragment`, spaces aside.
    fn has(text: &str, fragment: &str) -> bool {
        squeezed(text).contains(&squeezed(fragment))
    }

    /// The refusal of `input`, from the visitor's derive.
    fn refusal(input: DeriveInput) -> String {
        match encrypt_target(&input) {
            Ok(_) => panic!("the derive should refuse the input"),
            Err(error) => error.to_string(),
        }
    }

    mod given_error_on_the_struct {
        use super::*;

        #[test]
        fn takes_the_typed_half() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Email {
                    c: SealedValue,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Typed),
                "`error` on the struct should start the typed half"
            );
        }

        #[test]
        fn takes_the_typed_half_with_a_generic_error() {
            let input: DeriveInput = parse_quote! {
                #[stash(error = Either<A, B>, plaintext = String)]
                struct Email {
                    c: SealedValue,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Typed),
                "the comma between `<` and `>` should not hide `error`"
            );
        }
    }

    mod given_a_key_that_a_field_took_before {
        use super::*;

        #[test]
        fn takes_the_typed_half_so_that_the_key_is_refused() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String)]
                struct Email {
                    #[stash(ciphertext)]
                    c: SealedValue,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Typed),
                "a `ciphertext` key should start the typed half, with no `error`"
            );
        }

        #[test]
        fn takes_the_typed_half_after_a_default_with_a_comparison() {
            let input: DeriveInput = parse_quote! {
                struct Email {
                    #[stash(default = 1 < 2, path)]
                    i: Path,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Typed),
                "a `<` in a default expression should not hide the key after it"
            );
        }

        #[test]
        fn takes_the_typed_half_after_a_default_with_generic_arguments() {
            let input: DeriveInput = parse_quote! {
                struct Email {
                    #[stash(default = Vec::<Vec<u8>>::new(), labels)]
                    l: Labels,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Typed),
                "the generic arguments of a default expression should not hide the key"
            );
        }

        #[test]
        fn refuses_each_key_and_says_to_remove_it() {
            for key in REMOVED_FIELD_KEYS {
                let key = Ident::new(key, Span::call_site());
                let text = refusal(parse_quote! {
                    #[stash(plaintext = String, error = E)]
                    struct Email {
                        #[stash(#key)]
                        c: SealedValue,
                    }
                });

                assert!(
                    has(
                        &text,
                        &format!(
                            "the type of the field `c` says which component of the output it stores: \
                             remove `#[stash({key})]`"
                        )
                    ),
                    "the key `{key}` should be refused with what to do: {text}"
                );
            }
        }

        #[test]
        fn refuses_the_key_beside_context_field_before_the_older_half_reads_it() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String, error = E)]
                struct Email {
                    #[stash(context_field, path)]
                    i: Identifier,
                    c: Ciphertext,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Both),
                "a context field should start both halves"
            );
            let text = match crate::encrypt_target(input) {
                Ok(_) => panic!("the derive should refuse the input"),
                Err(error) => error.to_string(),
            };
            assert!(
                has(&text, "remove `#[stash(path)]`"),
                "the typed half should refuse the key first: {text}"
            );
        }
    }

    mod given_a_key_of_a_declaration_and_no_error {
        use super::*;

        #[test]
        fn refuses_path_and_partition_and_says_to_add_error() {
            for input in [
                parse_quote! {
                    #[stash(plaintext = String)]
                    #[stash(path = "notes")]
                    struct Note { c: SealedValue }
                },
                parse_quote! {
                    #[stash(plaintext = String, partition(TenantId<u64>))]
                    struct Note { c: SealedValue }
                },
            ] {
                let refused = match Halves::of(&input) {
                    Ok(halves) => panic!("the struct should be refused, not take {halves:?}"),
                    Err(error) => error.to_string(),
                };

                assert!(
                    has(&refused, "Add `error = ..`"),
                    "the refusal should say to add `error`: {refused}"
                );
            }
        }

        #[test]
        fn takes_the_older_half_with_bind_alone() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String, bind(field = "id"))]
                struct Note { c: StackCipherText, id: String }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Older),
                "`bind` alone is a key of the older half, so the struct should take it"
            );
        }
    }

    mod given_no_key_of_the_typed_half {
        use super::*;

        #[test]
        fn takes_the_older_half() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String)]
                struct Email {
                    c: StackCipherText,
                    #[stash(json(ordered = { "$.ciphertext": u32 }))]
                    d: JsonDocument,
                }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Older),
                "a struct with no `error` should take the older half"
            );
        }

        #[test]
        fn takes_the_older_half_for_an_enum() {
            let input: DeriveInput = parse_quote! {
                enum Email { Sealed }
            };

            assert_eq!(
                Halves::of(&input).ok(),
                Some(Halves::Older),
                "an enum should take the older half"
            );
        }

        #[test]
        fn takes_a_stored_record_for_the_key_record_with_any_other_key() {
            for input in [
                parse_quote! {
                    #[stash(record = User, path = "users")]
                    struct EncryptedUser { email: Email }
                },
                parse_quote! {
                    #[stash(record = User, error = TranscodeError, path = "users")]
                    struct EncryptedUser { email: Email }
                },
            ] {
                let input: DeriveInput = input;
                assert_eq!(
                    Halves::of(&input).ok(),
                    Some(Halves::Record),
                    "the key `record` should make a stored record, so that its refusals apply"
                );
            }
        }
    }

    mod given_a_stored_struct {
        use super::*;

        fn email() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String, plaintext = Option<String>)]
                #[stash(error = StoredError)]
                pub struct Email {
                    #[stash(default = Self::VERSION)]
                    v: u8,
                    #[stash(default)]
                    note: Option<String>,
                    i: Path,
                    c: SealedValue,
                    hm: EqualityTerm,
                    l: Labels,
                }
            }
        }

        #[test]
        fn writes_a_visitor_with_the_visibility_of_the_struct() {
            let text = expand(email());

            assert!(
                has(&text, "pub struct EmailVisitor < T >"),
                "the visitor should be public, as the struct is: {text}"
            );
        }

        #[test]
        fn writes_one_stored_struct_impl_for_each_plaintext() {
            let text = expand(email());

            assert_eq!(
                squeezed(&text)
                    .matches("impl::stack_encrypt::__private::StoredStruct<")
                    .count(),
                2,
                "each plaintext should get one StoredStruct impl: {text}"
            );
            assert!(
                has(
                    &text,
                    "impl :: stack_encrypt :: __private :: StoredStruct < Option < String > > for Email"
                ),
                "the impl should name the plaintext: {text}"
            );
        }

        #[test]
        fn writes_one_transcode_and_one_into_output_over_any_plaintext() {
            let text = expand(email());

            assert_eq!(
                squeezed(&text)
                    .matches("impl<T,LABELS>::stack_encrypt::__private::Transcode<")
                    .count(),
                1,
                "the struct should get one Transcode impl: {text}"
            );
            assert_eq!(
                squeezed(&text)
                    .matches("impl<T,LABELS>::stack_encrypt::__private::IntoOutput<")
                    .count(),
                1,
                "the struct should get one IntoOutput impl: {text}"
            );
            assert!(
                has(
                    &text,
                    "Email : :: stack_encrypt :: __private :: StoredStruct < T >"
                ),
                "each impl should be bounded by the StoredStruct impl of its plaintext: {text}"
            );
        }

        #[test]
        fn reads_the_component_of_each_field_from_its_type() {
            let text = expand(email());

            assert!(
                has(
                    &text,
                    "hm : :: core :: option :: Option < :: stack_encrypt :: __private :: ComponentOf < \
                     EqualityTerm , T > >"
                ),
                "the slot of a field should hold the component of its type: {text}"
            );
            assert!(
                !has(&text, "v : :: core :: option :: Option")
                    && !has(&text, "note : :: core :: option :: Option"),
                "a default field should have no slot: {text}"
            );
        }

        #[test]
        fn names_the_field_of_a_missing_component() {
            let text = expand(email());

            assert!(
                has(
                    &text,
                    "into_component :: < StoredError > (self . hm , \"hm\")"
                ),
                "a missing component should name its field: {text}"
            );
        }

        #[test]
        fn builds_a_default_field_with_its_expression_or_with_default() {
            let text = expand(email());

            assert!(
                has(&text, "v : Email :: VERSION"),
                "a field with a default expression should be built with it: {text}"
            );
            assert!(
                has(
                    &text,
                    "note : < Option < String > as :: core :: default :: Default > :: default ()"
                ),
                "a field with a bare default should be built with Default: {text}"
            );
        }

        #[test]
        fn adds_the_component_of_each_field_in_the_order_of_the_fields() {
            let text = expand(email());

            assert!(
                has(
                    &text,
                    "type Components = < :: stack_encrypt :: __private :: KindOf < Labels , String > as \
                     :: stack_encrypt :: __private :: AddComponent < :: stack_encrypt :: __private :: \
                     ComponentOf < Labels , String > , < :: stack_encrypt :: __private :: KindOf < \
                     EqualityTerm , String >"
                ),
                "the last field should add its component after the field before it: {text}"
            );
        }

        #[test]
        fn writes_each_path_under_the_path_of_crate() {
            let mut input = email();
            input
                .attrs
                .push(parse_quote!(#[stash(crate = "::my_crate::encryption")]));

            let text = expand(input);

            assert!(
                !has(&text, ":: stack_encrypt"),
                "no path should name stack_encrypt: {text}"
            );
            assert!(
                has(
                    &text,
                    ":: my_crate :: encryption :: __private :: VisitorError"
                ),
                "each path should be under the path of `crate`: {text}"
            );
        }
    }

    mod given_a_struct_with_a_path {
        use super::*;

        fn note() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String, plaintext = Option<String>, error = StoredError)]
                #[stash(path = "notes", partition(label, TenantId<u64>), bind(UniqueId<u64>))]
                struct Note {
                    body: SealedValue,
                    tenant: TenantId<u64>,
                    hash: EqualityTerm,
                }
            }
        }

        #[test]
        fn writes_one_declared_impl_for_each_plaintext() {
            let text = expand(note());

            assert_eq!(
                squeezed(&text)
                    .matches("impl::stack_encrypt::__private::declared::Declared<")
                    .count(),
                2,
                "each plaintext should get one Declared impl: {text}"
            );
            assert_eq!(
                squeezed(&text).matches("check_declared::<Note,").count(),
                2,
                "each impl should have its check: {text}"
            );
        }

        #[test]
        fn reads_the_indexes_from_the_stored_struct_impl_of_the_plaintext() {
            let text = expand(note());

            assert!(
                has(
                    &text,
                    "type Declaration = :: stack_encrypt :: __private :: declared :: Bind < :: \
                     stack_encrypt :: __private :: declared :: Partition < :: stack_encrypt :: \
                     __private :: declared :: Path < :: stack_encrypt :: __private :: declared :: \
                     IndexedOf < Note , String > ,"
                ),
                "the type should start from the indexes that the fields add: {text}"
            );
            assert!(
                has(
                    &text,
                    "< < Note as :: stack_encrypt :: __private :: StoredStruct < String > > :: \
                     Components as :: stack_encrypt :: __private :: declared :: \
                     DeclaredComponents < String > > :: indexed_ciphertext ()"
                ),
                "the value should start from the indexes that the fields add: {text}"
            );
        }

        #[test]
        fn reads_each_segment_through_the_fields() {
            let text = expand(note());

            assert!(
                has(
                    &text,
                    ", :: stack_encrypt :: __private :: declared :: SegmentOf < Note , String >"
                ),
                "the type of a segment should come from the fields: {text}"
            );
            assert!(
                has(
                    &text,
                    "DeclaredComponents < String > > :: segment (:: stack_encrypt :: __private :: \
                     declared :: segment ! (\"notes\"))"
                ),
                "the value of a segment should come from the fields: {text}"
            );
        }

        #[test]
        fn calls_each_method_of_the_declaration_by_its_path() {
            let text = expand(note());
            let squeezed = squeezed(&text);
            let body = squeezed
                .split("fndeclaration()")
                .nth(1)
                .and_then(|rest| rest.split("const_").next())
                .unwrap_or_else(|| panic!("the impl should have a declaration: {text}"));

            for method in ["path", "partition", "bind"] {
                assert!(
                    !body.contains(&format!(".{method}(")),
                    "`{method}` should be called by its path, not as a method: {body}"
                );
                assert!(
                    body.contains(&format!("::declared::Declaration::{method}(")),
                    "`{method}` should be called through `Declaration`: {body}"
                );
            }
        }

        #[test]
        fn refuses_label_fields_in_another_order() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                #[stash(path = "notes", partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
                struct Note {
                    body: SealedValue,
                    row: UniqueId<u64>,
                    tenant: TenantId<u64>,
                }
            });

            assert!(
                refused.contains("Move the field `tenant` above the field `row`"),
                "the label fields should be refused in the other order: {refused}"
            );
        }

        #[test]
        fn the_older_half_reads_the_struct_without_the_context_attributes() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = String, error = E, path = "users", bind(UniqueId<u64>))]
                struct Email {
                    #[stash(context_field)]
                    i: Identifier,
                    c: Ciphertext,
                }
            };
            let plain: DeriveInput = parse_quote! {
                #[stash(plaintext = String)]
                struct Email {
                    #[stash(context_field)]
                    i: Identifier,
                    c: Ciphertext,
                }
            };

            assert_eq!(
                older_half(&input).into_token_stream().to_string(),
                plain.into_token_stream().to_string(),
                "the older half should not see `path`, `partition`, or `bind` on the struct"
            );
        }
    }

    mod given_a_struct_with_no_path {
        use super::*;

        #[test]
        fn writes_no_declared_impl() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Email {
                    sealed: SealedValue,
                    hm: EqualityTerm,
                }
            });

            assert!(
                !has(&text, "Declared <"),
                "a struct with no path should get no Declared impl: {text}"
            );
        }

        #[test]
        fn states_no_segment_of_its_own() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Email {
                    sealed: SealedValue,
                    hm: EqualityTerm,
                }
            });

            assert!(
                has(
                    &text,
                    "const SEGMENT : :: core :: option :: Option < & 'static :: core :: \
                     primitive :: str > = :: core :: option :: Option :: None ;"
                ),
                "a struct with no path should state no segment: {text}"
            );
        }

        #[test]
        fn states_no_partition_or_bind() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Email {
                    sealed: SealedValue,
                }
            });

            assert!(
                has(
                    &text,
                    "const HAS_PARTITION_OR_BIND : :: core :: primitive :: bool = false ;"
                ),
                "a struct with no partition or bind should state none: {text}"
            );
        }
    }

    mod given_the_plaintext_of_a_stored_struct {
        use super::*;

        #[test]
        fn checks_each_plaintext_at_its_attribute() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, plaintext = Option<String>, error = StoredError)]
                struct Email {
                    sealed: SealedValue,
                }
            });

            for plaintext in ["String", "Option < String >"] {
                assert!(
                    has(
                        &text,
                        &format!(
                            "const _ : fn () = :: stack_encrypt :: __private :: \
                             check_stored_plaintext :: < {plaintext} > ;"
                        )
                    ),
                    "the plaintext `{plaintext}` should be checked: {text}"
                );
            }
        }

        #[test]
        fn names_the_struct_in_place_of_self() {
            let text = expand(parse_quote! {
                #[stash(plaintext = <Self as HasText>::Text, error = StoredError)]
                #[stash(path = "notes")]
                struct Note {
                    sealed: SealedValue,
                }
            });

            for fragment in [
                "const _ : fn () = :: stack_encrypt :: __private :: check_stored_plaintext :: < < \
                 Note as HasText > :: Text > ;",
                "impl :: stack_encrypt :: __private :: StoredStruct < < Note as HasText > :: Text \
                 > for Note",
                ":: stack_encrypt :: __private :: declared :: check_declared :: < Note , < Note \
                 as HasText > :: Text >",
            ] {
                assert!(
                    has(&text, fragment),
                    "the derive should name the struct in `{fragment}`: {text}"
                );
            }
            assert!(
                !has(&text, "Self as HasText"),
                "the derive should write no `Self` from the plaintext: {text}"
            );
        }
    }

    mod given_a_struct_with_a_path_of_its_own {
        use super::*;

        #[test]
        fn states_the_segment_of_its_path_for_each_plaintext() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, plaintext = Option<String>, error = StoredError)]
                #[stash(path = "notes")]
                struct Note {
                    body: SealedValue,
                }
            });

            assert_eq!(
                squeezed(&text)
                    .matches("constSEGMENT:::core::option::Option<&'static::core::primitive::str>=::core::option::Option::Some(\"notes\");")
                    .count(),
                2,
                "each StoredStruct impl should state the segment of the path: {text}"
            );
        }

        #[test]
        fn states_no_partition_or_bind_with_a_path_alone() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError, path = "notes")]
                struct Note {
                    body: SealedValue,
                }
            });

            assert!(
                has(
                    &text,
                    "const HAS_PARTITION_OR_BIND : :: core :: primitive :: bool = false ;"
                ),
                "a struct with a path alone should state no partition or bind: {text}"
            );
        }

        #[test]
        fn states_a_partition_or_a_bind_for_each_one() {
            for attribute in [
                quote!(partition(label, TenantId<u64>)),
                quote!(bind(UniqueId<u64>)),
            ] {
                let text = expand(parse_quote! {
                    #[stash(plaintext = String, error = StoredError, path = "notes", #attribute)]
                    struct Note {
                        body: SealedValue,
                        tenant: TenantId<u64>,
                    }
                });

                assert!(
                    has(
                        &text,
                        "const HAS_PARTITION_OR_BIND : :: core :: primitive :: bool = true ;"
                    ),
                    "a struct with `{attribute}` should state a partition or a bind: {text}"
                );
            }
        }
    }

    mod given_a_raw_field_name {
        use super::*;

        #[test]
        fn names_the_field_of_a_missing_component_without_its_r_hash() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Email {
                    c: SealedValue,
                    r#type: EqualityTerm,
                }
            });

            assert!(
                has(&text, "(self . r#type , \"type\")"),
                "a missing component should name its field as a caller writes it: {text}"
            );
        }
    }

    mod given_a_component_that_no_field_takes {
        use super::*;

        #[test]
        fn the_visitor_refuses_it_after_it_offers_it_to_each_field() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = StoredError)]
                struct Note {
                    body: SealedValue,
                    hash: EqualityTerm,
                }
            });

            assert!(
                has(&text, "path_not_stored ()"),
                "the visitor should refuse a path that no field takes: {text}"
            );
            assert!(
                has(&text, "offer_path (__slot_1 , path)"),
                "the visitor should offer the path to the last field: {text}"
            );
            assert!(
                has(&text, "offer_label (__slot_0 , label) ?"),
                "the visitor should return the error of a label that a field cannot store: {text}"
            );
        }
    }

    mod given_names_of_the_input {
        use super::*;

        #[test]
        fn the_derive_picks_names_the_input_does_not_use() {
            let text = expand(parse_quote! {
                #[stash(plaintext = T, error = READER)]
                struct Email {
                    term: SealedValue,
                    leaf: LABELS,
                    __plaintext: EqualityTerm,
                    __slot_0: EqualityTerm,
                }
            });

            assert!(
                has(&text, "struct EmailVisitor < T1 >"),
                "the plaintext parameter should not be `T`: {text}"
            );
            assert!(
                has(&text, "__plaintext1 : :: core :: marker :: PhantomData"),
                "the phantom field should not be a field of the struct: {text}"
            );
            assert!(
                has(
                    &text,
                    "READER1 : :: stack_encrypt :: __private :: OutputsReader"
                ),
                "the reader parameter should not be `READER`: {text}"
            );
            assert!(
                has(&text, "fn term < TERM > (self , term1 : TERM)"),
                "the term binding should not be `term`: {text}"
            );
            assert!(
                has(&text, "__slot1_0") && !has(&text, "let (__slot_0"),
                "the binding of a slot should not be a field of the struct: {text}"
            );
        }
    }

    mod given_a_field_marked_context_field {
        use super::*;

        /// An EQL type as `eql-codegen` writes it: the attributes of both
        /// halves.
        fn text_eq() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String)]
                #[stash(plaintext = Option<String>)]
                #[stash(error = crate::encryption::OutputError)]
                pub struct TextEq {
                    #[stash(default)]
                    pub v: SchemaVersion,
                    #[stash(context_field)]
                    pub i: Identifier,
                    pub c: Ciphertext,
                    pub hm: Hmac256,
                    #[stash(default)]
                    #[serde(default)]
                    pub l: Labels,
                }
            }
        }

        #[test]
        fn takes_both_halves() {
            assert_eq!(
                Halves::of(&text_eq()).ok(),
                Some(Halves::Both),
                "a context field beside `error` should start both halves"
            );
        }

        #[test]
        fn gives_the_older_half_the_struct_without_error() {
            let plain: DeriveInput = parse_quote! {
                #[stash(plaintext = String)]
                #[stash(plaintext = Option<String>)]
                pub struct TextEq {
                    #[stash(default)]
                    pub v: SchemaVersion,
                    #[stash(context_field)]
                    pub i: Identifier,
                    pub c: Ciphertext,
                    pub hm: Hmac256,
                    #[stash(default)]
                    #[serde(default)]
                    pub l: Labels,
                }
            };

            assert_eq!(
                older_half(&text_eq()).into_token_stream().to_string(),
                plain.into_token_stream().to_string(),
                "the older half should see the struct without `error`"
            );
        }

        #[test]
        fn keeps_the_other_keys_of_an_attribute_with_error() {
            let input: DeriveInput = parse_quote! {
                #[stash(plaintext = Option<Vec<Vec<u8>>>, error = Either<A, B>, plaintext = String)]
                struct Email {
                    #[stash(default = 1 < 2, context_field)]
                    i: Identifier,
                    c: Ciphertext,
                }
            };
            let plain: DeriveInput = parse_quote! {
                #[stash(plaintext = Option<Vec<Vec<u8>>>, plaintext = String)]
                struct Email {
                    #[stash(default = 1 < 2, context_field)]
                    i: Identifier,
                    c: Ciphertext,
                }
            };

            assert_eq!(
                older_half(&input).into_token_stream().to_string(),
                plain.into_token_stream().to_string(),
                "only `error` should go, with each comma between `<` and `>`, and `>>>` should \
                 close three types"
            );
        }

        #[test]
        fn the_typed_half_stores_an_encrypted_component_in_the_context_field() {
            let text = expand(text_eq());

            assert!(
                has(
                    &text,
                    "i : :: core :: option :: Option < :: stack_encrypt :: __private :: ComponentOf < \
                     Identifier , T > >"
                ),
                "the visitor should have a slot for `i`: {text}"
            );
        }

        #[test]
        fn the_typed_half_reads_no_default() {
            let text = expand(text_eq());

            assert!(
                has(
                    &text,
                    "l : < Labels as :: stack_encrypt :: __private :: EncryptedFrom < T > > :: from_component"
                ),
                "the visitor should build `l` from its component: {text}"
            );
            assert!(
                !has(&text, ":: core :: default :: Default > :: default ()"),
                "no field should be built with Default: {text}"
            );
        }
    }

    mod given_a_struct_with_the_typed_half_only {
        use super::*;

        #[test]
        fn refuses_default_twice() {
            let text = refusal(parse_quote! {
                #[stash(plaintext = String, error = E)]
                struct Email {
                    c: SealedValue,
                    #[stash(default, default = 1)]
                    v: u8,
                }
            });

            assert!(
                has(&text, "`default` is given twice on the field `v`"),
                "a second `default` should be refused: {text}"
            );
        }
    }

    mod given_a_field_that_names_self {
        use super::*;

        #[test]
        fn names_the_stored_struct_in_place_of_self() {
            let name = Ident::new("Email", Span::call_site());

            let named = self_named(
                quote!(
                    PhantomData<Self>,
                    Self::VERSION,
                    <Self as Trait>::X,
                    Option<Vec<Self>>
                ),
                &name,
            );

            assert_eq!(
                named.to_string(),
                quote!(
                    PhantomData<Email>,
                    Email::VERSION,
                    <Email as Trait>::X,
                    Option<Vec<Email>>
                )
                .to_string(),
                "each `Self` should name the stored struct"
            );
        }

        #[test]
        fn keeps_a_literal_and_the_tokens_of_a_macro_call() {
            let name = Ident::new("Email", Span::call_site());

            let named = self_named(quote!(text("Self"), version!(Self), !(Self::FLAG)), &name);

            assert_eq!(
                named.to_string(),
                quote!(text("Self"), version!(Self), !(Email::FLAG)).to_string(),
                "a literal and a macro call should be kept, and a `!` that is not a macro call \
                 should not stop the replacement"
            );
        }

        #[test]
        fn keeps_the_self_of_an_item_declared_in_a_default() {
            let name = Ident::new("Email", Span::call_site());

            let named = self_named(
                quote!({
                    struct L;
                    impl L {
                        fn make() -> Self {
                            L
                        }
                    }
                    struct M(Option<Box<Self>>);
                    let _ = (L::make(), M(None));
                    Self::VERSION
                }),
                &name,
            );

            assert_eq!(
                named.to_string(),
                quote!({
                    struct L;
                    impl L {
                        fn make() -> Self {
                            L
                        }
                    }
                    struct M(Option<Box<Self>>);
                    let _ = (L::make(), M(None));
                    Email::VERSION
                })
                .to_string(),
                "each item should keep its own `Self`, and the `Self` after the items should name \
                 the stored struct"
            );
        }

        #[test]
        fn names_the_stored_struct_beside_a_variable_named_union() {
            let name = Ident::new("Email", Span::call_site());

            let named = self_named(quote!(union.len() + Self::N), &name);

            assert_eq!(
                named.to_string(),
                quote!(union.len() + Email::N).to_string(),
                "a variable named `union` should start no item"
            );
        }

        #[test]
        fn the_visitor_names_the_stored_struct_in_a_field_type_and_a_default() {
            let text = expand(parse_quote! {
                #[stash(plaintext = String, error = E)]
                struct Versioned {
                    #[stash(default = Self::VERSION)]
                    version: u8,
                    #[stash(default)]
                    marker: PhantomData<Self>,
                    c: SealedValue,
                }
            });

            assert!(
                has(&text, "version : Versioned :: VERSION"),
                "the default expression should name the stored struct: {text}"
            );
            assert!(
                has(
                    &text,
                    "< PhantomData < Versioned > as :: core :: default :: Default >"
                ),
                "the field type should name the stored struct: {text}"
            );
            assert!(
                !has(&text, "Self :: VERSION") && !has(&text, "PhantomData < Self >"),
                "no field type or default should name `Self`: {text}"
            );
        }
    }

    mod given_a_struct_that_is_refused {
        use super::*;

        #[test]
        fn refuses_a_struct_with_no_error() {
            let text = refusal(parse_quote! {
                #[stash(plaintext = String)]
                struct Email {
                    c: SealedValue,
                }
            });

            assert!(
                has(&text, "add `#[stash(error = Type)]`"),
                "the refusal should say what to add: {text}"
            );
        }

        #[test]
        fn refuses_a_struct_with_no_plaintext() {
            let text = refusal(parse_quote! {
                #[stash(error = E)]
                struct Email {
                    c: SealedValue,
                }
            });

            assert!(
                has(&text, "names no plaintext"),
                "the refusal should name the missing plaintext: {text}"
            );
        }

        #[test]
        fn refuses_an_attribute_of_the_older_half() {
            let text = refusal(parse_quote! {
                #[stash(plaintext = String, error = E)]
                struct Email {
                    c: SealedValue,
                    #[stash(passthrough)]
                    tenant: u64,
                }
            });

            assert!(
                has(&text, "`passthrough` marks a field of a stored record"),
                "the refusal should say where `passthrough` goes: {text}"
            );
        }

        #[test]
        fn refuses_generic_parameters() {
            let text = refusal(parse_quote! {
                #[stash(plaintext = String, error = E)]
                struct Email<SEALED> {
                    c: SEALED,
                }
            });

            assert!(
                has(&text, "has generic parameters"),
                "the refusal should name the parameters: {text}"
            );
        }
    }
}
