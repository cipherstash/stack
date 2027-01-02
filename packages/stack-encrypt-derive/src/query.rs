//! `#[derive(QueryTarget)]`: the code for a query struct.
//!
//! A query struct is the operand of a query, such as the value that SQL
//! compares a column with. It stores the terms of the query, and may store
//! its path. It has no sealed value and no label, because a query is never
//! decrypted. So the derive writes the way in only: a visitor and a
//! `Transcode` impl. It writes no `IntoOutput` impl.
//!
//! `#[stash(plaintext = T)]` states a plaintext of the query: the type of
//! the value that the call takes, such as `String`. A range takes a pair,
//! such as `(u32, u32)`. A struct states at least one.
//! `#[stash(satisfies(OP = STORED))]` names a stored type that the struct
//! is the query struct of, for the operator `OP`. The derive writes, for
//! the pairs of all such attributes:
//!
//! - one `Satisfies<OP, Self>` impl for each pair;
//! - one `DeclaredQuery<FIELD, OP, T>` impl for each operator and each
//!   plaintext, once however many stored types name the operator;
//! - one visitor and one `Transcode` impl. The output of the query is the
//!   same for each operator, so these do not depend on the operator.
//!
//! The type of each field says which component of the query output it
//! stores, through `<F as EncryptedFrom<T>>::Component`, as a field of a
//! stored struct does. The derive checks each field for each plaintext.
//! The visitor reads the component of each field for the first plaintext.
//!
//! A range is the one place where the type cannot say which field is
//! which. So the two bounds of a range are
//! marked `#[stash(low)]` and `#[stash(high)]`. A struct with no path
//! field drops the path that the visitor is given.

use std::collections::HashSet;

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned, ToTokens};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Expr, Fields, Ident, LitStr, Result, Token, Type};

use crate::names::Names;
use crate::stored::{self_named, without_keys, OLDER_FIELD_KEY};

/// The key on a field that marks the low bound of a range.
const LOW_KEY: &str = "low";

/// The key on a field that marks the high bound of a range.
const HIGH_KEY: &str = "high";

/// The key on the struct that names the pairs of an operator and a stored
/// type.
const SATISFIES_KEY: &str = "satisfies";

/// The key on the struct that states a plaintext of its query. The older
/// half of `EncryptTarget` reads the same key. So a struct that derives
/// both, as the query types of EQL do, states its plaintext once.
const PLAINTEXT_KEY: &str = "plaintext";

/// The refusal of a key that a query struct does not take on the struct.
const QUERY_CONTAINER_KEYS: &str = "unsupported attribute for a query struct: a struct that \
     derives `QueryTarget` takes `plaintext = ..`, `satisfies(..)`, and `crate = \"..\"`";

/// The refusal of a key that a query struct does not take on a field.
const QUERY_FIELD_KEYS: &str = "unsupported attribute on a field of a query struct: a field \
     takes `default`, `low`, `high`, or no attribute. The type of a field says which component \
     of the query output it stores";

/// The refusal of a label on a query struct.
const LABELS_ON_A_QUERY: &str = "a query struct stores no label: a query is never decrypted, so \
     it has no label to check. The query takes the partition of the field that it queries. \
     Remove the key";

/// The pair of one operator and one stored type, from `satisfies(..)`.
struct Pair {
    /// The operator, such as `op::Eq`.
    operator: Type,
    /// The stored type, such as `Email`.
    stored: Type,
}

/// What one field of a query struct is built from.
enum Role {
    /// No attribute: the component that the type of the field stores.
    Stored,
    /// `#[stash(default)]`, or `#[stash(default = expr)]`.
    Default(Option<Box<Expr>>),
    /// `#[stash(low)]`: the low bound of a range.
    Low,
    /// `#[stash(high)]`: the high bound of a range.
    High,
}

/// One field of a query struct.
struct QueryField {
    /// The name of the field.
    ident: Ident,
    /// The type of the field.
    ty: Type,
    /// What the field is built from.
    role: Role,
}

/// A query struct, as its attributes declare it.
pub(crate) struct Query {
    /// The path to `stack_encrypt`, from `#[stash(crate = "..")]`.
    krate: syn::Path,
    /// Each plaintext of the query, in the order of the attributes.
    plaintexts: Vec<Type>,
    /// Each pair, in the order of the attributes.
    pairs: Vec<Pair>,
    /// Each field, in the order of the struct.
    fields: Vec<QueryField>,
}

/// The code of `#[derive(QueryTarget)]`.
pub(crate) fn query_target(input: &DeriveInput) -> Result<TokenStream> {
    let query = Query::parse(input)?;
    let mut code = query.pair_impls(input);
    code.extend(query.field_checks());
    code.extend(query.visitor(input));
    Ok(code)
}

impl Query {
    /// The query struct that `input` declares, or the first refusal.
    fn parse(input: &DeriveInput) -> Result<Self> {
        let name = &input.ident;
        if !input.generics.params.is_empty() {
            return Err(syn::Error::new_spanned(
                &input.generics,
                format!(
                    "the query struct `{name}` has generic parameters: a query struct names the \
                     type of each field. Remove the parameters"
                ),
            ));
        }
        let Data::Struct(data) = &input.data else {
            return Err(syn::Error::new_spanned(
                name,
                "a query struct is a struct with named fields",
            ));
        };
        let Fields::Named(named) = &data.fields else {
            return Err(syn::Error::new_spanned(
                &data.fields,
                format!(
                    "the query struct `{name}` has fields with no names: a query struct names \
                     each field. Give each field a name"
                ),
            ));
        };

        let mut krate: Option<syn::Path> = None;
        let mut plaintexts: Vec<Type> = Vec::new();
        let mut pairs: Vec<Pair> = Vec::new();
        for attr in input.attrs.iter().filter(|a| a.path().is_ident("stash")) {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident(SATISFIES_KEY) {
                    let content;
                    syn::parenthesized!(content in meta.input);
                    let listed: Punctuated<PairInput, Token![,]> =
                        content.parse_terminated(PairInput::parse, Token![,])?;
                    for pair in listed {
                        pair.push_into(&mut pairs)?;
                    }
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
                if meta.path.is_ident("partition") || meta.path.is_ident("bind") {
                    return Err(meta.error(LABELS_ON_A_QUERY));
                }
                if meta.path.is_ident(PLAINTEXT_KEY) {
                    let plaintext: Type = meta.value()?.parse()?;
                    if plaintexts
                        .iter()
                        .any(|seen| spelling_free(seen) == spelling_free(&plaintext))
                    {
                        return Err(syn::Error::new_spanned(
                            &plaintext,
                            format!(
                                "`{PLAINTEXT_KEY} = {}` is given twice: a query struct states each \
                                 plaintext once. Remove one",
                                plaintext.to_token_stream()
                            ),
                        ));
                    }
                    plaintexts.push(plaintext);
                    return Ok(());
                }
                Err(meta.error(QUERY_CONTAINER_KEYS))
            })?;
        }
        if plaintexts.is_empty() {
            return Err(syn::Error::new_spanned(
                name,
                format!(
                    "the query struct `{name}` states no plaintext: add \
                     `#[stash({PLAINTEXT_KEY} = String)]`, with the type of the value that its \
                     query takes. A range takes a pair, such as `{PLAINTEXT_KEY} = (u32, u32)`"
                ),
            ));
        }
        if pairs.is_empty() {
            return Err(syn::Error::new_spanned(
                name,
                format!(
                    "the query struct `{name}` names no stored type: add \
                     `#[stash(satisfies(op::Eq = Stored))]`, with the operator and the stored \
                     type of the field that `{name}` queries"
                ),
            ));
        }

        let fields = named
            .named
            .iter()
            .map(|field| {
                let ident = field
                    .ident
                    .clone()
                    .ok_or_else(|| syn::Error::new_spanned(field, "a named field has a name"))?;
                let role = parse_role(&ident, &field.attrs)?;
                let role = match role {
                    Role::Default(Some(expr)) => Role::Default(Some(Box::new(syn::parse2(
                        self_named(expr.to_token_stream(), name),
                    )?))),
                    other => other,
                };
                Ok(QueryField {
                    ident,
                    ty: syn::parse2(self_named(field.ty.to_token_stream(), name))?,
                    role,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let query = Self {
            krate: krate.unwrap_or_else(|| syn::parse_quote!(::stack_encrypt)),
            plaintexts,
            pairs,
            fields,
        };
        query.low_bound(name)?;
        Ok(query)
    }

    /// The field of the low bound of a range, or `None` for a query of one
    /// term. The slot of the visitor for the range has its name.
    ///
    /// # Errors
    ///
    /// The refusal of a second `low` or `high`, of one bound alone, and of
    /// two bounds of different types.
    fn low_bound(&self, name: &Ident) -> Result<Option<&QueryField>> {
        let marked = |wanted: fn(&Role) -> bool, key: &str| -> Result<Option<&QueryField>> {
            let mut found = self.fields.iter().filter(|field| wanted(&field.role));
            let first = found.next();
            if let Some(second) = found.next() {
                return Err(syn::Error::new_spanned(
                    &second.ident,
                    format!(
                        "`{key}` is given on two fields: a range has one `{LOW_KEY}` and one \
                         `{HIGH_KEY}`. Keep one"
                    ),
                ));
            }
            Ok(first)
        };
        let low = marked(|role| matches!(role, Role::Low), LOW_KEY)?;
        let high = marked(|role| matches!(role, Role::High), HIGH_KEY)?;
        match (low, high) {
            (None, None) => Ok(None),
            (Some(low), Some(high)) => {
                // Two spellings of one type pass. The compiler checks that
                // the high bound is built from the component of the low
                // bound.
                if spelling_free(&low.ty) != spelling_free(&high.ty) {
                    return Err(syn::Error::new_spanned(
                        &high.ty,
                        format!(
                            "the bounds `{}` and `{}` of a range have one type, not `{}` and \
                             `{}`. The derive compares the last segment of each path in the two \
                             types. So a type alias is not the type that it names. Write the type \
                             of `{}` with the names in the type of `{}`",
                            low.ident,
                            high.ident,
                            low.ty.to_token_stream(),
                            high.ty.to_token_stream(),
                            high.ident,
                            low.ident,
                        ),
                    ));
                }
                Ok(Some(low))
            }
            (Some(low), None) => Err(syn::Error::new_spanned(
                &low.ident,
                format!(
                    "the query struct `{name}` marks `{}` `{LOW_KEY}`, and no field `{HIGH_KEY}`: \
                     a range has two bounds. Mark the field of the high bound \
                     `#[stash({HIGH_KEY})]`",
                    low.ident
                ),
            )),
            (None, Some(high)) => Err(syn::Error::new_spanned(
                &high.ident,
                format!(
                    "the query struct `{name}` marks `{}` `{HIGH_KEY}`, and no field `{LOW_KEY}`: \
                     a range has two bounds. Mark the field of the low bound \
                     `#[stash({LOW_KEY})]`",
                    high.ident
                ),
            )),
        }
    }

    /// The path of the names that the code of a query struct uses.
    fn private(&self) -> TokenStream {
        let krate = &self.krate;
        quote!(#krate::__private)
    }

    /// The first plaintext of the query. The visitor reads the component of
    /// each field for it.
    fn visitor_plaintext(&self) -> &Type {
        &self.plaintexts[0]
    }

    /// The error of the visitor: `TranscodeError`.
    fn error(&self) -> TokenStream {
        let private = self.private();
        quote!(#private::query::TranscodeError)
    }

    /// `<F as EncryptedFrom<T>>::Component`, for the field type `ty` and
    /// the first plaintext `T`.
    fn component_of(&self, ty: &Type) -> TokenStream {
        let private = self.private();
        let plaintext = self.visitor_plaintext();
        quote_spanned!(ty.span()=> #private::ComponentOf<#ty, #plaintext>)
    }

    /// The kind of the component of the field type `ty`, as
    /// `TakesComponent<Component>`.
    fn kind_of(&self, ty: &Type) -> TokenStream {
        let private = self.private();
        let plaintext = self.visitor_plaintext();
        let component = self.component_of(ty);
        quote_spanned!(ty.span()=> <#private::KindOf<#ty, #plaintext> as #private::TakesComponent<#component>>)
    }

    /// Each field that stores a component and is not a bound, in the order
    /// of the struct.
    fn stored_fields(&self) -> impl Iterator<Item = &QueryField> {
        self.fields
            .iter()
            .filter(|field| matches!(field.role, Role::Stored))
    }

    /// One `Satisfies` impl for each pair, and one `DeclaredQuery` impl for
    /// each operator and each plaintext.
    fn pair_impls(&self, input: &DeriveInput) -> TokenStream {
        let private = self.private();
        let query = quote!(#private::query);
        let name = &input.ident;
        let names = Names::of(input, &self.krate);
        let field_type = names.ident("FIELD");
        let field = names.ident("field");

        let satisfies = self.pairs.iter().map(|Pair { operator, stored }| {
            quote_spanned! {stored.span()=>
                impl #query::Satisfies<#operator, #name> for #stored {}
            }
        });

        let mut seen = HashSet::new();
        let operators: Vec<&Type> = self
            .pairs
            .iter()
            .filter(|pair| seen.insert(spelling_free(&pair.operator)))
            .map(|Pair { operator, .. }| operator)
            .collect();
        let declared = operators
            .iter()
            .flat_map(|operator| self.plaintexts.iter().map(move |plaintext| (operator, plaintext)))
            .map(|(operator, plaintext)| {
                let declaration = quote!(<#field_type as #query::Queries<#operator>>::Query);
                quote! {
                    impl<#field_type> #query::DeclaredQuery<#field_type, #operator, #plaintext> for #name
                    where
                        #field_type: #query::Queries<#operator>,
                        #declaration: #query::DeclaredOutput<#query::HNil, #query::HNil>
                            + #query::Encrypts<#plaintext>,
                    {
                        type Declaration = #declaration;

                        fn declaration(#field: #field_type) -> #declaration {
                            <#field_type as #query::Queries<#operator>>::into_query(#field)
                        }
                    }
                }
            });

        quote! {
            #(#satisfies)*
            #(#declared)*
        }
    }

    /// One check for each field that is not a default, and each plaintext:
    /// its type stores the path, a term, or nothing. The error points at
    /// the field.
    fn field_checks(&self) -> TokenStream {
        let private = self.private();
        let checks = self
            .fields
            .iter()
            .filter(|field| !matches!(field.role, Role::Default(_)))
            .flat_map(|QueryField { ty, .. }| {
                let private = &private;
                self.plaintexts.iter().map(move |plaintext| {
                    quote_spanned! {ty.span()=>
                        const _: fn() = #private::query::check_query_field::<#ty, #plaintext>;
                    }
                })
            });
        quote!(#(#checks)*)
    }

    /// The visitor of the struct, its two visitor impls, and its
    /// `Transcode` impl.
    fn visitor(&self, input: &DeriveInput) -> TokenStream {
        let private = self.private();
        let query = quote!(#private::query);
        let error = self.error();
        let names = Names::of(input, &self.krate);
        let reader_type = names.ident("READER");
        let reader = names.ident("reader");
        let label_type = names.ident("LABEL");
        let term_type = names.ident("TERM");
        let term = names.ident("term");
        let path = names.ident("path");

        let name = &input.ident;
        let vis = &input.vis;
        let visitor = format_ident!("{}Visitor", name, span = name.span());
        let low_bound = self.low_bound(name).ok().flatten();

        // Each slot of the visitor: its name, the type of its component,
        // and the kind that takes that component. A range has one slot, in
        // the name of its low bound, for the range of both bounds.
        let mut slots: Vec<(&Ident, TokenStream, TokenStream)> = self
            .stored_fields()
            .map(|QueryField { ident, ty, .. }| (ident, self.component_of(ty), self.kind_of(ty)))
            .collect();
        let range_component = low_bound.map(|low| {
            let component = self.component_of(&low.ty);
            quote_spanned!(low.ty.span()=> #query::RangeQuery<#component>)
        });
        if let (Some(low), Some(range)) = (low_bound, &range_component) {
            let kind = quote!(<#query::TermKind as #private::TakesComponent<#range>>);
            slots.push((&low.ident, range.clone(), kind));
        }
        let idents: Vec<&Ident> = slots.iter().map(|(ident, ..)| *ident).collect();
        let bindings: Vec<Ident> = (0..slots.len())
            .map(|index| names.indexed("__slot", index))
            .collect();
        let visitor_fields = slots
            .iter()
            .map(|(ident, component, _)| quote!(#ident: ::core::option::Option<#component>));

        // Each field of the struct, in its order, from the visitor.
        let plaintext = self.visitor_plaintext();
        let low_and_high = names.ident("bounds");
        let built = self.fields.iter().map(|QueryField { ident, ty, role }| {
            let from_component =
                |value: TokenStream| quote!(<#ty as #private::EncryptedFrom<#plaintext>>::from_component(#value)?);
            let value = match role {
                Role::Stored => {
                    let kind = self.kind_of(ty);
                    let field = ident.unraw().to_string();
                    from_component(quote!(#kind::into_component::<#error>(self.#ident, #field)?))
                }
                Role::Default(None) => quote!(<#ty as ::core::default::Default>::default()),
                Role::Default(Some(expr)) => quote!(#expr),
                Role::Low => from_component(quote!(#low_and_high.0)),
                Role::High => from_component(quote!(#low_and_high.1)),
            };
            quote!(#ident: #value)
        });
        let take_bounds = low_bound.zip(range_component.as_ref()).map(
            |(low, range)| {
                let field = low.ident.unraw().to_string();
                let low = &low.ident;
                quote! {
                    let #low_and_high = #query::RangeQuery::into_bounds(
                        <#query::TermKind as #private::TakesComponent<#range>>::into_component::<#error>(self.#low, #field)?,
                    );
                }
            },
        );

        // The method of `OutputVisitor` that offers `value` to each slot in
        // turn, through `offer`. When no slot takes it, the method returns
        // `otherwise`.
        let offer_to_each = |offer: TokenStream, value: &Ident, otherwise: TokenStream| {
            let steps = slots.iter().zip(&bindings).map(|((_, _, kind), binding)| {
                quote! {
                    let (#binding, #value) = match #kind::#offer(#binding, #value) {
                        #private::Offer::Taken(#binding) => {
                            return ::core::result::Result::Ok(Self {
                                #(#idents: #bindings,)*
                            });
                        }
                        #private::Offer::Declined(#binding, #value) => (#binding, #value),
                    };
                }
            });
            quote! {
                let Self { #(#idents: #bindings,)* } = self;
                #(#steps)*
                #otherwise
            }
        };
        // A query struct with no path field drops the path.
        let path_body = offer_to_each(
            quote!(offer_path),
            &path,
            quote! {
                let _ = #path;
                ::core::result::Result::Ok(Self { #(#idents: #bindings,)* })
            },
        );
        let term_body = offer_to_each(
            quote!(offer_term),
            &term,
            quote! {
                let _ = (#(#bindings,)* #term);
                ::core::result::Result::Err(<#error as #private::VisitorError>::term_not_stored(
                    ::core::any::type_name::<#term_type>()
                ))
            },
        );

        // The components of the fields that are not bounds, and the terms
        // of the output that the struct is built from.
        let components = self.stored_fields().fold(
            quote!(#private::NoComponents),
            |before, QueryField { ty, .. }| {
                let component = self.component_of(ty);
                quote_spanned!(ty.span()=>
                    <#private::KindOf<#ty, #plaintext> as #private::AddComponent<#component, #before>>::Components
                )
            },
        );
        let range = range_component.unwrap_or_else(|| quote!(()));
        let terms =
            quote_spanned!(name.span()=> <#components as #query::QueryTermList<#range>>::Terms);

        // The `Transcode` impl has the span of the name of the struct. So a
        // struct whose fields do not give the terms of a query is reported
        // at its name.
        let transcode = quote_spanned! {name.span()=>
            impl #private::Transcode<#query::NoCiphertext, #query::EncryptedQuery<#terms>> for #name {
                type Visitor = #visitor;

                fn visitor() -> #visitor {
                    #visitor {
                        #(#idents: ::core::option::Option::None,)*
                    }
                }
            }
        };

        let visitor_doc = format!(
            "The visitor that builds a [`{name}`] from the output of a query. \
             `#[derive(QueryTarget)]` writes it. `output.transcode::<{name}>()` reads an output \
             with it."
        );

        quote! {
            #[doc = #visitor_doc]
            #vis struct #visitor {
                #(#visitor_fields,)*
            }

            impl #visitor {
                /// The query struct of each component that the visitor read.
                fn into_query(self) -> ::core::result::Result<#name, #error> {
                    #take_bounds
                    ::core::result::Result::Ok(#name {
                        #(#built,)*
                    })
                }
            }

            impl #private::Visitor<#query::NoCiphertext> for #visitor {
                type Value = #name;
                type Error = #error;

                fn encrypted<#reader_type>(
                    self,
                    #reader: #reader_type,
                ) -> ::core::result::Result<#name, #error>
                where
                    #reader_type: #private::OutputsReader<#query::NoCiphertext>,
                {
                    #private::OutputsReader::read_outputs(#reader, self)?.into_query()
                }
            }

            impl #private::OutputVisitor<#query::NoCiphertext> for #visitor {
                type Error = #error;

                // A query has no ciphertext, so no reader calls this
                // method.
                fn ciphertext(self, _: #query::NoCiphertext) -> ::core::result::Result<Self, #error> {
                    ::core::result::Result::Ok(self)
                }

                fn path(self, #path: #private::Path) -> ::core::result::Result<Self, #error> {
                    #path_body
                }

                fn label<#label_type>(self, _: &#label_type) -> ::core::result::Result<Self, #error>
                where
                    #label_type: #private::Label,
                {
                    ::core::result::Result::Err(
                        <#error as #private::VisitorError>::label_not_stored(<#label_type as #private::Label>::KEY),
                    )
                }

                fn term<#term_type>(self, #term: #term_type) -> ::core::result::Result<Self, #error>
                where
                    #term_type: #private::Term,
                {
                    #term_body
                }
            }

            #transcode
        }
    }
}

/// One item of `satisfies(..)`: `OP = STORED`, or `(OP, OP, ..) = STORED`
/// for several operators of one stored type.
struct PairInput {
    /// The operators, from a type or from a tuple of types.
    operators: Vec<Type>,
    /// The stored type.
    stored: Type,
}

impl PairInput {
    /// `OP = STORED`, or `(OP, OP, ..) = STORED`.
    fn parse(input: syn::parse::ParseStream<'_>) -> Result<Self> {
        let left: Type = input.parse()?;
        input.parse::<Token![=]>()?;
        let stored: Type = input.parse()?;
        let operators = match left {
            Type::Tuple(tuple) if tuple.elems.is_empty() => {
                return Err(syn::Error::new_spanned(
                    tuple,
                    "`()` names no operator: name one, such as `op::Eq`, or several in \
                     parentheses, such as `(op::Lt, op::Gt)`",
                ));
            }
            Type::Tuple(tuple) => tuple.elems.into_iter().collect(),
            Type::Paren(paren) => vec![*paren.elem],
            other => vec![other],
        };
        Ok(Self { operators, stored })
    }

    /// Adds one pair for each operator to `pairs`.
    ///
    /// # Errors
    ///
    /// The refusal of a pair that `pairs` has already.
    fn push_into(self, pairs: &mut Vec<Pair>) -> Result<()> {
        let text = |ty: &Type| ty.to_token_stream().to_string();
        for operator in self.operators {
            let spelling = pairs.iter().find(|pair| {
                spelling_free(&pair.operator) == spelling_free(&operator)
                    && text(&pair.operator) != text(&operator)
            });
            if let Some(pair) = spelling {
                return Err(syn::Error::new_spanned(
                    &operator,
                    format!(
                        "the operator `{}` is written two ways: `{}` and `{}`. The derive reads \
                         only the text of a type. So it cannot tell one operator from two of one \
                         name. Write one operator one way. Give two operators two names, with \
                         `use .. as ..`",
                        spelling_free(&operator),
                        pair.operator.to_token_stream().to_string().replace(' ', ""),
                        operator.to_token_stream().to_string().replace(' ', ""),
                    ),
                ));
            }
            let repeated = pairs.iter().any(|pair| {
                text(&pair.operator) == text(&operator) && text(&pair.stored) == text(&self.stored)
            });
            if repeated {
                return Err(syn::Error::new_spanned(
                    &operator,
                    format!(
                        "the pair `{} = {}` is listed twice: each pair gets one `Satisfies` impl. \
                         Keep one",
                        operator.to_token_stream(),
                        self.stored.to_token_stream()
                    ),
                ));
            }
            pairs.push(Pair {
                operator,
                stored: self.stored.clone(),
            });
        }
        Ok(())
    }
}

/// `ty` with each path cut to its last segment, as text: `OreTerm<u32>`
/// for `stack_encrypt::index::OreTerm<core::primitive::u32>`.
///
/// A derive sees the tokens of a type, not the type. So two spellings of
/// one type, such as `op::Eq` and `stack_encrypt::op::Eq`, are two texts
/// to it. This text is the same for both. Two types of one name in two
/// modules have the same text too.
///
/// So the derive refuses two spellings of
/// one operator, because the compiler would refuse the impls with a worse
/// message. The compiler checks the types of two bounds.
fn spelling_free(ty: &Type) -> String {
    let list = |types: &mut dyn Iterator<Item = &Type>| {
        types.map(spelling_free).collect::<Vec<_>>().join(", ")
    };
    match ty {
        Type::Path(path) if path.qself.is_none() => {
            let Some(last) = path.path.segments.last() else {
                return ty.to_token_stream().to_string();
            };
            match &last.arguments {
                syn::PathArguments::AngleBracketed(arguments) => {
                    let arguments = arguments
                        .args
                        .iter()
                        .map(|argument| match argument {
                            syn::GenericArgument::Type(ty) => spelling_free(ty),
                            other => other.to_token_stream().to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{}<{arguments}>", last.ident)
                }
                syn::PathArguments::None => last.ident.to_string(),
                syn::PathArguments::Parenthesized(_) => last.to_token_stream().to_string(),
            }
        }
        Type::Reference(reference) => {
            let mutable = if reference.mutability.is_some() {
                "mut "
            } else {
                ""
            };
            format!("&{mutable}{}", spelling_free(&reference.elem))
        }
        Type::Tuple(tuple) => format!("({})", list(&mut tuple.elems.iter())),
        Type::Slice(slice) => format!("[{}]", spelling_free(&slice.elem)),
        Type::Array(array) => format!(
            "[{}; {}]",
            spelling_free(&array.elem),
            array.len.to_token_stream()
        ),
        Type::Paren(paren) => spelling_free(&paren.elem),
        Type::Group(group) => spelling_free(&group.elem),
        other => other.to_token_stream().to_string(),
    }
}

/// What a field is built from, from its `#[stash(..)]` attributes.
fn parse_role(ident: &Ident, attrs: &[syn::Attribute]) -> Result<Role> {
    let mut role = Role::Stored;
    for attr in attrs.iter().filter(|a| a.path().is_ident("stash")) {
        attr.parse_nested_meta(|meta| {
            // The older half of `EncryptTarget` reads this key, on a struct
            // that derives both.
            if meta.path.is_ident(OLDER_FIELD_KEY) {
                return Ok(());
            }
            let next = if meta.path.is_ident("default") {
                Role::Default(if meta.input.peek(Token![=]) {
                    Some(Box::new(meta.value()?.parse()?))
                } else {
                    None
                })
            } else if meta.path.is_ident(LOW_KEY) {
                Role::Low
            } else if meta.path.is_ident(HIGH_KEY) {
                Role::High
            } else {
                return Err(meta.error(QUERY_FIELD_KEYS));
            };
            if !matches!(role, Role::Stored) {
                return Err(meta.error(format!(
                    "the field `{ident}` is given two of `default`, `{LOW_KEY}`, and \
                     `{HIGH_KEY}`: a field takes one of them. Keep one"
                )));
            }
            role = next;
            Ok(())
        })?;
    }
    Ok(role)
}

/// `input` without `satisfies(..)` on the struct: the input of the older
/// half of `EncryptTarget`, on a struct that derives `QueryTarget` too.
pub(crate) fn without_satisfies(input: &DeriveInput) -> DeriveInput {
    let mut older = input.clone();
    older.attrs = without_keys(&input.attrs, &[SATISFIES_KEY]);
    older
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    /// The code of the derive for `input`, as text.
    fn expand(input: DeriveInput) -> String {
        query_target(&input)
            .unwrap_or_else(|error| panic!("the derive should accept the input: {error}"))
            .to_string()
    }

    /// The refusal of the derive for `input`, as text.
    fn refusal(input: DeriveInput) -> String {
        match query_target(&input) {
            Ok(_) => panic!("the derive should refuse the input"),
            Err(error) => error.to_string(),
        }
    }

    mod given_a_query_struct_of_one_term {
        use super::*;

        fn email_query() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            }
        }

        #[test]
        fn the_derive_writes_one_satisfies_impl() {
            let code = expand(email_query());

            assert_eq!(
                code.matches("Satisfies <").count(),
                1,
                "one pair should give one `Satisfies` impl"
            );
        }

        #[test]
        fn the_derive_writes_no_way_back() {
            let code = expand(email_query());

            assert!(
                !code.contains("IntoOutput"),
                "a query struct should have no way back"
            );
        }
    }

    mod given_the_plaintexts_of_the_query {
        use super::*;

        #[test]
        fn a_struct_with_no_plaintext_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(satisfies(op::Eq = Email))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("the query struct `EmailQuery` states no plaintext"),
                "the refusal should say that the struct states no plaintext: {refused}"
            );
            assert!(
                refused.contains("`#[stash(plaintext = String)]`"),
                "the refusal should say what to write: {refused}"
            );
        }

        #[test]
        fn a_plaintext_given_twice_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = String, plaintext = std::string::String)]
                #[stash(satisfies(op::Eq = Email))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("is given twice"),
                "the refusal should name the second plaintext: {refused}"
            );
        }

        #[test]
        fn each_operator_gets_one_declared_query_impl_for_each_plaintext() {
            let code = expand(parse_quote! {
                #[stash(plaintext = (String, String), plaintext = (String, i64))]
                #[stash(satisfies((op::Eq, op::Lt) = JsonSearch))]
                struct JsonLeafQuery {
                    leaf: JsonLeafTerm,
                }
            });

            assert_eq!(
                code.matches("DeclaredQuery <").count(),
                4,
                "two operators and two plaintexts should give four `DeclaredQuery` impls"
            );
            assert!(
                code.contains("DeclaredQuery < FIELD , op :: Lt , (String , i64) >"),
                "each impl should name its plaintext: {code}"
            );
        }

        #[test]
        fn each_field_is_checked_for_each_plaintext() {
            let code = expand(parse_quote! {
                #[stash(plaintext = (String, String), plaintext = (String, i64))]
                #[stash(satisfies(op::Eq = JsonSearch))]
                struct JsonLeafQuery {
                    leaf: JsonLeafTerm,
                }
            });

            assert!(
                code.contains("check_query_field :: < JsonLeafTerm , (String , String) >")
                    && code.contains("check_query_field :: < JsonLeafTerm , (String , i64) >"),
                "the field should be checked once for each plaintext: {code}"
            );
        }

        #[test]
        fn the_declaration_encrypts_the_plaintext() {
            let code = expand(parse_quote! {
                #[stash(plaintext = (u32, u32), satisfies(op::Between = IntegerOrd))]
                struct IntegerRange {
                    #[stash(low)]
                    lo: OreTerm<u32>,
                    #[stash(high)]
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                code.contains("Encrypts < (u32 , u32) >"),
                "the declaration should encrypt the pair that the call takes: {code}"
            );
        }
    }

    mod given_several_pairs {
        use super::*;

        #[test]
        fn each_operator_gets_one_declared_query_impl() {
            let code = expand(parse_quote! {
                #[stash(plaintext = u32, satisfies((op::Lt, op::Gt) = Age, op::Lt = Height))]
                struct OrdQuery {
                    i: Path,
                    ore: OreTerm<u32>,
                }
            });

            assert_eq!(
                code.matches("Satisfies <").count(),
                3,
                "three pairs should give three `Satisfies` impls"
            );
            assert_eq!(
                code.matches("DeclaredQuery <").count(),
                2,
                "two operators should give two `DeclaredQuery` impls"
            );
        }

        #[test]
        fn a_pair_listed_twice_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                #[stash(satisfies(op::Eq = Email))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("is listed twice"),
                "the refusal should say the pair is listed twice: {refused}"
            );
        }

        #[test]
        fn a_pair_of_no_operator_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(() = Email))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("`()` names no operator"),
                "the refusal should say `()` names no operator: {refused}"
            );
        }

        #[test]
        fn an_operator_written_two_ways_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                #[stash(satisfies(stack_encrypt::op::Eq = Age))]
                struct AnyEquality {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains(
                    "the operator `Eq` is written two ways: `op::Eq` and `stack_encrypt::op::Eq`"
                ),
                "the refusal should name both ways: {refused}"
            );
        }
    }

    mod given_a_range {
        use super::*;

        #[test]
        fn a_low_bound_with_no_high_bound_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    i: Path,
                    #[stash(low)]
                    lo: OreTerm<u32>,
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                refused.contains("Mark the field of the high bound"),
                "the refusal should say to mark the high bound: {refused}"
            );
        }

        #[test]
        fn a_high_bound_with_no_low_bound_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    i: Path,
                    lo: OreTerm<u32>,
                    #[stash(high)]
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                refused.contains("Mark the field of the low bound"),
                "the refusal should say to mark the low bound: {refused}"
            );
        }

        #[test]
        fn two_low_bounds_are_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    #[stash(low)]
                    lo: OreTerm<u32>,
                    #[stash(low)]
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                refused.contains("`low` is given on two fields"),
                "the refusal should say `low` is given on two fields: {refused}"
            );
        }

        #[test]
        fn two_high_bounds_are_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    #[stash(high)]
                    lo: OreTerm<u32>,
                    #[stash(high)]
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                refused.contains("`high` is given on two fields"),
                "the refusal should say `high` is given on two fields: {refused}"
            );
        }

        #[test]
        fn a_field_of_two_roles_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    #[stash(low, high)]
                    lo: OreTerm<u32>,
                    hi: OreTerm<u32>,
                }
            });

            assert!(
                refused.contains("the field `lo` is given two of `default`, `low`, and `high`"),
                "the refusal should say the field has two roles: {refused}"
            );
        }

        #[test]
        fn a_type_alias_beside_the_type_it_names_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    #[stash(low)]
                    lo: OreTerm<u32>,
                    #[stash(high)]
                    hi: Ore,
                }
            });

            assert!(
                refused.contains("a type alias is not the type that it names"),
                "the refusal should say a type alias is not the type: {refused}"
            );
        }

        #[test]
        fn bounds_of_two_types_are_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    i: Path,
                    #[stash(low)]
                    lo: OreTerm<u32>,
                    #[stash(high)]
                    hi: OreTerm<u64>,
                }
            });

            assert!(
                refused.contains("the bounds `lo` and `hi` of a range have one type"),
                "the refusal should say the bounds have one type: {refused}"
            );
        }

        #[test]
        fn bounds_of_one_type_written_two_ways_are_taken() {
            let code = expand(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Between = Age))]
                struct AgeRange {
                    i: Path,
                    #[stash(low)]
                    lo: OreTerm<core::primitive::u32>,
                    #[stash(high)]
                    hi: stack_encrypt::index::OreTerm<u32>,
                }
            });

            assert!(
                code.contains("Satisfies < op :: Between , AgeRange > for Age"),
                "the derive should take the bounds: {code}"
            );
        }
    }

    mod given_a_struct_with_no_pair {
        use super::*;

        #[test]
        fn the_derive_refuses_it() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = String)]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("names no stored type"),
                "the refusal should say the struct names no stored type: {refused}"
            );
        }
    }

    mod given_a_struct_that_derives_encrypt_target_too {
        use super::*;

        /// A query type of EQL: its older half reads `plaintext` and
        /// `context_field`.
        fn text_eq_query() -> DeriveInput {
            parse_quote! {
                #[stash(plaintext = String)]
                #[stash(satisfies(op::Eq = TextEq))]
                struct TextEqQuery {
                    #[stash(default)]
                    v: SchemaVersion,
                    #[stash(context_field)]
                    i: Identifier,
                    hm: Hmac256,
                }
            }
        }

        #[test]
        fn the_query_struct_reads_the_plaintext_of_the_older_half() {
            let code = expand(text_eq_query());

            assert!(
                code.contains("Satisfies < op :: Eq , TextEqQuery > for TextEq"),
                "the struct should be the query struct of `TextEq`: {code}"
            );
            assert!(
                code.contains("DeclaredQuery < FIELD , op :: Eq , String >"),
                "the one `plaintext` should be the plaintext of the query: {code}"
            );
        }

        #[test]
        fn the_older_half_is_given_the_struct_without_satisfies() {
            let older = without_satisfies(&text_eq_query());
            let attrs = older
                .attrs
                .iter()
                .map(|attr| attr.to_token_stream().to_string())
                .collect::<Vec<_>>();

            assert_eq!(
                attrs,
                ["# [stash (plaintext = String)]"],
                "the older half should see `plaintext` alone"
            );
        }
    }

    mod given_a_label {
        use super::*;

        #[test]
        fn a_partition_on_the_struct_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email), partition(label, TenantId<u64>))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("a query struct stores no label"),
                "the refusal should say a query struct stores no label: {refused}"
            );
        }

        #[test]
        fn a_bind_on_the_struct_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email), bind(user, UniqueId<u64>))]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("a query struct stores no label"),
                "the refusal should say a query struct stores no label: {refused}"
            );
        }
    }

    mod given_a_struct_that_the_derive_does_not_take {
        use super::*;

        #[test]
        fn a_struct_with_generic_parameters_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                struct EmailQuery<T> {
                    i: Path,
                    hm: T,
                }
            });

            assert!(
                refused.contains("the query struct `EmailQuery` has generic parameters"),
                "the refusal should name the generic parameters: {refused}"
            );
        }

        #[test]
        fn an_enum_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                enum EmailQuery {
                    Term(EqualityTerm),
                }
            });

            assert!(
                refused.contains("a query struct is a struct with named fields"),
                "the refusal should say a query struct is a struct: {refused}"
            );
        }

        #[test]
        fn a_union_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                union EmailQuery {
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("a query struct is a struct with named fields"),
                "the refusal should say a query struct is a struct: {refused}"
            );
        }

        #[test]
        fn a_struct_with_unnamed_fields_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                struct EmailQuery(Path, EqualityTerm);
            });

            assert!(
                refused.contains("the query struct `EmailQuery` has fields with no names"),
                "the refusal should say the fields have no names: {refused}"
            );
        }

        #[test]
        fn a_crate_given_twice_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email), crate = "stack_encrypt")]
                #[stash(crate = "stack_encrypt")]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("`crate` is given twice"),
                "the refusal should say `crate` is given twice: {refused}"
            );
        }

        #[test]
        fn an_unknown_key_on_the_struct_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email), error = TranscodeError)]
                struct EmailQuery {
                    i: Path,
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("unsupported attribute for a query struct"),
                "the refusal should name the keys of a query struct: {refused}"
            );
        }

        #[test]
        fn an_unknown_key_on_a_field_is_refused() {
            let refused = refusal(parse_quote! {
                #[stash(plaintext = u32, satisfies(op::Eq = Email))]
                struct EmailQuery {
                    i: Path,
                    #[stash(ciphertext)]
                    hm: EqualityTerm,
                }
            });

            assert!(
                refused.contains("unsupported attribute on a field of a query struct"),
                "the refusal should name the keys of a field: {refused}"
            );
        }
    }
}
