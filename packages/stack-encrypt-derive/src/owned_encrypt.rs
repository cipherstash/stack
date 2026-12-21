//! Emit an owned `EncryptTarget` declaration.
//!
//! The derive composes the declarations of the fields:
//!
//! - A `struct = ..` record takes each field out of the plaintext and runs the
//!   field's own target under the field's context. The borrowed form uses
//!   `project`. The owned form uses a chain of `split` calls.
//! - A `plaintext = T` record runs every field's target over the whole value,
//!   under the one context the caller supplies.
//!
//! The field target's `ContextInput` decides which context the field can be
//! given. So a target that cannot take the record's context is a compile error
//! at that field.
use crate::shape::{
    decryptable_impl, struct_literal_path, trait_impl, ByField, Field, Kind, OwnContext, Record,
};
use proc_macro2::{Span, TokenStream};
use quote::{quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{parse_quote, DeriveInput, Ident, Result, Type, WherePredicate};

pub(crate) fn derive(input: DeriveInput) -> Result<TokenStream> {
    let record = Record::parse(&input)?;
    let derived = record.derived();
    let decryptable = decryptable_impl(&input, &record, &derived);
    let emitted = if record.by_field {
        struct_derive(&input, &record)
    } else {
        value_derive(&input, &record, &derived)
    };
    let contexts = contexts_fn(&input, &record);
    let field_references = field_references(&input, &record);
    let json = json_options_fns(&input, &record);
    let paths = json_path_accessors(&input, &record)?;
    Ok(quote!(#emitted #decryptable #contexts #field_references #json #paths))
}

/// The name of the function that builds the JSON options a field's
/// `#[stash(json(..))]` names, which the field's encryption and its field reference
/// both call.
fn json_options_name(field: &Field) -> Ident {
    Ident::new(
        &format!("__stash_json_options_{}", field.local),
        field.local.span(),
    )
}

/// One function per `#[stash(json(..))]` field, building the options it
/// names: the paths it orders, and whether the root is sealed. A path the
/// engine refuses is an error the field's encryption and its queries meet
/// before any key is requested.
fn json_options_fns(input: &DeriveInput, record: &Record) -> TokenStream {
    let krate = &record.krate;
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let paths_var = &record.written.json_paths;
    let options = &record.written.json_options;
    let fns: Vec<TokenStream> = record
        .fields
        .iter()
        .filter_map(|field| {
            let Kind::Derived {
                by_field: Some(ByField { json: Some(json), .. }),
            } = &field.kind
            else {
                return None;
            };
            let fn_name = json_options_name(field);
            let paths: Vec<_> = json.ordered.iter().map(|ordered| &ordered.text).collect();
            let count = paths.len();
            let sealed_root = json.sealed_root.as_ref().map(|sealed| {
                quote!(#options.sealed_root = #sealed;)
            });
            Some(quote_spanned! {json.span=>
                #[doc(hidden)]
                #[allow(dead_code)]
                fn #fn_name() -> ::core::result::Result<#krate::__private::JsonOptions, #krate::__private::TermError> {
                    let #paths_var: [&'static str; #count] = [#(#paths),*];
                    #[allow(unused_mut)]
                    let mut #options = #krate::__private::JsonOptions::new().ordering(#paths_var)?;
                    #sealed_root
                    ::core::result::Result::Ok(#options)
                }
            })
        })
        .collect();
    if fns.is_empty() {
        return TokenStream::new();
    }
    quote! {
        #[automatically_derived]
        impl #impl_generics #name #ty_generics #where_clause {
            #(#fns)*
        }
    }
}

/// The typed accessors of each document field whose `#[stash(json(..))]`
/// declares ordered paths ([`crate::json_paths`]).
fn json_path_accessors(input: &DeriveInput, record: &Record) -> Result<TokenStream> {
    if !record.by_field {
        return Ok(TokenStream::new());
    }
    let mut items = TokenStream::new();
    for field in &record.fields {
        let Kind::Derived {
            by_field: Some(ByField {
                json: Some(json), ..
            }),
        } = &field.kind
        else {
            continue;
        };
        let syn::Member::Named(ident) = &field.member else {
            continue;
        };
        items.extend(crate::json_paths::accessors(
            &record.krate,
            &record.written.accessors,
            &input.vis,
            &input.ident,
            ident,
            json,
        )?);
    }
    Ok(items)
}

/// The field references of a `struct = ..` record: one associated constant
/// per derived field, named after the field in upper case
/// (`EncryptedUser::EMAIL`), carrying the field's name, the record's scope,
/// the field's identity, the record's `contexts`, the record itself
/// (`Root<Self>`, which `FieldReference::field` checks a nested record's field reference
/// against), the type of the scope the caller supplies (`Scope<u64>` for
/// `scope(tenant: u64)` or a stored `scope(field = ..)` of that type;
/// `NoScope` for none), and the type a query takes (`Takes<String>` for
/// `#[stash(query = String)]`; `TakesAny` without it). A tuple field has no
/// name, so it has no field reference.
fn field_references(input: &DeriveInput, record: &Record) -> TokenStream {
    if !record.by_field {
        return TokenStream::new();
    }
    let krate = &record.krate;
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let scope_ty = match (&record.parts.caller_scope, &record.parts.stored_scope) {
        (Some((_, ty)), _) => quote!(#krate::__private::Scope<#ty>),
        (None, Some(stored)) => {
            let ty = &stored.ty;
            quote!(#krate::__private::Scope<#ty>)
        }
        (None, None) => quote!(#krate::__private::NoScope),
    };
    let consts = record.fields.iter().filter_map(|field| {
        let Kind::Derived {
            by_field: Some(ByField { context, query, json, .. }),
        } = &field.kind
        else {
            return None;
        };
        let json_options = json.as_ref().map(|_| {
            let fn_name = json_options_name(field);
            quote!(.with_json_options(Self::#fn_name))
        });
        let syn::Member::Named(ident) = &field.member else {
            return None;
        };
        let query_ty = match query {
            Some(query) => quote!(#krate::__private::Takes<#query>),
            None => quote!(#krate::__private::TakesAny),
        };
        // A field that declares paths, ordered or not, has a type of its
        // own for them, through which it has `at()` and `elements()`.
        let paths_ty = json
            .as_ref()
            .filter(|json| !json.ordered.is_empty() || !json.paths.is_empty())
            .map(|_| {
                let paths = crate::json_paths::paths_type(name, ident);
                quote!(, #paths)
            });
        // The field reference's name is the field's as `contexts()` and the label
        // spell it, `r#` included; the constant's name cannot carry it.
        let field_name = ident.to_string();
        let plain = field_name.strip_prefix("r#").unwrap_or(&field_name);
        let const_name = Ident::new(&plain.to_uppercase(), ident.span());
        let ty = &field.ty;
        let OwnContext { prefix, field: identity } = context;
        let doc = format!(
            "The reference to the field `{field_name}`: what a typed query of it starts from. Emitted by `#[derive(EncryptTarget)]`; see [`FieldReference`]({}::FieldReference).",
            quote!(#krate)
        );
        // A public record may hold a private field type (a nested record);
        // the constant names that type, which `private_interfaces` would
        // warn about in the user's crate.
        Some(quote_spanned! {ty.span()=>
            #[doc = #doc]
            #[allow(dead_code, private_interfaces)]
            pub const #const_name: #krate::__private::FieldReference<#krate::__private::Root<Self>, #ty, #scope_ty, #query_ty #paths_ty> =
                #krate::__private::FieldReference::new(#field_name, #prefix, #identity, Self::contexts)#json_options;
        })
    });
    quote! {
        #[automatically_derived]
        impl #impl_generics #name #ty_generics #where_clause {
            #(#consts)*
        }
    }
}

/// The caller's input on the encrypt side. A record whose fields have their
/// own contexts takes an extension. A record that stores its context takes a
/// `StoredContext<T>`: the caller passes the `NonEmpty<T>` it stores. Any
/// other record requires the caller context, or the type `context_type`
/// names.
pub(crate) fn encrypt_input(record: &Record) -> Type {
    let krate = &record.krate;
    if record.parts.caller_any() {
        let parts = record.parts_type(false);
        return parse_quote!(#krate::__private::RequiredContext<#parts>);
    }
    if let Some(field) = record.context_field() {
        let ty = &field.ty;
        parse_quote!(#krate::__private::StoredContext<#ty>)
    } else if record.by_field {
        parse_quote!(#krate::__private::DeclaredScopes)
    } else {
        let caller = caller_context(record);
        parse_quote!(#krate::__private::RequiredContext<#caller>)
    }
}

/// The context that every field of a `plaintext` record runs under. This is
/// the context the record is given, or the `CallerContext` built from the
/// stored context.
pub(crate) fn threaded_input(record: &Record) -> Type {
    let krate = &record.krate;
    let caller = caller_context(record);
    parse_quote!(#krate::__private::RequiredContext<#caller>)
}

/// The context type that the fields of a `plaintext` record take. This is the
/// type `context_type` names, or `CallerContext`.
fn caller_context(record: &Record) -> Type {
    let krate = &record.krate;
    record
        .context_type
        .clone()
        .unwrap_or_else(|| parse_quote!(#krate::__private::CallerContext))
}

/// A where-predicate with the span of the field it is about. So an error about
/// what the field's type refuses is reported at that field.
pub(crate) fn spanned_predicate(span: Span, tokens: TokenStream) -> WherePredicate {
    let tokens = quote_spanned!(span=> #tokens);
    syn::parse2(tokens).unwrap_or_else(|error| {
        unreachable!("a predicate the derive wrote does not parse: {error}")
    })
}

/// The fields the encryption produces, in declaration order: the derived
/// fields and the passthrough fields. Each field gets a local variable for its
/// output.
fn participating(record: &Record) -> Vec<&Field> {
    record
        .fields
        .iter()
        .filter(|field| field.is_derived() || field.is_passthrough())
        .collect()
}

/// The name of a field as `contexts()` shows it: the identifier, or the
/// index of a tuple field.
fn field_name(field: &Field) -> String {
    match &field.member {
        syn::Member::Named(ident) => ident.to_string(),
        syn::Member::Unnamed(index) => index.index.to_string(),
    }
}

/// The inherent `contexts()` of a record: the contexts of its
/// `EncryptTarget<S>` declaration, for the first plaintext type the record
/// names, or for a generic plaintext when it names none.
fn contexts_fn(input: &DeriveInput, record: &Record) -> TokenStream {
    let krate = &record.krate;
    let name = &input.ident;
    let s = &record.written.source;
    let (sources, generic) = record.sources(parse_quote!(#s));
    let source = &sources[0];
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let doc = format!(
        "The contexts this record's fields are sealed and indexed under, with a placeholder for each part the caller supplies. No key is requested. Emitted by `#[derive(EncryptTarget)]`, so a record cannot define another method named `contexts`; see [`Contexts`]({}::Contexts).",
        quote!(#krate)
    );
    // A record that names no plaintext is generic over it. Then the
    // plaintext is a parameter of `contexts` itself, with the bounds the
    // declaration needs.
    let (params, bounds) = if generic {
        (
            quote!(<#s: #krate::__private::Zeroize>),
            quote! {
                where
                    Self: #krate::__private::EncryptTarget<#s>,
                    <Self as #krate::__private::EncryptTarget<#s>>::ContextInput: #krate::__private::SuppliedContext,
            },
        )
    } else {
        (quote!(), quote!())
    };
    quote! {
        #[automatically_derived]
        impl #impl_generics #name #ty_generics #where_clause {
            #[doc = #doc]
            pub fn contexts #params () -> #krate::__private::Contexts #bounds {
                <Self as #krate::__private::EncryptTarget<#source>>::encryption::<'_, ()>().contexts()
            }
        }
    }
}

/// The root of a `struct = ..` record's description: the conversion from the
/// record's context input to the declared context its fields run under.
///
/// A record with no parts converts with `accepting`. A record with a part
/// stored in the row reads it from the plaintext with `parts_from`, then
/// the caller's parts follow. A record with caller parts names them, so
/// `contexts()` shows `{tenant: u64}` rather than `{scope: u64}`.
fn root_context(record: &Record, source: &Type) -> TokenStream {
    let krate = &record.krate;
    let parts = &record.parts;
    let source_arg = &record.written.source_value;
    let mut root = if parts.stored_any() {
        let mut stored = quote!(#krate::__private::StoredParts::none());
        let mut scope_name = quote!(::core::option::Option::None);
        let mut bind_name = quote!(::core::option::Option::None);
        if let Some(part) = &parts.stored_scope {
            let (from, ty, name) = (&part.from, &part.ty, &part.name);
            stored = quote!(#stored.scope(::core::clone::Clone::clone(&#source_arg.#from)));
            scope_name = quote!(::core::option::Option::Some((#name, #krate::__private::type_name::<#ty>())));
        }
        if let Some(part) = &parts.stored_bind {
            let (from, ty, name) = (&part.from, &part.ty, &part.name);
            stored = quote!(#stored.bind(::core::clone::Clone::clone(&#source_arg.#from)));
            bind_name = quote!(::core::option::Option::Some((#name, #krate::__private::type_name::<#ty>())));
        }
        quote!(.parts_from::<Self::ContextInput>(|#source_arg: &#source| #stored, #scope_name, #bind_name))
    } else {
        quote!(.accepting::<Self::ContextInput>())
    };
    if parts.caller_any() {
        let scope = match &parts.caller_scope {
            Some((name, _)) => {
                let name = name.to_string();
                quote!(::core::option::Option::Some(#name))
            }
            None => quote!(::core::option::Option::None),
        };
        let bind = match &parts.caller_bind {
            Some((name, _)) => {
                let name = name.to_string();
                quote!(::core::option::Option::Some(#name))
            }
            None => quote!(::core::option::Option::None),
        };
        root = quote!(#root.caller_names(#scope, #bind));
    }
    root
}

/// `a.zip(b).zip(c)` over the local variables, and the pattern that binds each
/// one back.
fn zip_chain(locals: &[&Ident]) -> (TokenStream, TokenStream) {
    let mut chain = TokenStream::new();
    let mut pattern = TokenStream::new();
    for (index, local) in locals.iter().enumerate() {
        if index == 0 {
            chain = quote!(#local);
            pattern = quote!(#local);
        } else {
            chain = quote!(#chain.zip(#local));
            pattern = quote!((#pattern, #local));
        }
    }
    (chain, pattern)
}

/// The struct literal that fills every field. A participating field takes its
/// local variable, and a `default` field takes its default.
fn literal(record: &Record, stored: Option<TokenStream>) -> TokenStream {
    let assignments = record.fields.iter().map(|field| {
        let member = &field.member;
        let local = &field.local;
        let value = match &field.kind {
            Kind::Derived { .. } | Kind::Passthrough { .. } => quote!(#local),
            Kind::Default(Some(expr)) => quote!(#expr),
            Kind::Default(None) => quote!(::core::default::Default::default()),
            Kind::Context => stored
                .clone()
                .unwrap_or_else(|| unreachable!("a context field has a stored value")),
        };
        quote!(#member: #value)
    });
    quote!(Self { #(#assignments),* })
}

/// `#[stash(struct = User, scope = "users")]`. Each field is taken out of
/// the plaintext and run by its own target, under the field's context. A
/// passthrough field is passed through.
///
/// - The borrowed form projects each field.
/// - The owned form divides the struct between the fields with `split`. A
///   passthrough field is moved. Each sealed field is guarded by its own
///   target.
fn struct_derive(input: &DeriveInput, record: &Record) -> TokenStream {
    let krate = &record.krate;
    let written = &record.written;
    let k = &written.key_source;
    let source_arg = &written.source_value;
    let parts_arg = &written.parts;
    let source = &record.plaintexts[0];
    let struct_input = encrypt_input(record);
    let fields = participating(record);
    let locals: Vec<&Ident> = fields.iter().map(|field| &field.local).collect();

    // The borrowed form: `project` a reference to the field.
    let borrowed: Vec<TokenStream> = fields
        .iter()
        .map(|field| {
            let ty = &field.ty;
            let local = &field.local;
            match &field.kind {
                Kind::Derived {
                    by_field: Some(ByField { from, context, query, json }),
                } => {
                    let own = own_expr(krate, context);
                    let name = field_name(field);
                    // `query = T` is checked against the plaintext field:
                    // it is `T`, or `Option<T>`. The closure is never run.
                    let check = query.as_ref().map(|query| {
                        let v = &written.query;
                        let f = &written.query_field;
                        // A compile error points at `query = ..` through
                        // the span of the function's name.
                        let mut check = written.query_check.clone();
                        check.set_span(query.span());
                        quote_spanned! {query.span()=>
                            let _ = |#source_arg: &#source| {
                                fn #check<#v, #f: #krate::__private::QueryField<#v> + ?Sized>(_: &#f) {}
                                #check::<#query, _>(&#source_arg.#from);
                            };
                        }
                    });
                    // A `json(..)` field is sealed under the options it
                    // names, through the field type's `JsonTarget`.
                    let description = match json {
                        Some(_) => {
                            let fn_name = json_options_name(field);
                            quote_spanned!(ty.span()=> #krate::__private::seal_field::<#ty, _, #k>(Self::#fn_name()))
                        }
                        None => quote_spanned!(ty.span()=> <#ty as #krate::__private::EncryptTarget<_>>::encryption::<#k>()),
                    };
                    quote_spanned! {ty.span()=>
                        #check
                        let #local = #description
                            .under_field(#own)
                            .project(|#source_arg: &#source| &#source_arg.#from)
                            .named(#name);
                    }
                }
                Kind::Passthrough { from } => quote_spanned! {ty.span()=>
                    let #local = #krate::__private::passthrough::<_, #k, #krate::__private::Borrowed, #krate::__private::DeclaredContext>()
                        .project(|#source_arg: &#source| &#source_arg.#from);
                },
                _ => unreachable!("only derived and passthrough fields participate"),
            }
        })
        .collect();
    let (zipped, zip_pattern) = zip_chain(&locals);
    let value = literal(record, None);
    let root = root_context(record, source);
    let borrowed_body = quote! {
        #(#borrowed)*
        #zipped.map(move |#zip_pattern| #value)#root
    };

    // The owned form: each field's own owned description, with the struct
    // divided between them from right to left.
    let owned: Vec<TokenStream> = fields
        .iter()
        .map(|field| {
            let ty = &field.ty;
            let local = &field.local;
            match &field.kind {
                Kind::Derived {
                    by_field: Some(ByField { context, json, .. }),
                } => {
                    let own = own_expr(krate, context);
                    let name = field_name(field);
                    let description = match json {
                        Some(_) => {
                            let fn_name = json_options_name(field);
                            quote_spanned!(ty.span()=> #krate::__private::seal_field_owned::<#ty, _, #k>(Self::#fn_name()))
                        }
                        None => quote_spanned!(ty.span()=> <#ty as #krate::__private::EncryptTarget<_>>::owned_encryption::<#k>()),
                    };
                    // `under_field` wipes the field's plaintext when the
                    // context is refused before the field's target runs.
                    quote_spanned! {ty.span()=>
                        let #local = #description
                            .under_field(#own)
                            .named(#name);
                    }
                }
                Kind::Passthrough { .. } => quote_spanned! {ty.span()=>
                    let #local = #krate::__private::passthrough::<_, #k, #krate::__private::Owned, #krate::__private::DeclaredContext>();
                },
                _ => unreachable!("only derived and passthrough fields participate"),
            }
        })
        .collect();
    // Destructure the plaintext into one local variable for each participating
    // field. The pattern has no `..`, so it must name every field.
    //
    // The owned form does not guard the whole value. So a plaintext field that the
    // record neither seals nor moves would be dropped without being wiped.
    // Such a field is a compile error at the `struct = ..` path ("pattern does
    // not mention field"). The decrypt side already refuses a plaintext that
    // it cannot rebuild.
    let bindings = fields.iter().map(|field| {
        let from = field.from().unwrap_or_else(|| unreachable!("a `from`"));
        let local = &field.local;
        quote!(#from: #local)
    });
    let nested = nested_tuple(&locals);
    // A pattern writes generic arguments with a turbofish, as a struct
    // literal does: `Pt::<u64> { .. }`, not `Pt<u64> { .. }`.
    let literal_path = match struct_literal_path(source) {
        Ok(path) => path,
        Err(error) => return error.to_compile_error(),
    };
    let pattern = quote_spanned!(source.span()=> #literal_path { #(#bindings),* });
    let divide = quote!(|#source_arg: #source| {
        let #pattern = #source_arg;
        #nested
    });
    let split = match locals.as_slice() {
        [single] => quote!(#single.project_owned(#divide)),
        [first, rest @ ..] => {
            // Build `rest` as one description over the nested tuple of its
            // parts, divided by identity. Then divide the struct into `first`
            // and that tuple. Each `split` is given the function that wipes
            // the parts still waiting for their descriptions, in case an
            // earlier field's description panics.
            let mut tail = {
                let last = rest[rest.len() - 1];
                quote!(#last)
            };
            for index in (1..locals.len() - 1).rev() {
                let local = locals[index];
                let wipe = wipe_waiting(krate, parts_arg, &fields[index + 1..]);
                tail = quote!(#local.split(#tail, |#parts_arg| #parts_arg, #wipe));
            }
            let wipe = wipe_waiting(krate, parts_arg, &fields[1..]);
            quote!(#first.split(#tail, #divide, #wipe))
        }
        [] => unreachable!("a record has a derived field"),
    };
    let owned_body = quote! {
        #(#owned)*
        #split.map(move |#nested| #value)#root
    };

    let lifetime = &written.source_lifetime;
    let mut generics = input.generics.clone();
    generics
        .make_where_clause()
        .predicates
        .push(parse_quote!(Self: 'static));
    trait_impl(
        input,
        &generics,
        quote!(#krate::__private::EncryptTarget<#source>),
        quote! {
            type ContextInput = #struct_input;
            fn encryption<#lifetime, #k: 'static>() -> #krate::__private::Encryption<#lifetime, #source, Self, #k, Self::ContextInput> where #source: #lifetime {
                #borrowed_body
            }
            fn owned_encryption<#lifetime, #k: 'static>() -> #krate::__private::Encryption<#lifetime, #source, Self, #k, Self::ContextInput, #krate::__private::Owned> where #source: #lifetime {
                #owned_body
            }
        },
    )
}

/// The `wipe` function that a `split` is given for the parts still waiting.
/// Those parts are the nested tuple `waiting`. The function wipes every sealed
/// field in the tuple, and leaves every passthrough field as it is.
///
/// The plaintext of a sealed field already implements `Zeroize`, as the source
/// of every `EncryptTarget` does, so this adds no bound. A passthrough field
/// is stored in the clear, so it needs no bound.
fn wipe_waiting(krate: &syn::Path, parts_arg: &Ident, waiting: &[&Field]) -> TokenStream {
    let mut wipes = Vec::new();
    let mut base = quote!((*#parts_arg));
    for (index, field) in waiting.iter().enumerate() {
        let last = index == waiting.len() - 1;
        let place = if last {
            base.clone()
        } else {
            let first = syn::Index::from(0);
            quote!(#base.#first)
        };
        if field.is_derived() {
            wipes.push(quote!(#krate::__private::Zeroize::zeroize(&mut #place);));
        }
        if !last {
            let rest = syn::Index::from(1);
            base = quote!(#base.#rest);
        }
    }
    if wipes.is_empty() {
        quote!(|_| {})
    } else {
        quote!(|#parts_arg| { #(#wipes)* })
    }
}

/// The nested tuple `(a, (b, (c, d)))` of the local variables. This is how
/// `split` divides a struct, one part at each step.
fn nested_tuple(locals: &[&Ident]) -> TokenStream {
    match locals {
        [] => quote!(()),
        [single] => quote!(#single),
        [first, rest @ ..] => {
            let rest = nested_tuple(rest);
            quote!((#first, #rest))
        }
    }
}

fn own_expr(krate: &syn::Path, context: &OwnContext) -> TokenStream {
    let OwnContext { prefix, field } = context;
    quote!(#krate::__private::nonempty!(#prefix).with(#field))
}

/// `#[stash(plaintext = T)]`, or no record attribute. Every field's target
/// runs over the whole value, under the one required context, and the results
/// are zipped. A record with a `context_field` stores its context
/// (`Encryption::storing`): the `NonEmpty<T>` the caller passes, or the
/// field's own context when the record is a field of a `struct = ..` record.
///
/// A record with exactly one field derived from the plaintext also has an
/// owned form ([`owned_form`]). Its value goes to that one field, so it can
/// be moved into the field's own owned form. A record with two or more such
/// fields keeps the default owned form: the value is guarded, and each field
/// reads it through the borrowed form.
fn value_derive(input: &DeriveInput, record: &Record, fields: &[&Field]) -> TokenStream {
    let krate = &record.krate;
    let input_type = encrypt_input(record);
    let threaded = threaded_input(record);
    let stored = record.context_field().map(|field| field.ty.clone());
    let written = &record.written;
    let s = &written.source;
    let k = &written.key_source;
    let collected = &written.indexes;
    let stored_arg = &written.stored;
    let described = &written.described;
    let error = &written.index_error;
    let (sources, generic) = record.sources(parse_quote!(#s));
    let lifetime = &written.source_lifetime;
    let locals: Vec<&Ident> = fields.iter().map(|field| &field.local).collect();
    let (zipped, zip_pattern) = zip_chain(&locals);
    let mut impls = Vec::new();
    for source in sources {
        let mut generics = input.generics.clone();
        if generic {
            generics
                .params
                .push(parse_quote!(#s: #krate::__private::Zeroize));
        }
        let predicates = &mut generics.make_where_clause().predicates;
        predicates.push(parse_quote!(Self: 'static));
        // Check each field, with the error at the field: a target that does
        // not accept the record's context is refused there. A generic impl
        // states the same check for each field in its where clause, and the
        // body is checked against it. A concrete impl lets the body report the
        // error at the field alone. That matters because a failure in a where
        // clause is reported at the derive.
        let descriptions: Vec<TokenStream> = fields
            .iter()
            .map(|field| {
                let ty = &field.ty;
                let local = &field.local;
                if generic {
                    predicates.push(spanned_predicate(
                        ty.span(),
                        quote!(#ty: #krate::__private::EncryptTarget<#source>),
                    ));
                    predicates.push(spanned_predicate(
                        ty.span(),
                        quote!(#threaded: ::core::convert::Into<<#ty as #krate::__private::EncryptTarget<#source>>::ContextInput>),
                    ));
                }
                let name = field_name(field);
                quote_spanned! {ty.span()=>
                    let #local = <#ty as #krate::__private::EncryptTarget<#source>>::encryption::<#k>()
                        .accepting::<#threaded>()
                        .named(#name);
                }
            })
            .collect();
        let indexes = fields.iter().map(|field| {
            let ty = &field.ty;
            quote_spanned!(ty.span()=> #collected.extend(<#ty as #krate::__private::EncryptTarget<#source>>::indexes());)
        });
        let body = match &stored {
            None => {
                let value = literal(record, None);
                quote!(#zipped.map(move |#zip_pattern| #value).accepting::<Self::ContextInput>())
            }
            Some(stored) => {
                let value = literal(record, Some(quote!(#stored_arg)));
                quote! {
                    #zipped.storing(move |#zip_pattern, #stored_arg: #stored| #value)
                }
            }
        };
        let owned = owned_form(record, fields, &source, &threaded, &body);
        impls.push(trait_impl(
            input,
            &generics,
            quote!(#krate::__private::EncryptTarget<#source>),
            quote! {
                type ContextInput = #input_type;
                fn encryption<#lifetime, #k: 'static>() -> #krate::__private::Encryption<#lifetime, #source, Self, #k, Self::ContextInput> where #source: #lifetime {
                    #(#descriptions)*
                    let #described = #body;
                    // The derive sees the fields' types, not the indexes
                    // they declare. Two fields that declare one index, or
                    // two indexes that answer one operator, are refused
                    // here, before any key is requested. The refusal keeps
                    // the fields' contexts, so `contexts()` still shows
                    // them.
                    if let ::core::result::Result::Err(#error) = #krate::__private::check_indexes(
                        &<Self as #krate::__private::EncryptTarget<#source>>::indexes(),
                    ) {
                        return #described.refused(#error);
                    }
                    #described
                }
                #owned
                fn indexes() -> ::std::vec::Vec<#krate::__private::IndexSpec> {
                    let mut #collected = ::std::vec::Vec::new();
                    #(#indexes)*
                    #collected
                }
            },
        ));
    }
    quote!(#(#impls)*)
}

/// The owned form of a `plaintext = T` record with exactly one field derived
/// from the plaintext, or nothing for any other record.
///
/// The whole value goes to the one field, so nothing needs to share it. The
/// value is moved into the field's own owned form. A field type that only
/// reads its plaintext in place keeps the default owned form, which guards
/// the value and wipes it. A field type that seals the value, such as a
/// ciphertext, moves it into the seal, with no copy.
///
/// `body` is the borrowed form's root, after the fields' descriptions: a
/// `map` and `accepting`, which take any source mode, or `storing`, whose
/// owned form wipes the value when the context cannot be stored. A refusal
/// of the record's indexes wipes the value too (`refused_wiping`).
fn owned_form(
    record: &Record,
    fields: &[&Field],
    source: &Type,
    threaded: &Type,
    body: &TokenStream,
) -> TokenStream {
    let [field] = fields else {
        return TokenStream::new();
    };
    let krate = &record.krate;
    let k = &record.written.key_source;
    let lifetime = &record.written.source_lifetime;
    let described = &record.written.described;
    let error = &record.written.index_error;
    let ty = &field.ty;
    let local = &field.local;
    let name = field_name(field);
    quote! {
        fn owned_encryption<#lifetime, #k: 'static>() -> #krate::__private::Encryption<#lifetime, #source, Self, #k, Self::ContextInput, #krate::__private::Owned> where #source: #lifetime {
            let #local = <#ty as #krate::__private::EncryptTarget<#source>>::owned_encryption::<#k>()
                .accepting::<#threaded>()
                .named(#name);
            let #described = #body;
            if let ::core::result::Result::Err(#error) = #krate::__private::check_indexes(
                &<Self as #krate::__private::EncryptTarget<#source>>::indexes(),
            ) {
                return #described.refused_wiping(#error);
            }
            #described
        }
    }
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    /// The text of the expansion of `input`.
    fn expand(input: DeriveInput) -> String {
        derive(input)
            .unwrap_or_else(|error| panic!("the derive should take the input: {error}"))
            .to_string()
    }

    #[test]
    fn each_name_that_a_struct_encryption_writes_has_a_name_the_input_does_not_use() {
        let text = expand(parse_quote! {
            #[stash(struct = User, scope = "user")]
            struct Row<
                '__source: 'static,
                const __K: usize,
                const __V: usize,
                const __F: usize,
                const __query_field: usize,
                const __source: usize,
                const __parts: usize,
                const __field_0: usize,
            > {
                age: Age,
                #[stash(query = String)]
                email: Email,
            }
        });

        for fragment in [
            "fn encryption < '__source1 , __K1 : 'static >",
            "| __source1 : & User |",
            "| __parts1 |",
            "__field1_0",
            "fn __query_field1 < __V1 , __F1 :",
            "__query_field1 :: < String , _ >",
        ] {
            assert!(
                text.contains(fragment),
                "the expansion should write `{fragment}`: {text}"
            );
        }
        for fragment in [
            "__K : 'static",
            "| __source :",
            "| __parts |",
            "__field_0 .",
        ] {
            assert!(
                !text.contains(fragment),
                "the expansion should not write `{fragment}`: {text}"
            );
        }
    }

    #[test]
    fn each_name_that_a_plaintext_encryption_writes_has_a_name_the_input_does_not_use() {
        let text = expand(parse_quote! {
            struct Stored<
                const __S: usize,
                const __stored: usize,
                const __described: usize,
                const __error: usize,
                const __indexes: usize,
            > {
                #[stash(context_field)]
                scope: Label,
                c: Ciphertext,
            }
        });

        for fragment in [
            "__S1 : :: stack_encrypt :: __private :: Zeroize",
            "__stored1 :",
            "let __described1 =",
            "Err (__error1)",
            "let mut __indexes1 =",
        ] {
            assert!(
                text.contains(fragment),
                "the expansion should write `{fragment}`: {text}"
            );
        }
    }

    #[test]
    fn each_name_that_the_json_accessors_write_has_a_name_the_input_does_not_use() {
        let text = expand(parse_quote! {
            #[stash(struct = Customer, scope = "customers")]
            struct Aliased<
                const paths: usize,
                const options: usize,
                const reference: usize,
                const members: usize,
                const query: usize,
                const ordered_path: usize,
                const equality_path: usize,
            > {
                #[stash(json(
                    ordered = { "$.age": T, "$.visits[*].at": Q, "$.score": V },
                    paths = { "$.name": W, "$.city": C, "$.zip": P }
                ))]
                profile: Document,
            }
        });

        for fragment in [
            "let paths1 :",
            "let mut options1 =",
            "type Accessor < W1 , T1 , C1 , P1 > =",
            "DeclaredPath < W1 , T1 , C1 , P1 , T ,",
            "ElementMember < Q1 , Q >",
            "fn ordered_path1 < V1 :",
            "fn equality_path1 < V1 :",
            "let _ = ordered_path1 :: < T > ;",
            "let _ = equality_path1 :: < W > ;",
            "(reference1 :",
            "(members1 :",
            "(query1 : Q1)",
        ] {
            assert!(
                text.contains(fragment),
                "the expansion should write `{fragment}`: {text}"
            );
        }
    }

    /// A const parameter alone takes the name of the binding of the paths.
    /// The field declares no `paths = {..}`, so the key does not take the
    /// name.
    #[test]
    fn a_const_parameter_alone_takes_the_name_of_the_binding_of_the_paths() {
        let text = expand(parse_quote! {
            #[stash(struct = Customer, scope = "customers")]
            struct Ordered<const paths: usize> {
                #[stash(json(ordered = { "$.age": u32 }))]
                profile: Document,
            }
        });

        assert!(
            text.contains("let paths1 :"),
            "the expansion should write `let paths1 :`: {text}"
        );
    }
}
