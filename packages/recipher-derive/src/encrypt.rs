//! Expansion of `#[derive(Encrypt)]`.
//!
//! An impl of `Encrypt` is generated for the type and for a borrow of it.
//! A struct with fields is a map and a fieldless enum is one scalar, so
//! each also gets the trait of its shape (`EncryptMap`, `Scalar`), for the
//! type and for a borrow of it. The walk is in the method of that trait,
//! and `visit` calls it.
//!
//! A newtype has the shape of its inner type. A newtype gets an impl of
//! `Transparent`, for the type and for a borrow of it, and no shape trait.
//! The impl names the inner type. The blanket impls of `recipher-aead` over
//! `Transparent` give the newtype the shape of that type.
//!
//! The by-value walk moves each field out and walks it; when the sink or a field refuses part way, the fields not yet
//! reached are walked into a discarding sink first, so every owned leaf
//! among them wraps itself and is wiped rather than dropped bare, as a bare
//! `Vec<T>` does its leftover elements. The impl for `&Name` walks the
//! fields by reference and moves nothing; it is what a `Protected<Name>`
//! walks through, so the struct stays wrapped and is zeroized whole.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{parse_quote, DeriveInput, Result};

use crate::{
    attrs::ContainerAttrs,
    names::Names,
    shape::{FieldInfo, Shape, VariantInfo},
};

pub(crate) fn derive(input: DeriveInput) -> Result<TokenStream> {
    let attrs = ContainerAttrs::parse(&input.attrs)?;
    let krate = &attrs.krate;
    let shape = Shape::parse(&input)?;
    let name = &input.ident;
    // The parameters that the derive writes: the sink of each walk, and the
    // lifetime of the impls for a borrow. Each has a name that the input
    // does not use (`names`).
    let names = Names::of(&input, krate);
    let sink = names.ident("__S");
    let r = names.lifetime("__r");
    // The names that the walks bind. The input does not use them either.
    let bindings = Bindings::of(&names);
    let sink_arg = &bindings.sink;

    // Bound every type parameter, serde-style: a field of type `Vec<T>` then
    // picks up `Vec<T>: Encrypt` from the blanket impl in `recipher_aead`.
    // A passthrough field is lent to the sink, never moved, so a parameter
    // it names is bounded on `EncryptRef`; one named only there is not
    // bounded on `Encrypt` at all.
    let mut generics = input.generics.clone();
    for param in generics.type_params_mut() {
        let usage = Usage::of(&param.ident, &shape);
        if usage.walked || !usage.lent {
            param.bounds.push(parse_quote!(#krate::Encrypt));
        }
        if usage.lent {
            param.bounds.push(parse_quote!(#krate::EncryptRef));
        }
    }
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    // The by-reference impl, for `&'__r Name<..>` (`r` is `'__r` unless
    // the input uses that name): every type parameter can
    // be walked by reference (`EncryptRef`), which is what a field of `T`,
    // `Vec<T>` or `Option<T>` walked by reference needs. No lifetime is
    // bounded on `'__r`: `&'__r Name<'a>` being well formed already says
    // `'a: '__r`, and saying it again makes `for<'r> &'r Name<'a>: Encrypt`,
    // which a container of `Name<'a>` needs, demand `'a: 'static`.
    let mut ref_generics = input.generics.clone();
    let ref_predicates: Vec<syn::WherePredicate> = input
        .generics
        .type_params()
        .map(|param| {
            let ident = &param.ident;
            parse_quote!(#ident: #krate::EncryptRef)
        })
        .collect();
    ref_generics
        .make_where_clause()
        .predicates
        .extend(ref_predicates);
    ref_generics.params.insert(0, parse_quote!(#r));
    let (ref_impl_generics, _, ref_where_clause) = ref_generics.split_for_impl();

    // `take` writes an empty value back into `self`, so the receiver has to
    // be mutable; it is left alone otherwise so the expansion does not
    // trigger `unused_mut` in the deriving crate.
    let receiver = if shape_takes(&shape) {
        quote!(mut self)
    } else {
        quote!(self)
    };

    let (body, ref_body) = match &shape {
        Shape::Newtype(field) => (
            newtype_body(krate, field, &bindings),
            newtype_ref_body(krate, field, &bindings),
        ),
        Shape::Map(fields) => (
            map_body(krate, fields, &bindings),
            map_ref_body(krate, fields, &bindings),
        ),
        Shape::Empty => (empty_body(krate, &bindings), empty_body(krate, &bindings)),
        Shape::Enum(variants) => {
            let body = enum_body(krate, name, variants, &bindings);
            (body.clone(), body)
        }
    };

    // The trait of the type's shape, its method, and the trait of the sink
    // that the method takes. A newtype has the shape of its inner type. The
    // derive cannot see that shape. So `newtype_transparent` writes an
    // impl of `Transparent` for a newtype. A newtype gets no shape trait.
    let plaintext = quote!(#krate::plaintext);
    let shape_trait = match &shape {
        Shape::Newtype(_) => None,
        Shape::Map(_) | Shape::Empty => Some((
            quote!(#plaintext::EncryptMap),
            quote!(visit_map),
            quote!(#plaintext::TakesMap),
        )),
        Shape::Enum(_) => Some((
            quote!(#krate::Scalar),
            quote!(visit_scalar),
            quote!(#plaintext::TakesScalar),
        )),
    };

    let Depth {
        owned: depth,
        by_ref: ref_depth,
        item_check,
        visit_check,
    } = depth(krate, &input, &shape, attrs.recursive);
    let encrypt_null = encrypt_null(krate, &input, &shape, attrs.recursive);

    // A type with a shape writes its walk in the method of that shape's
    // trait, which takes a sink of that shape only. Its `visit` calls that
    // method. A type with no shape here writes its walk in `visit`.
    let impls = match shape_trait {
        Some((shape_trait, method, takes)) => quote! {
            #[automatically_derived]
            impl #impl_generics #krate::Encrypt for #name #ty_generics #where_clause {
                #depth

                fn visit<#sink>(self, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #plaintext::AnySink,
                {
                    #shape_trait::#method(self, #sink_arg)
                }
            }

            #[automatically_derived]
            impl #impl_generics #shape_trait for #name #ty_generics #where_clause {
                fn #method<#sink>(#receiver, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #takes,
                {
                    #visit_check
                    #body
                }
            }

            #[automatically_derived]
            impl #ref_impl_generics #krate::Encrypt for &#r #name #ty_generics #ref_where_clause {
                #ref_depth

                fn visit<#sink>(self, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #plaintext::AnySink,
                {
                    #shape_trait::#method(self, #sink_arg)
                }
            }

            #[automatically_derived]
            impl #ref_impl_generics #shape_trait for &#r #name #ty_generics #ref_where_clause {
                fn #method<#sink>(self, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #takes,
                {
                    #visit_check
                    #ref_body
                }
            }
        },
        None => quote! {
            #[automatically_derived]
            impl #impl_generics #krate::Encrypt for #name #ty_generics #where_clause {
                #depth

                fn visit<#sink>(#receiver, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #plaintext::AnySink,
                {
                    #visit_check
                    #body
                }
            }

            #[automatically_derived]
            impl #ref_impl_generics #krate::Encrypt for &#r #name #ty_generics #ref_where_clause {
                #ref_depth

                fn visit<#sink>(self, #sink_arg: #sink) -> ::core::result::Result<#sink::Ok, #sink::Error>
                where
                    #sink: #plaintext::AnySink,
                {
                    #visit_check
                    #ref_body
                }
            }
        },
    };

    // A newtype has the shape of its inner type. The derive cannot see
    // that shape. So it writes an impl of `Transparent`. The impl names the
    // inner type, and `recipher-aead` gives the shape from that.
    let newtype_transparent = match &shape {
        Shape::Newtype(field) => newtype_transparent(
            krate,
            &input,
            NewtypeImpl {
                generics: &generics,
                ref_generics: &ref_generics,
                r: &r,
                ret: &names.ident("__R"),
                walk: &bindings.walk,
                field,
                receiver: &receiver,
                visit_check: &visit_check,
            },
        ),
        Shape::Map(_) | Shape::Empty | Shape::Enum(_) => TokenStream::new(),
    };

    // A fieldless enum is stored as its `u32` discriminant, so a
    // declaration of a `u32` takes it.
    let stored_as = match &shape {
        Shape::Enum(_) => quote! {
            #[automatically_derived]
            impl #impl_generics #plaintext::StoredAs<::core::primitive::u32> for #name #ty_generics #where_clause {
                type Null = #plaintext::NeverNull;
            }

            #[automatically_derived]
            impl #ref_impl_generics #plaintext::StoredAs<::core::primitive::u32> for &#r #name #ty_generics #ref_where_clause {
                type Null = #plaintext::NeverNull;
            }
        },
        Shape::Newtype(_) | Shape::Map(_) | Shape::Empty => TokenStream::new(),
    };

    let field_types = field_types(krate, &input, &shape);

    Ok(quote! {
        #impls

        #encrypt_null

        #field_types

        #newtype_transparent

        #stored_as

        #item_check
    })
}

/// One `FieldOf` impl for each field of a struct with named fields that
/// has an entry in the map: every field but a skipped one. The key is the
/// key of the field in the map, so a renamed field is named by its new
/// name. The struct gets a `NamedFields` impl too. Its `NAMES` lists the
/// name of each of those fields in the map, in the order of the struct. A
/// tuple struct and an enum get none. The derive refuses a struct with no
/// field to encrypt, so a struct with named fields always has a field to
/// name.
///
/// The impls take the generics of the input with no added bound. The type
/// of a field does not depend on how the struct is walked.
fn field_types(krate: &syn::Path, input: &DeriveInput, shape: &Shape) -> TokenStream {
    let Shape::Map(fields) = shape else {
        return TokenStream::new();
    };
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let named: Vec<_> = fields
        .iter()
        .filter(|field| field.stored() && matches!(field.member, syn::Member::Named(_)))
        .collect();
    // A tuple struct is a map too, with no named field.
    if named.is_empty() {
        return TokenStream::new();
    }
    let impls = named.iter().map(|field| {
        let key = &field.key;
        let ty = &field.ty;
        quote! {
            #[automatically_derived]
            impl #impl_generics #krate::FieldOf<{ #krate::field_key(#key) }> for #name #ty_generics #where_clause {
                type Type = #ty;
            }
        }
    });
    let keys = named.iter().map(|field| &field.key);
    quote! {
        #(#impls)*

        #[automatically_derived]
        impl #impl_generics #krate::NamedFields for #name #ty_generics #where_clause {
            const NAMES: &'static [&'static ::core::primitive::str] = &[#(#keys),*];
        }
    }
}

/// The names that the walks bind: the parameters of their functions and
/// closures, and their `let` and `match` bindings. Each is the base name
/// below, unless the input uses that name (`Names::ident`).
struct Bindings {
    /// The sink that a walk takes: `__sink`.
    sink: syn::Ident,
    /// The walk that `__with_inner` takes: `__walk`.
    walk: syn::Ident,
    /// The map sink of a struct: `__map`.
    map: syn::Ident,
    /// The sink of one entry of the map: `__entry`.
    entry: syn::Ident,
    /// The sink of a passthrough field: `__passthrough`.
    passthrough: syn::Ident,
    /// The error of a sink that refuses: `__err`.
    err: syn::Ident,
}

impl Bindings {
    fn of(names: &Names) -> Self {
        Self {
            sink: names.ident("__sink"),
            walk: names.ident("__walk"),
            map: names.ident("__map"),
            entry: names.ident("__entry"),
            passthrough: names.ident("__passthrough"),
            err: names.ident("__err"),
        }
    }
}

/// What the impls of `Transparent` for a newtype are written from.
struct NewtypeImpl<'a> {
    /// The generics of the by-value impl, with the bounds of the derive.
    generics: &'a syn::Generics,
    /// The generics of the by-reference impl, with `r` first.
    ref_generics: &'a syn::Generics,
    /// The lifetime of the impl for a borrow: `'__r`, unless the input
    /// uses that name.
    r: &'a syn::Lifetime,
    /// The type parameter of `__with_inner`: `__R`, unless the input uses
    /// that name.
    ret: &'a syn::Ident,
    /// The parameter of `__with_inner` that takes the walk: `__walk`,
    /// unless the input uses that name.
    walk: &'a syn::Ident,
    /// The one field of the newtype.
    field: &'a FieldInfo,
    /// `self`, or `mut self` when the field is taken.
    receiver: &'a TokenStream,
    /// The depth check of a generic type, or nothing.
    visit_check: &'a TokenStream,
}

/// The impls of `Transparent` for a newtype, for the type and for a borrow
/// of it.
///
/// The impl for the newtype names the type inside it once, as `Inner`.
/// `recipher-aead` has a blanket impl of `Scalar`, `EncryptSeq`, and
/// `EncryptMap` over `Transparent`. Each blanket impl has a bound on
/// `Inner`. So the newtype has the shape of the type inside, and no other,
/// and the derive writes no impl of a shape trait.
///
/// The by-value method moves the value out as the derived `visit` does:
/// `take` swaps it for its default. The method passes the value to the walk,
/// and drops the newtype after the walk returns, as `visit` does. So a
/// `Drop` impl that panics cannot drop a taken value before the walk
/// takes it. The by-reference method lends the field.
///
/// The closure of each method takes `Self::Inner`, as the trait does. So
/// no type of the input is written inside the scope of the parameter
/// `ret`.
///
/// Only the by-value impl writes the field's type. There, `Self` is the
/// newtype, as in the field. In the impl for a borrow, `Self` is the
/// borrow. So the impl for a borrow names the inner type through the
/// by-value impl, and has the bounds of the by-value impl too.
fn newtype_transparent(
    krate: &syn::Path,
    input: &DeriveInput,
    parts: NewtypeImpl<'_>,
) -> TokenStream {
    let NewtypeImpl {
        generics,
        ref_generics,
        r,
        ret,
        walk,
        field,
        receiver,
        visit_check,
    } = parts;
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();
    let newtype = quote!(#name #ty_generics);
    // The bounds of both impls. A where clause of `Name: Transparent`
    // would hide the value of `Inner` that the by-value impl gives.
    let mut ref_generics = ref_generics.clone();
    ref_generics.make_where_clause().predicates.extend(
        generics
            .type_params()
            .filter(|param| !param.bounds.is_empty())
            .map(|param| -> syn::WherePredicate {
                let ident = &param.ident;
                let bounds = &param.bounds;
                parse_quote!(#ident: #bounds)
            }),
    );
    let (ref_impl_generics, _, ref_where_clause) = ref_generics.split_for_impl();
    let inner = &field.ty;
    let value = value(field);
    let member = &field.member;

    quote! {
        #[automatically_derived]
        impl #impl_generics #krate::Transparent for #name #ty_generics #where_clause {
            type Inner = #inner;

            fn __with_inner<#ret>(
                #receiver,
                #walk: impl ::core::ops::FnOnce(Self::Inner) -> #ret,
            ) -> #ret {
                #visit_check
                #walk(#value)
            }
        }

        #[automatically_derived]
        impl #ref_impl_generics #krate::Transparent for &#r #name #ty_generics #ref_where_clause {
            type Inner = &#r <#newtype as #krate::Transparent>::Inner;

            fn __with_inner<#ret>(
                self,
                #walk: impl ::core::ops::FnOnce(Self::Inner) -> #ret,
            ) -> #ret {
                #visit_check
                #walk(&self.#member)
            }
        }
    }
}

/// The `DEPTH` constants for both impls, and the check that the type fits
/// within `MAX_DEPTH`.
struct Depth {
    owned: TokenStream,
    by_ref: TokenStream,
    /// A named `const` item, for a type with no generic parameters, so
    /// `cargo check` reports it. trybuild cannot see a post-monomorphization
    /// error, so this is also what the compile-fail tests exercise.
    item_check: TokenStream,
    /// An inline `const` block at the top of `visit`, for a generic type,
    /// whose depth is known only once its parameters are. It fires when the
    /// type is used at a concrete type, under `cargo build`.
    visit_check: TokenStream,
}

/// Work out the type's depth from its fields' depths, the way the encrypting
/// sink counts nesting. A recursive type has no fixed depth, and naming its
/// own `DEPTH` would be a cycle, so it keeps the default `None` and the
/// walk checks each value instead.
fn depth(krate: &syn::Path, input: &DeriveInput, shape: &Shape, recursive: bool) -> Depth {
    let name = &input.ident;
    let none = Depth {
        owned: TokenStream::new(),
        by_ref: TokenStream::new(),
        item_check: TokenStream::new(),
        visit_check: TokenStream::new(),
    };
    if recursive || names_itself(name, shape) {
        return none;
    }

    let depth = quote!(#krate::plaintext::depth);
    let expr = |by_ref: bool| -> TokenStream {
        let of = |ty: &syn::Type, by_ref: bool| {
            if by_ref {
                quote!(<#ty as #krate::EncryptRef>::REF_DEPTH)
            } else {
                quote!(<#ty as #krate::Encrypt>::DEPTH)
            }
        };
        match shape {
            Shape::Newtype(field) => of(&field.ty, by_ref),
            Shape::Map(fields) => {
                let deepest = fields
                    .iter()
                    .filter(|field| field.stored())
                    .map(|field| {
                        if field.passthrough {
                            // Lent in both impls, so walked by reference
                            // in both.
                            let child = of(&field.ty, true);
                            quote!(#depth::passthrough(#child))
                        } else {
                            of(&field.ty, by_ref)
                        }
                    })
                    .fold(
                        quote!(#depth::SCALAR),
                        |deepest, child| quote!(#depth::max(#deepest, #child)),
                    );
                quote!(#depth::container(#deepest))
            }
            Shape::Empty | Shape::Enum(_) => quote!(#depth::SCALAR),
        }
    };
    let owned = expr(false);
    let by_ref = expr(true);

    let message = format!(
        "`{name}` nests deeper than `MAX_DEPTH` levels, so the encrypting sink would refuse \
         its fully populated values"
    );
    let check = |ty: TokenStream| {
        quote!(::core::assert!(#depth::within_limit(<#ty as #krate::Encrypt>::DEPTH), #message))
    };
    // A type with no type or const parameters is checked where it is
    // defined, so `cargo check` sees the error. Each lifetime becomes
    // `'static`, which meets any bound a lifetime parameter can have.
    let lifetimes_only = input.generics.type_params().next().is_none()
        && input.generics.const_params().next().is_none();
    let (item_check, visit_check) = if lifetimes_only {
        let ty = if input.generics.params.is_empty() {
            quote!(#name)
        } else {
            let statics = input.generics.lifetimes().map(|_| quote!('static));
            quote!(#name<#(#statics),*>)
        };
        // The `&Name` impl works its depth out from each field's `&Field`
        // impl, which may differ from the owned one, so both are checked.
        let owned = check(ty.clone());
        let borrowed = check(quote!(&'static #ty));
        (
            quote!(const _: () = { #owned; #borrowed; };),
            TokenStream::new(),
        )
    } else {
        let assertion = check(quote!(Self));
        (TokenStream::new(), quote!(const { #assertion };))
    };

    Depth {
        owned: quote!(const DEPTH: ::core::option::Option<usize> = #owned;),
        by_ref: quote!(const DEPTH: ::core::option::Option<usize> = #by_ref;),
        item_check,
        visit_check,
    }
}

/// The impl of `EncryptNull`: how an absent value of the type is sealed.
/// `recipher_aead` gives a borrow of the type the same answer. So the
/// derive writes one impl, for the type alone.
///
/// - A newtype is transparent, so it has its inner type's answer.
/// - A fieldless enum is always a `u32` scalar, so it has the typed null
///   of `ValueKind::UInt32`.
/// - A struct is a map. It keeps the default.
/// - A recursive newtype keeps the default rather than name its own
///   answer in a cycle.
///
/// The default is `SealedNull::Plain`: the null leaf.
///
/// The impl has the generics of the input and none of the derive's bounds.
/// So it applies wherever the by-value impl or the by-reference impl does.
/// A newtype bounds its inner type on `EncryptNull`. Both impls meet that
/// bound.
fn encrypt_null(
    krate: &syn::Path,
    input: &DeriveInput,
    shape: &Shape,
    recursive: bool,
) -> TokenStream {
    let name = &input.ident;
    let decl = |value: TokenStream| quote!(const SEALED_NULL: #krate::SealedNull = #value;);
    let mut generics = input.generics.clone();
    let body = match shape {
        Shape::Newtype(_) if recursive || names_itself(name, shape) => TokenStream::new(),
        Shape::Newtype(field) => {
            let ty = &field.ty;
            generics
                .make_where_clause()
                .predicates
                .push(parse_quote!(#ty: #krate::EncryptNull));
            decl(quote!(<#ty as #krate::EncryptNull>::SEALED_NULL))
        }
        Shape::Enum(_) => decl(quote!(#krate::ValueKind::UInt32.sealed_null())),
        Shape::Map(_) | Shape::Empty => TokenStream::new(),
    };
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();
    quote! {
        #[automatically_derived]
        impl #impl_generics #krate::EncryptNull for #name #ty_generics #where_clause {
            #body
        }
    }
}

/// Whether a walked field's type names the type being derived, directly or
/// as `Self`: a recursive type, whose depth depends on the value. Mutual
/// recursion through another type cannot be seen from here; it needs
/// `#[aead(recursive)]`.
fn names_itself(name: &syn::Ident, shape: &Shape) -> bool {
    stored_fields(shape)
        .iter()
        .any(|field| mentions(&field.ty, name, true))
}

/// The fields the walk reaches: a newtype's one, or a struct's stored ones.
fn stored_fields(shape: &Shape) -> Vec<&FieldInfo> {
    match shape {
        Shape::Newtype(field) => vec![field],
        Shape::Map(fields) => fields.iter().filter(|field| field.stored()).collect(),
        Shape::Empty | Shape::Enum(_) => Vec::new(),
    }
}

/// Whether `ty` names `name`, or `Self` too if `or_self`. A name counts only
/// where it does not follow `::`, so a field of another module's type with
/// the same name (`db::User`) is not taken for it. A self-reference through
/// a full path, such as `crate::models::Tree`, is then a cycle error, and
/// the attribute docs send the author to `#[aead(recursive)]`.
fn mentions(ty: &syn::Type, name: &syn::Ident, or_self: bool) -> bool {
    fn search(tokens: TokenStream, name: &syn::Ident, or_self: bool) -> bool {
        let mut after_path_sep = false;
        tokens.into_iter().any(|token| {
            let hit = match &token {
                proc_macro2::TokenTree::Ident(ident) => {
                    (or_self && ident == "Self") || (!after_path_sep && ident == name)
                }
                proc_macro2::TokenTree::Group(group) => search(group.stream(), name, or_self),
                _ => false,
            };
            after_path_sep =
                matches!(&token, proc_macro2::TokenTree::Punct(p) if p.as_char() == ':');
            hit
        })
    }
    search(quote::ToTokens::to_token_stream(ty), name, or_self)
}

/// How the by-value walk uses a type parameter: in a field it walks
/// (`walked`), or in a passthrough field it lends (`lent`). A parameter in
/// neither, such as one only a skipped field names, counts as neither.
struct Usage {
    walked: bool,
    lent: bool,
}

impl Usage {
    fn of(param: &syn::Ident, shape: &Shape) -> Self {
        let mut usage = Usage {
            walked: false,
            lent: false,
        };
        for field in stored_fields(shape) {
            if mentions(&field.ty, param, false) {
                if field.passthrough {
                    usage.lent = true;
                } else {
                    usage.walked = true;
                }
            }
        }
        usage
    }
}

/// Whether the by-value walk takes any field out of `self`. A passthrough
/// field is only lent, so it never does.
fn shape_takes(shape: &Shape) -> bool {
    match shape {
        Shape::Newtype(field) => field.take,
        Shape::Map(fields) => fields.iter().any(|field| field.take && !field.passthrough),
        Shape::Empty | Shape::Enum(_) => false,
    }
}

/// How a field's value leaves `self`: moved out, or taken with `mem::take`
/// for a struct that implements `Drop` and so cannot be destructured.
fn value(field: &FieldInfo) -> TokenStream {
    let member = &field.member;
    if field.take {
        quote!(::core::mem::take(&mut self.#member))
    } else {
        quote!(self.#member)
    }
}

/// A newtype adds nothing to the ciphertext — it describes itself exactly
/// as its inner value, so wrapping a type is not a wire-breaking change.
fn newtype_body(krate: &syn::Path, field: &FieldInfo, bindings: &Bindings) -> TokenStream {
    let value = value(field);
    let sink = &bindings.sink;
    quote! {
        #krate::Encrypt::visit(#value, #sink)
    }
}

fn newtype_ref_body(krate: &syn::Path, field: &FieldInfo, bindings: &Bindings) -> TokenStream {
    let member = &field.member;
    let sink = &bindings.sink;
    quote! {
        #krate::EncryptRef::visit_ref(&self.#member, #sink)
    }
}

/// The by-value walk. Every stored field is moved out as its entry sink
/// arrives; if the sink refuses at any point, the fields not yet moved are
/// discarded through their own walk first, which wipes each owned leaf,
/// rather than dropped bare with `self`.
fn map_body(krate: &syn::Path, fields: &[FieldInfo], bindings: &Bindings) -> TokenStream {
    let Bindings {
        sink,
        map,
        entry,
        passthrough,
        err,
        ..
    } = bindings;
    let stored: Vec<&FieldInfo> = fields.iter().filter(|field| field.stored()).collect();
    let len = stored.len();
    // The fields from `from` on, discarded. A passthrough field is
    // cleartext by contract and is only lent, never walked by value, so it
    // is left to drop with `self`.
    let discard_from = |from: usize| {
        let rest = stored[from..]
            .iter()
            .filter(|field| !field.passthrough)
            .map(|field| {
                let value = value(field);
                quote!(#krate::plaintext::__private::discard_one(#value);)
            });
        quote!(#(#rest)*)
    };

    let open = discard_from(0);
    let entries = stored.iter().enumerate().map(|(index, field)| {
        let key = &field.key;
        let on_entry_failure = discard_from(index);
        let on_visit_failure = discard_from(index + 1);
        let visit = if field.passthrough {
            // Stored in the clear and bound to nothing — not the value, not
            // even its key. That is what lets the entry be an ordinary
            // database column other queries read and write independently of
            // the encrypted ones. It is lent in place, so it needs neither a
            // move nor `take`, even on a type that implements `Drop`.
            let member = &field.member;
            quote!(::core::result::Result::and_then(
                #krate::plaintext::TakesPassthrough::passthrough(#entry),
                |#passthrough| #krate::EncryptRef::visit_ref(&self.#member, #passthrough),
            ))
        } else {
            let value = value(field);
            quote!(#krate::Encrypt::visit(#value, #entry))
        };
        quote! {
            let #entry = match #krate::MapSink::entry(&mut #map, #key) {
                ::core::result::Result::Ok(#entry) => #entry,
                ::core::result::Result::Err(#err) => {
                    #on_entry_failure
                    return ::core::result::Result::Err(#err);
                }
            };
            if let ::core::result::Result::Err(#err) = #visit {
                #on_visit_failure
                return ::core::result::Result::Err(#err);
            }
        }
    });

    quote! {
        // The encrypting sink binds each field's key into the AAD its value
        // is sealed against (`Context::for_map_entry`), so a stored field
        // cannot be renamed or moved to another key undetected.
        let mut #map = match #krate::plaintext::TakesMap::map(#sink, ::core::option::Option::Some(#len)) {
            ::core::result::Result::Ok(#map) => #map,
            ::core::result::Result::Err(#err) => {
                #open
                return ::core::result::Result::Err(#err);
            }
        };
        #(#entries)*
        #krate::MapSink::end(#map)
    }
}

/// The by-reference walk: nothing is moved, so nothing needs discarding.
fn map_ref_body(krate: &syn::Path, fields: &[FieldInfo], bindings: &Bindings) -> TokenStream {
    let Bindings { sink, map, .. } = bindings;
    let stored: Vec<&FieldInfo> = fields.iter().filter(|field| field.stored()).collect();
    let len = stored.len();
    let entries = stored.iter().map(|field| {
        let key = &field.key;
        let member = &field.member;
        if field.passthrough {
            quote! {
                #krate::EncryptRef::visit_ref(
                    &self.#member,
                    #krate::plaintext::TakesPassthrough::passthrough(
                        #krate::MapSink::entry(&mut #map, #key)?,
                    )?,
                )?;
            }
        } else {
            quote! {
                #krate::EncryptRef::visit_ref(&self.#member, #krate::MapSink::entry(&mut #map, #key)?)?;
            }
        }
    });
    quote! {
        let mut #map = #krate::plaintext::TakesMap::map(#sink, ::core::option::Option::Some(#len))?;
        #(#entries)*
        #krate::MapSink::end(#map)
    }
}

/// No fields: an empty map, which the encrypting sink seals as the
/// authenticated empty-map marker, so even a field-less struct binds its
/// AAD.
fn empty_body(krate: &syn::Path, bindings: &Bindings) -> TokenStream {
    let sink = &bindings.sink;
    quote! {
        #krate::MapSink::end(#krate::plaintext::TakesMap::map(#sink, ::core::option::Option::Some(0))?)
    }
}

/// A fieldless enum is one int leaf: the variant's discriminant, as a
/// `u32`. Fixed width, so every variant seals to a leaf of the same length
/// and the ciphertext's size gives nothing away. It is sealed and
/// authenticated like any other leaf.
fn enum_body(
    krate: &syn::Path,
    name: &syn::Ident,
    variants: &[VariantInfo],
    bindings: &Bindings,
) -> TokenStream {
    let sink = &bindings.sink;
    let arms = variants.iter().map(|variant| {
        let ident = &variant.ident;
        let discriminant = variant.discriminant;
        quote! {
            #name::#ident => #krate::plaintext::TakesScalar::scalar(
                #sink,
                ::core::option::Option::None,
                #krate::Physical::Int(#krate::Int::U32(#discriminant)),
            ),
        }
    });
    quote! {
        match self {
            #(#arms)*
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{assert_contains, assert_lacks};

    fn expand(input: DeriveInput) -> String {
        derive(input).expect("expansion should succeed").to_string()
    }

    mod given_a_struct_with_named_fields {
        use super::*;

        /// The type of each field that has an entry, under the key of its
        /// name in the map.
        #[rustfmt::skip]
        #[test]
        fn names_the_type_of_each_field_by_its_key() {
            let out = expand(parse_quote! {
                struct User {
                    email: String,
                    #[aead(rename = "years")]
                    age: u32,
                    #[aead(passthrough)]
                    id: u64,
                    #[aead(skip)]
                    cache: Vec<u8>,
                }
            });
            let field = |key: &str, ty: TokenStream| {
                quote!(impl ::recipher_aead::FieldOf<{ ::recipher_aead::field_key(#key) }> for User {
                    type Type = #ty;
                })
            };
            assert_contains(&out, field("email", quote!(String)));
            assert_contains(&out, field("years", quote!(u32)));
            assert_contains(&out, field("id", quote!(u64)));
            assert_lacks(&out, quote!(::recipher_aead::field_key("age")));
            assert_lacks(&out, quote!(::recipher_aead::field_key("cache")));
            assert_contains(&out, quote!(impl ::recipher_aead::NamedFields for User {
                const NAMES: &'static [&'static ::core::primitive::str] = &["email", "years", "id"];
            }));
        }

        /// The impls take the generics of the struct with no bound that
        /// the walk adds.
        #[rustfmt::skip]
        #[test]
        fn names_the_type_of_a_field_of_a_generic_struct() {
            let out = expand(parse_quote! {
                struct Tagged<T> {
                    tag: T,
                }
            });
            assert_contains(
                &out,
                quote!(impl<T> ::recipher_aead::FieldOf<{ ::recipher_aead::field_key("tag") }> for Tagged<T> {
                    type Type = T;
                }),
            );
        }
    }

    mod given_a_tuple_struct_or_an_enum {
        use super::*;

        #[test]
        fn names_no_field_type() {
            let tuple = expand(parse_quote! {
                struct Pair(String, u32);
            });
            assert_lacks(&tuple, quote!(::recipher_aead::FieldOf));
            assert_lacks(&tuple, quote!(::recipher_aead::NamedFields));
            let status = expand(parse_quote! {
                enum Status {
                    Active,
                    Closed,
                }
            });
            assert_lacks(&status, quote!(::recipher_aead::FieldOf));
            assert_lacks(&status, quote!(::recipher_aead::NamedFields));
        }
    }

    /// Every field is walked into its own entry sink, which is what binds
    /// the key into the AAD — that binding is what stops a stored field being
    /// renamed or swapped with another of the same type.
    #[test]
    fn each_field_is_walked_into_its_own_entry() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
                age: u32,
            }
        });

        assert_contains(
            &out,
            quote!(::recipher_aead::plaintext::TakesMap::map(
                __sink,
                ::core::option::Option::Some(2usize)
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::entry(&mut __map, "name")),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(self.name, __entry)),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::entry(&mut __map, "age")),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(self.age, __entry)),
        );
        assert_contains(&out, quote!(::recipher_aead::MapSink::end(__map)));
    }

    /// When the sink refuses part way, the fields not yet walked are
    /// discarded through their own walk, which wipes them, before the error
    /// is returned. Opening the map discards everything; an entry failure
    /// discards from that field on; a visit failure from the next field on.
    #[test]
    fn fields_not_yet_walked_are_discarded_on_failure() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
                age: u32,
            }
        });

        let discard = |field: TokenStream| quote!(::recipher_aead::plaintext::__private::discard_one(#field););
        let name = discard(quote!(self.name));
        let age = discard(quote!(self.age));
        // Map refused: both. Entry for `name` refused: both. `name` refused:
        // `age`. Entry for `age` refused: `age`. `age` refused: nothing.
        assert_eq!(out.matches(&name.to_string()).count(), 2, "{out}");
        assert_eq!(out.matches(&age.to_string()).count(), 4, "{out}");
        assert_contains(
            &out,
            quote!(if let ::core::result::Result::Err(__err) =
                ::recipher_aead::Encrypt::visit(self.age, __entry)
            {
                return ::core::result::Result::Err(__err);
            }),
        );
    }

    /// A struct is a map, so its walk is in `EncryptMap::visit_map`, which
    /// takes a sink that takes a map and nothing else, and its `visit`
    /// calls that method. The same holds by reference. A fieldless enum is
    /// one scalar, so it has `Scalar` in the same way. A newtype has the
    /// shape of its inner type, through `Transparent`: see the tests below.
    #[rustfmt::skip]
    #[test]
    fn a_type_with_a_shape_writes_the_trait_of_that_shape() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
            }
        });
        let map = quote!(::recipher_aead::plaintext::EncryptMap);
        assert_contains(&out, quote!(impl #map for User));
        assert_contains(&out, quote!(impl<'__r> #map for &'__r User));
        assert_contains(
            &out,
            quote!(fn visit_map<__S>(self, __sink: __S) -> ::core::result::Result<__S::Ok, __S::Error>
                where __S: ::recipher_aead::plaintext::TakesMap,),
        );
        let delegates = quote!(#map::visit_map(self, __sink)).to_string();
        assert_eq!(out.matches(&delegates).count(), 2, "{out}");
        assert_lacks(&out, quote!(::recipher_aead::Scalar));

        let out = expand(parse_quote! {
            enum Status {
                Active,
            }
        });
        let scalar = quote!(::recipher_aead::Scalar);
        assert_contains(&out, quote!(impl #scalar for Status));
        assert_contains(&out, quote!(impl<'__r> #scalar for &'__r Status));
        assert_contains(
            &out,
            quote!(fn visit_scalar<__S>(self, __sink: __S) -> ::core::result::Result<__S::Ok, __S::Error>
                where __S: ::recipher_aead::plaintext::TakesScalar,),
        );
        let delegates = quote!(#scalar::visit_scalar(self, __sink)).to_string();
        assert_eq!(out.matches(&delegates).count(), 2, "{out}");
        assert_lacks(&out, quote!(EncryptMap));
    }

    /// A newtype names its inner type once, in its impl of `Transparent`.
    /// The impl for a borrow names the inner type through that impl. The
    /// by-value method moves the field out, and the by-reference method
    /// lends it. The derive writes
    /// no shape trait for a newtype: `recipher-aead` has a blanket impl of
    /// each over `Transparent`.
    #[rustfmt::skip]
    #[test]
    fn a_newtype_names_its_inner_type_once() {
        let out = expand(parse_quote!(
            struct Email(String);
        ));

        assert_contains(
            &out,
            quote!(impl ::recipher_aead::Transparent for Email {
                type Inner = String;
                fn __with_inner<__R>(
                    self,
                    __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
                ) -> __R { __walk(self.0) }
            }),
        );
        assert_contains(
            &out,
            quote!(impl<'__r> ::recipher_aead::Transparent for &'__r Email {
                type Inner = &'__r <Email as ::recipher_aead::Transparent>::Inner;
                fn __with_inner<__R>(
                    self,
                    __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
                ) -> __R { __walk(&self.0) }
            }),
        );
        assert_lacks(&out, quote!(&'__r String));
        assert_lacks(&out, quote!(::recipher_aead::Scalar));
        assert_lacks(&out, quote!(EncryptSeq));
        assert_lacks(&out, quote!(EncryptMap));
        assert_lacks(&out, quote!(for<));
    }

    /// A newtype with a type parameter bounds the parameter as `Encrypt`
    /// does, and names the parameter as its inner type. The impl for a
    /// borrow has the bounds of both impls. The bound on the inner type is
    /// on the blanket impls in `recipher-aead`.
    #[rustfmt::skip]
    #[test]
    fn a_generic_newtype_names_its_parameter_as_its_inner_type() {
        let out = expand(parse_quote!(
            struct Wrapper<T>(T);
        ));

        assert_contains(
            &out,
            quote!(impl<T: ::recipher_aead::Encrypt> ::recipher_aead::Transparent for Wrapper<T>),
        );
        assert_contains(&out, quote!(type Inner = T;));
        assert_contains(
            &out,
            quote!(impl<'__r, T> ::recipher_aead::Transparent for &'__r Wrapper<T>
                where
                    T: ::recipher_aead::EncryptRef,
                    T: ::recipher_aead::Encrypt),
        );
        assert_contains(
            &out,
            quote!(type Inner = &'__r <Wrapper<T> as ::recipher_aead::Transparent>::Inner;),
        );
    }

    /// Each parameter that the derive writes has a name that the input
    /// does not use. The parameters are `__S` for the sink of `visit`,
    /// `__R` for `__with_inner`, and `'__r` for the impls for a borrow. A parameter
    /// of the input with the same name would be declared twice. A type
    /// alias of the same name in a field type would name the derive's
    /// parameter.
    #[rustfmt::skip]
    #[test]
    fn each_parameter_that_the_derive_writes_has_a_name_the_input_does_not_use() {
        let out = expand(parse_quote!(
            struct Wrapper<'__r, __S, __R>(&'__r (__S, __R));
        ));
        assert_contains(
            &out,
            quote!(fn visit<__S1>(self, __sink: __S1) -> ::core::result::Result<__S1::Ok, __S1::Error>
                where __S1: ::recipher_aead::plaintext::AnySink,),
        );
        assert_contains(
            &out,
            quote!(impl<'__r1, '__r, __S, __R> ::recipher_aead::Transparent for &'__r1 Wrapper<'__r, __S, __R>),
        );
        assert_contains(
            &out,
            quote!(type Inner = &'__r1 <Wrapper<'__r, __S, __R> as ::recipher_aead::Transparent>::Inner;),
        );
        assert_contains(
            &out,
            quote!(fn __with_inner<__R1>(
                self,
                __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R1,
            ) -> __R1),
        );
        assert_lacks(&out, quote!(fn visit<__S>));
        assert_lacks(&out, quote!(fn __with_inner<__R>));

        // A const parameter takes its name too.
        let out = expand(parse_quote!(
            struct Pair<__R, const __R1: usize>([__R; __R1]);
        ));
        assert_contains(&out, quote!(fn __with_inner<__R2>));

        // A type alias in the field type takes its name.
        let out = expand(parse_quote!(
            struct Aliased(__R);
        ));
        assert_contains(&out, quote!(fn __with_inner<__R1>));

        // A raw identifier takes the name without its `r#`.
        let out = expand(parse_quote!(
            struct Raw<r#__S, r#__R>((r#__S, r#__R));
        ));
        assert_contains(&out, quote!(fn __with_inner<__R1>));
        assert_contains(&out, quote!(fn visit<__S1>));

        // A struct with fields takes the names in its shape trait too.
        let out = expand(parse_quote!(
            struct Row<__S> { value: __S }
        ));
        assert_contains(&out, quote!(fn visit_map<__S1>));
    }

    /// Each name that a walk binds has a name that the input does not use:
    /// `__sink`, `__walk`, `__map`, `__entry`, `__passthrough`, and
    /// `__err`. A const parameter of the input with the same name would
    /// take the place of the binding.
    #[rustfmt::skip]
    #[test]
    fn each_name_that_a_walk_binds_has_a_name_the_input_does_not_use() {
        let out = expand(parse_quote!(
            struct Bytes<const __walk: usize, const __sink: usize>([u8; __walk]);
        ));
        assert_contains(
            &out,
            quote!(fn __with_inner<__R>(
                self,
                __walk1: impl ::core::ops::FnOnce(Self::Inner) -> __R,
            ) -> __R),
        );
        assert_contains(&out, quote!(__walk1(self.0)));
        assert_contains(&out, quote!(fn visit<__S>(self, __sink1: __S)));
        assert_lacks(&out, quote!(__walk: impl));
        assert_lacks(&out, quote!(__sink: __S));

        let out = expand(parse_quote!(
            struct Row<const __map: usize, const __entry: usize, const __passthrough: usize, const __err: usize> {
                body: [u8; __map],
                #[aead(passthrough)]
                kind: String,
            }
        ));
        assert_contains(&out, quote!(let mut __map1 = match));
        assert_contains(&out, quote!(let __entry1 = match ::recipher_aead::MapSink::entry(&mut __map1, "body")));
        assert_contains(&out, quote!(::core::result::Result::Err(__err1) =>));
        assert_contains(&out, quote!(|__passthrough1| ::recipher_aead::EncryptRef::visit_ref(&self.kind, __passthrough1)));
        assert_lacks(&out, quote!(let mut __map =));
        assert_lacks(&out, quote!(Err(__err)));

        // An enum binds the sink too.
        let out = expand(parse_quote!(
            enum Level<const __sink: usize> { Low, High }
        ));
        assert_contains(&out, quote!(fn visit_scalar<__S>(self, __sink1: __S)));
    }

    /// A taken field leaves `self` with `mem::take` in `__with_inner`, as
    /// it does in `visit`. The borrowed form takes nothing.
    #[rustfmt::skip]
    #[test]
    fn a_newtype_with_a_taken_field_takes_it_in_with_inner() {
        let out = expand(parse_quote!(
            struct Token(#[aead(take)] String);
        ));

        assert_contains(
            &out,
            quote!(fn __with_inner<__R>(
                mut self,
                __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
            ) -> __R { __walk(::core::mem::take(&mut self.0)) }),
        );
        assert_contains(
            &out,
            quote!(fn __with_inner<__R>(
                self,
                __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
            ) -> __R { __walk(&self.0) }),
        );
    }

    /// A field type with `Self` in it is written as it is, in the impl for
    /// the newtype only. There, `Self` is the newtype, as in the field. In
    /// the impl for a borrow, `Self` is the borrow, so that impl does not
    /// write the field type. A macro in the field type gets its arguments
    /// as written.
    #[rustfmt::skip]
    #[test]
    fn a_field_type_with_self_is_written_as_it_is_in_the_impl_for_the_newtype_only() {
        let out = expand(parse_quote!(
            struct Nested(Vec<Self>);
        ));

        assert_contains(&out, quote!(type Inner = Vec<Self>;));
        assert_contains(
            &out,
            quote!(type Inner = &'__r <Nested as ::recipher_aead::Transparent>::Inner;),
        );
        assert_lacks(&out, quote!(Vec<Nested>));

        let out = expand(parse_quote!(
            struct Handle(text!(Self));
        ));
        assert_contains(&out, quote!(type Inner = text!(Self);));
        assert_lacks(&out, quote!(text!(Handle)));
    }

    /// A newtype with a lifetime of its own keeps it in its inner type.
    /// The impl for a borrow adds `'__r` in front of it.
    #[rustfmt::skip]
    #[test]
    fn a_newtype_with_a_lifetime_keeps_it_in_its_inner_type() {
        let out = expand(parse_quote!(
            struct Label<'a>(&'a str);
        ));

        assert_contains(
            &out,
            quote!(impl<'a> ::recipher_aead::Transparent for Label<'a> {
                type Inner = &'a str;
                fn __with_inner<__R>(
                    self,
                    __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
                ) -> __R { __walk(self.0) }
            }),
        );
        assert_contains(
            &out,
            quote!(impl<'__r, 'a> ::recipher_aead::Transparent for &'__r Label<'a> {
                type Inner = &'__r <Label<'a> as ::recipher_aead::Transparent>::Inner;
                fn __with_inner<__R>(
                    self,
                    __walk: impl ::core::ops::FnOnce(Self::Inner) -> __R,
                ) -> __R { __walk(&self.0) }
            }),
        );
    }

    /// The by-reference impl walks the same entries without moving anything;
    /// it is what a `Protected<Name>` walks through.
    #[rustfmt::skip]
    #[test]
    fn a_struct_also_walks_by_reference() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(passthrough)]
                tenant: String,
                name: String,
            }
        });

        assert_contains(
            &out,
            quote!(impl<'__r> ::recipher_aead::Encrypt for &'__r Row),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::EncryptRef::visit_ref(
                &self.name,
                ::recipher_aead::MapSink::entry(&mut __map, "name")?
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::EncryptRef::visit_ref(
                &self.tenant,
                ::recipher_aead::plaintext::TakesPassthrough::passthrough(
                    ::recipher_aead::MapSink::entry(&mut __map, "tenant")?,
                )?,
            )),
        );
        let out = expand(parse_quote!(
            struct Wrapper(String);
        ));
        assert_contains(
            &out,
            quote!(::recipher_aead::EncryptRef::visit_ref(&self.0, __sink)),
        );
    }

    /// Field names are part of the wire contract, so `rename` has to reach the
    /// key the value is bound to — not just the source-level name.
    #[test]
    fn rename_replaces_the_map_key() {
        let out = expand(parse_quote! {
            struct User {
                #[aead(rename = "yrs")]
                age: u32,
            }
        });

        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::entry(&mut __map, "yrs")),
        );
        assert_lacks(&out, quote!("age"));
    }

    #[test]
    fn tuple_fields_are_keyed_by_index() {
        let out = expand(parse_quote!(
            struct Pair(String, u32);
        ));

        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::entry(&mut __map, "0")),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::entry(&mut __map, "1")),
        );
    }

    /// A passthrough field is lent to the sink that the entry sink's
    /// `passthrough` returns, never to the entry sink itself, so it is
    /// walked in the clear.
    #[rustfmt::skip]
    #[test]
    fn a_passthrough_field_is_stored_in_the_clear() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(passthrough)]
                tenant: String,
                ssn: String,
            }
        });

        assert_contains(
            &out,
            quote!(::core::result::Result::and_then(
                ::recipher_aead::plaintext::TakesPassthrough::passthrough(__entry),
                |__passthrough| ::recipher_aead::EncryptRef::visit_ref(&self.tenant, __passthrough),
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(self.ssn, __entry)),
        );
    }

    /// A passthrough field is lent in place in the by-value walk too, so a
    /// `Drop` type needs no `take` on it and the receiver stays immutable.
    #[rustfmt::skip]
    #[test]
    fn a_passthrough_field_is_lent_without_taking_it() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(passthrough)]
                tenant: String,
                ssn: String,
            }
        });

        assert_contains(
            &out,
            quote!(::core::result::Result::and_then(
                ::recipher_aead::plaintext::TakesPassthrough::passthrough(__entry),
                |__passthrough| ::recipher_aead::EncryptRef::visit_ref(&self.tenant, __passthrough),
            )),
        );
        assert_lacks(&out, quote!(::core::mem::take));
        assert_lacks(&out, quote!(mut self));
    }

    /// A skipped field contributes nothing: no entry, and it is not counted
    /// in the map's length hint. It is not discarded either; it was never
    /// part of the walk.
    #[test]
    fn a_skipped_field_has_no_entry() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(skip)]
                id: u64,
                ssn: String,
            }
        });

        assert_lacks(&out, quote!("id"));
        assert_lacks(&out, quote!(self.id));
        assert_contains(
            &out,
            quote!(::recipher_aead::plaintext::TakesMap::map(
                __sink,
                ::core::option::Option::Some(1usize)
            )),
        );
    }

    /// `take` is for a struct with a `Drop` impl, which cannot be
    /// destructured: the value is swapped out for its default instead, in
    /// the walk and in the discard.
    #[test]
    fn a_taken_field_is_swapped_for_its_default() {
        let out = expand(parse_quote! {
            struct Secret {
                #[aead(take)]
                token: String,
            }
        });

        assert_contains(&out, quote!(mut self, __sink: __S));
        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(
                ::core::mem::take(&mut self.token),
                __entry
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::plaintext::__private::discard_one(
                ::core::mem::take(&mut self.token)
            )),
        );
    }

    #[test]
    fn the_receiver_is_only_mutable_when_a_field_is_taken() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
            }
        });
        assert_lacks(&out, quote!(mut self));
    }

    /// A newtype adds nothing to the ciphertext: no map is opened, so wrapping
    /// an existing type does not break its stored values.
    #[test]
    fn newtype_delegates_to_its_inner_value() {
        let out = expand(parse_quote!(
            struct Wrapper(String);
        ));

        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(self.0, __sink)),
        );
        assert_lacks(&out, quote!(::recipher_aead::plaintext::TakesMap::map));

        let out = expand(parse_quote!(
            struct Token(#[aead(take)] String);
        ));
        assert_contains(
            &out,
            quote!(::recipher_aead::Encrypt::visit(
                ::core::mem::take(&mut self.0),
                __sink
            )),
        );
    }

    /// A field-less struct still opens and ends a map: the empty-map marker is
    /// authenticated, so even this binds its AAD.
    #[test]
    fn empty_struct_still_binds_its_aad() {
        let out = expand(parse_quote!(
            struct Marker {}
        ));

        assert_contains(
            &out,
            quote!(::recipher_aead::MapSink::end(
                ::recipher_aead::plaintext::TakesMap::map(__sink, ::core::option::Option::Some(0))?
            )),
        );
        assert_lacks(&out, quote!(::recipher_aead::MapSink::entry));
    }

    /// A fieldless enum is one fixed-width int leaf holding the
    /// discriminant.
    #[test]
    fn a_fieldless_enum_is_a_fixed_width_int_leaf() {
        let out = expand(parse_quote! {
            enum Status {
                Active,
                Suspended = 7,
            }
        });

        assert_contains(
            &out,
            quote!(Status::Active => ::recipher_aead::plaintext::TakesScalar::scalar(
                __sink,
                ::core::option::Option::None,
                ::recipher_aead::Physical::Int(::recipher_aead::Int::U32(0u32)),
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::Physical::Int(::recipher_aead::Int::U32(
                7u32
            ))),
        );
        assert_lacks(&out, quote!(::recipher_aead::Physical::Text));
    }

    /// What an absent value of the type is sealed as: a newtype's inner
    /// type's; a `u32` leaf for a fieldless enum; the default for a struct.
    /// The derive writes one impl of `EncryptNull`, for the type, and none
    /// for a borrow of it. A borrow takes the type's answer.
    #[test]
    fn sealed_null_follows_the_shape() {
        let out = expand(parse_quote!(
            struct Age(u32);
        ));
        assert_contains(
            &out,
            quote!(
                impl ::recipher_aead::EncryptNull for Age
                where
                    u32: ::recipher_aead::EncryptNull
                {
                    const SEALED_NULL: ::recipher_aead::SealedNull =
                        <u32 as ::recipher_aead::EncryptNull>::SEALED_NULL;
                }
            ),
        );
        assert_lacks(&out, quote!(EncryptNull for &));

        let out = expand(parse_quote! {
            enum Status {
                Active,
            }
        });
        assert_contains(
            &out,
            quote!(
                const SEALED_NULL: ::recipher_aead::SealedNull =
                    ::recipher_aead::ValueKind::UInt32.sealed_null();
            ),
        );

        let out = expand(parse_quote! {
            struct User {
                id: u32,
            }
        });
        assert_contains(&out, quote!(impl ::recipher_aead::EncryptNull for User {}));
        assert_lacks(&out, quote!(const SEALED_NULL));
    }

    /// A generic newtype bounds its inner type on `EncryptNull`, and on
    /// nothing else. So the impl holds for the by-reference impl too, whose
    /// parameter is bounded on `EncryptRef` and not on `Encrypt`.
    #[test]
    fn a_generic_newtype_bounds_only_its_inner_type_on_encrypt_null() {
        let out = expand(parse_quote!(
            struct Wrapper<T>(Vec<T>);
        ));
        assert_contains(
            &out,
            quote!(
                impl<T> ::recipher_aead::EncryptNull for Wrapper<T>
                where
                    Vec<T>: ::recipher_aead::EncryptNull
            ),
        );
    }

    /// A recursive newtype keeps the default `SEALED_NULL` rather than name its
    /// own constant in a cycle, whether it names itself or says so with
    /// `#[aead(recursive)]`.
    #[test]
    fn a_recursive_newtype_declares_no_sealed_null() {
        for input in [
            parse_quote!(
                struct Wrapped(Option<Box<Wrapped>>);
            ),
            parse_quote!(
                #[aead(recursive)]
                struct Even(Option<Box<Odd>>);
            ),
        ] {
            assert_lacks(&expand(input), quote!(const SEALED_NULL));
        }
    }

    /// Serde-style: bounding the parameter rather than each field's type lets a
    /// field of type `Vec<T>` pick up `Vec<T>: Encrypt` from the blanket
    /// impl. The by-reference impl bounds the parameter by reference, and its
    /// lifetimes outlive the borrow.
    #[test]
    fn type_parameters_gain_a_plaintext_bound_by_value_and_by_reference() {
        let out = expand(parse_quote! {
            struct Holder<'a, T> {
                value: T,
                label: &'a str,
            }
        });

        assert_contains(&out, quote!(impl<'a, T: ::recipher_aead::Encrypt>));
        assert_contains(&out, quote!(for Holder<'a, T>));
        assert_contains(&out, quote!(impl<'__r, 'a, T>));
        assert_contains(&out, quote!(T: ::recipher_aead::EncryptRef));
        assert_lacks(&out, quote!('a: '__r));
        assert_contains(&out, quote!(for &'__r Holder<'a, T>));
    }

    /// A passthrough field is lent, never walked by value: a parameter only
    /// it names is bounded on `EncryptRef` alone, one a walked field names
    /// too on both, and one only a skipped field names keeps `Encrypt`.
    #[test]
    fn a_parameter_a_passthrough_field_names_is_bounded_by_reference() {
        let out = expand(parse_quote! {
            struct Row<P, B, W, S> {
                #[aead(passthrough)]
                tag: Vec<P>,
                #[aead(passthrough)]
                both: B,
                value: Option<B>,
                walked: W,
                #[aead(skip)]
                skipped: S,
            }
        });

        assert_contains(
            &out,
            quote!(impl<
                P: ::recipher_aead::EncryptRef,
                B: ::recipher_aead::Encrypt + ::recipher_aead::EncryptRef,
                W: ::recipher_aead::Encrypt,
                S: ::recipher_aead::Encrypt
            > ::recipher_aead::Encrypt for Row<P, B, W, S>),
        );
    }

    /// A passthrough field is cleartext by contract and was only lent, so a
    /// failed walk leaves it to drop rather than discarding it by value.
    #[test]
    fn a_passthrough_field_is_not_discarded_on_failure() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(passthrough)]
                tenant: String,
                ssn: String,
            }
        });

        assert_lacks(
            &out,
            quote!(::recipher_aead::plaintext::__private::discard_one(
                self.tenant
            )),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::plaintext::__private::discard_one(self.ssn)),
        );
    }

    /// The `crate` attribute has to redirect *every* generated path, or the
    /// expansion half-references a crate the caller may not depend on.
    #[test]
    fn crate_attribute_redirects_every_path() {
        let out = expand(parse_quote! {
            #[aead(crate = "::vitaminc::aead")]
            struct User {
                name: String,
            }
        });

        assert_contains(&out, quote!(::vitaminc::aead::Encrypt for User));
        assert_contains(&out, quote!(::vitaminc::aead::MapSink::entry));
        assert_contains(
            &out,
            quote!(::vitaminc::aead::plaintext::__private::discard_one),
        );
        assert!(
            !out.contains("recipher_aead"),
            "expansion still references the default crate path:\n{out}"
        );
    }

    /// A struct's depth is one more than its deepest walked field's, and a
    /// type with no generic parameters is checked by a named `const` item,
    /// which `cargo check` evaluates.
    #[test]
    fn a_struct_declares_its_depth_and_checks_it_at_compile_time() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
                #[aead(passthrough)]
                tenant: Vec<u32>,
                #[aead(skip)]
                cached: Vec<Vec<u32>>,
            }
        });

        let depth = quote!(::recipher_aead::plaintext::depth);
        assert_contains(
            &out,
            quote!(const DEPTH: ::core::option::Option<usize> = #depth::container(
                #depth::max(
                    #depth::max(#depth::SCALAR, <String as ::recipher_aead::Encrypt>::DEPTH),
                    #depth::passthrough(<Vec<u32> as ::recipher_aead::EncryptRef>::REF_DEPTH)
                )
            );),
        );
        assert_contains(
            &out,
            quote!(<String as ::recipher_aead::EncryptRef>::REF_DEPTH),
        );
        assert_lacks(&out, quote!(Vec<Vec<u32>>));
        assert_contains(
            &out,
            quote!(#depth::within_limit(<User as ::recipher_aead::Encrypt>::DEPTH)),
        );
        assert_contains(
            &out,
            quote!(#depth::within_limit(<&'static User as ::recipher_aead::Encrypt>::DEPTH)),
        );
        assert!(
            out.contains("const _ : () = { :: core :: assert !"),
            "{out}"
        );
        assert!(!out.contains("const {"), "{out}");

        // A type with only lifetime parameters is checked where it is
        // defined too, at `'static`.
        let out = expand(parse_quote! {
            struct Row<'a, 'b: 'a> {
                name: &'a str,
                tags: Vec<&'b str>,
            }
        });
        assert_contains(
            &out,
            quote!(#depth::within_limit(<Row<'static, 'static> as ::recipher_aead::Encrypt>::DEPTH)),
        );
        assert_contains(
            &out,
            quote!(#depth::within_limit(<&'static Row<'static, 'static> as ::recipher_aead::Encrypt>::DEPTH)),
        );
        assert!(!out.contains("const {"), "{out}");
    }

    /// A generic type's depth is known only at a concrete type, so it is
    /// checked inside `visit`, where it is monomorphized.
    #[test]
    fn a_generic_type_is_checked_where_it_is_used() {
        let out = expand(parse_quote! {
            struct Holder<T> {
                value: T,
            }
        });

        assert!(out.contains("const {"), "{out}");
        assert_contains(
            &out,
            quote!(::recipher_aead::plaintext::depth::within_limit(
                <Self as ::recipher_aead::Encrypt>::DEPTH
            )),
        );
        assert_lacks(&out, quote!(const _: ()));
    }

    /// A type that names itself, directly or as `Self`, has no fixed depth,
    /// and naming its own `DEPTH` would be a cycle, so it declares none.
    /// `#[aead(recursive)]` says the same for mutual recursion.
    #[test]
    fn a_recursive_type_declares_no_depth() {
        for input in [
            parse_quote!(
                struct Tree {
                    children: Vec<Tree>,
                }
            ),
            parse_quote!(
                struct List {
                    tail: Option<Vec<Self>>,
                }
            ),
            parse_quote!(
                struct Wrapped(Vec<Wrapped>);
            ),
            // Named inside a tuple or an array, the type sits in a
            // delimited group of tokens, which is searched too.
            parse_quote!(
                struct Pair {
                    pair: (u32, Vec<Pair>),
                }
            ),
            parse_quote!(
                struct Fixed {
                    items: [Option<Box<Self>>; 2],
                }
            ),
            parse_quote!(
                #[aead(recursive)]
                struct Even {
                    next: Vec<Odd>,
                }
            ),
        ] {
            let out = expand(input);
            assert_lacks(&out, quote!(const DEPTH));
            assert_lacks(&out, quote!(within_limit));
        }

        // Another type with the same name, reached through a path, is not
        // recursion: its depth is fixed and checked as any other.
        let out = expand(parse_quote! {
            struct User {
                id: u32,
                inner: legacy::User,
            }
        });
        assert_contains(
            &out,
            quote!(<legacy::User as ::recipher_aead::Encrypt>::DEPTH),
        );
        assert_contains(&out, quote!(within_limit));

        // A skipped field is not walked, so naming the type there is no
        // recursion.
        let out = expand(parse_quote! {
            struct Cached {
                value: u32,
                #[aead(skip)]
                previous: Option<Box<Cached>>,
            }
        });
        assert_contains(&out, quote!(const DEPTH));
    }

    #[test]
    fn unknown_attributes_are_rejected() {
        let err = derive(parse_quote! {
            #[aead(bogus = "x")]
            struct User {
                name: String,
            }
        })
        .expect_err("unknown container attribute should be rejected");
        assert!(err.to_string().contains("unsupported container attribute"));

        let err = derive(parse_quote! {
            struct User {
                #[aead(bogus = "x")]
                name: String,
            }
        })
        .expect_err("unknown field attribute should be rejected");
        assert!(err.to_string().contains("unsupported field attribute"));

        let err = derive(parse_quote! {
            enum Status {
                #[aead(skip)]
                Active,
            }
        })
        .expect_err("a variant attribute should be rejected");
        assert!(err.to_string().contains("variants take no"));
    }
}
