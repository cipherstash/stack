//! Expansion of the sink-based `#[derive(Decrypt)]`.
//!
//! A struct's target is a map sink with one slot per stored field. Its
//! `entry` looks the key up and hands back that field's own sink, so each
//! value is decoded by its own type; `end` builds the struct. For a field
//! that the map lacks, `end` asks the type of the field through
//! `Decrypt::missing_field`: `Option<T>` is `None`, and every other type
//! refuses. A newtype asks its inner type, so a newtype over an `Option`
//! is `None` too. The field sinks have different types, so `entry`
//! returns them as a chain of `Either`s. The two generated types are
//! hidden items beside the struct, with its visibility, because an
//! associated type of a public impl cannot name a private one (E0446).
//! The same rule means a field's type has to be at least as visible as
//! the struct, since the entry sink names it; a type that should stay
//! unreachable can be `pub` inside a private module.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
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
    let vis = &input.vis;

    // Every type parameter must itself be a target, serde-style, so a field
    // of type `Vec<T>` picks up `Vec<T>: Decrypt` from the blanket impl.
    let mut generics = input.generics.clone();
    for param in generics.type_params_mut() {
        param.bounds.push(parse_quote!(#krate::typed::Decrypt));
    }
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();
    // The generated items are declared with the struct's own generics, and
    // the bounds live on their impls, as for any generic type.
    let (decl_generics, _, decl_where) = input.generics.split_for_impl();
    // Uses every generic parameter at once, whatever its kind, without
    // owning anything: `fn() -> T` is covariant and carries no drop check,
    // where `PhantomData<T>` would make the sink own a `T`.
    let marker = quote!(::core::marker::PhantomData<fn() -> #name #ty_generics>);
    // The names that the generated functions bind: the input uses none of
    // them (`Names::ident`).
    let names = Names::of(&input, krate);
    let bindings = Bindings::of(&names);

    let expanded = match &shape {
        Shape::Enum(variants) => enum_target(krate, &input, variants, &bindings),
        Shape::Newtype(field) => {
            let inner = &field.ty;
            let Bindings { value, ty, key, .. } = &bindings;
            let wrap = format_ident!("__{name}DecryptWrap");
            quote! {
                #[doc(hidden)]
                #vis struct #wrap #decl_generics (#marker) #decl_where;

                #[automatically_derived]
                impl #impl_generics #krate::typed::Rewrap<#inner> for #wrap #ty_generics #where_clause {
                    type Output = #name #ty_generics;
                    fn rewrap(#value: #inner) -> ::core::result::Result<Self::Output, #krate::DecodeError> {
                        ::core::result::Result::Ok(#name(#value))
                    }
                }

                // Transparent, mirroring the `Encrypt` side: the inner
                // type's sink, with its result rewrapped.
                #[automatically_derived]
                impl #impl_generics #krate::typed::Decrypt for #name #ty_generics #where_clause {
                    type Sink = #krate::typed::Wrapped<
                        <#inner as #krate::typed::Decrypt>::Sink,
                        #wrap #ty_generics,
                    >;
                    fn reads_null(#ty: #krate::FixedType) -> bool {
                        <#inner as #krate::typed::Decrypt>::reads_null(#ty)
                    }
                    // A missing field of the newtype is decided by the
                    // inner type. So a newtype over an `Option` is `None`,
                    // as the `Option` is.
                    fn missing_field(
                        #key: &'static str,
                    ) -> ::core::result::Result<Self, #krate::DecodeError> {
                        <#inner as #krate::typed::Decrypt>::missing_field(#key)
                            .and_then(<#wrap #ty_generics as #krate::typed::Rewrap<#inner>>::rewrap)
                    }
                    fn sink() -> Self::Sink {
                        #krate::typed::Wrapped::new(<#inner as #krate::typed::Decrypt>::sink())
                    }
                }
            }
        }
        Shape::Map(fields) => map_target(krate, &input, fields, &marker, &bindings),
        Shape::Empty => map_target(krate, &input, &[], &marker, &bindings),
    };

    Ok(expanded)
}

/// The names that the generated functions bind: their parameters and their
/// `match` bindings. Each is the base name below, unless the input uses that
/// name (`Names::ident`).
struct Bindings {
    /// A decoded value: `__value`.
    value: syn::Ident,
    /// The type of a leaf: `__ty`.
    ty: syn::Ident,
    /// The key of a map entry: `__key`.
    key: syn::Ident,
    /// The integer of an enum's leaf: `__int`.
    int: syn::Ident,
}

impl Bindings {
    fn of(names: &Names) -> Self {
        Self {
            value: names.ident("__value"),
            ty: names.ident("__ty"),
            key: names.ident("__key"),
            int: names.ident("__int"),
        }
    }
}

fn map_target(
    krate: &syn::Path,
    input: &DeriveInput,
    fields: &[FieldInfo],
    marker: &TokenStream,
    bindings: &Bindings,
) -> TokenStream {
    // Not `key` and `value`: the closures below have locals of those names.
    let Bindings {
        value: value_arg,
        key: key_arg,
        ..
    } = bindings;
    let name = &input.ident;
    let vis = &input.vis;
    let expected = name.to_string();
    let mut generics = input.generics.clone();
    for param in generics.type_params_mut() {
        param.bounds.push(parse_quote!(#krate::typed::Decrypt));
    }
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();
    let (decl_generics, _, decl_where) = input.generics.split_for_impl();
    let sink = format_ident!("__{name}DecryptSink");
    let map = format_ident!("__{name}DecryptMap");
    // The lifetime of an entry sink: `'__s`, unless the input uses that
    // name. The field types are written inside its scope.
    let s = Names::of(input, krate).lifetime("__s");

    let stored: Vec<&FieldInfo> = fields.iter().filter(|field| field.stored()).collect();

    let slots = stored.iter().map(|field| {
        let local = &field.local;
        let ty = &field.ty;
        quote!(#local: ::core::option::Option<#ty>,)
    });
    let empty_slots = stored.iter().map(|field| {
        let local = &field.local;
        quote!(#local: ::core::option::Option::None,)
    });

    // One sink type per stored field, chained as `Either<S0, Either<S1, S2>>`
    // so `entry` has a single return type. The last field is the chain's
    // tail rather than a `Left` of its own.
    let field_sink = |field: &FieldInfo| {
        let ty = &field.ty;
        if field.passthrough {
            quote!(<#krate::typed::Passthrough<#ty, #krate::typed::Slot<#s, #ty>> as #krate::Sink>::Checked)
        } else {
            quote!(#krate::typed::Forward<
                <<#ty as #krate::typed::Decrypt>::Sink as #krate::Sink>::Checked,
                #krate::typed::Slot<#s, #ty>,
            >)
        }
    };
    let entry_ty = stored.iter().rev().fold(None, |tail, field| {
        let head = field_sink(field);
        Some(match tail {
            None => head,
            Some(tail) => quote!(#krate::typed::Either<#head, #tail>),
        })
    });
    // An empty struct hands out no entry sink at all; the type still has to
    // be named.
    let entry_ty = entry_ty.unwrap_or_else(|| quote!(#krate::typed::Nothing));

    let arms = stored.iter().enumerate().map(|(index, field)| {
        let key = &field.key;
        let local = &field.local;
        let ty = &field.ty;
        let build = if field.passthrough {
            // Nothing here is verified — no tag covers a passthrough entry
            // and nothing binds its key — so what comes back is untrusted
            // input, exactly as the column it came from is.
            quote!(#krate::Sink::checked(#krate::typed::Passthrough::<#ty, _>::new(
                #krate::typed::Slot(&mut self.#local),
            )))
        } else {
            // Spanned to the field's type, so "`Foo` does not implement
            // `Decrypt`" points at the field rather than at the derive.
            let sink = quote_spanned!(ty.span()=> <#ty as #krate::typed::Decrypt>::sink());
            quote!(#krate::typed::Forward(
                #krate::Sink::checked(#sink),
                #krate::typed::Slot(&mut self.#local),
            ))
        };
        let last = index + 1 == stored.len();
        let wrapped = (0..index).fold(
            if last {
                build
            } else {
                quote!(#krate::typed::Either::Left(#build))
            },
            |inner, _| quote!(#krate::typed::Either::Right(#inner)),
        );
        // The walk refuses a repeated key before any leaf is opened; this
        // catches a source that does not, rather than let last-wins
        // overwrite a field that has already been decoded.
        quote! {
            #key => {
                if self.#local.is_some() {
                    return ::core::result::Result::Err(#krate::DecodeError::duplicate_key(#key_arg));
                }
                ::core::result::Result::Ok(#wrapped)
            }
        }
    });

    let inits = fields.iter().map(|field| {
        let member = &field.member;
        let local = &field.local;
        let key = &field.key;
        let ty = &field.ty;
        if field.skip {
            quote!(#member: ::core::default::Default::default(),)
        } else {
            // The type of the field decides what a missing field is.
            // `Option<T>` is `None`, and every other type refuses with
            // `MissingField`. No tag covers which entries a stored map has.
            // So a missing entry is a matter of shape, not of tampering.
            quote!(#member: match self.#local {
                ::core::option::Option::Some(#value_arg) => #value_arg,
                ::core::option::Option::None => {
                    <#ty as #krate::typed::Decrypt>::missing_field(#key)?
                }
            },)
        }
    });

    quote! {
        #[doc(hidden)]
        #vis struct #sink #decl_generics (#marker) #decl_where;

        #[doc(hidden)]
        #vis struct #map #decl_generics #decl_where {
            #(#slots)*
            __marker: #marker,
        }

        #[automatically_derived]
        impl #impl_generics #krate::Sink for #sink #ty_generics #where_clause {
            type Ok = #name #ty_generics;
            type Error = #krate::DecodeError;
            type Checked = #krate::plaintext::Checked<Self, #krate::plaintext::MapOnly>;

            fn checked(self) -> Self::Checked {
                #krate::plaintext::Checked::refusing(self, |_| {
                    #krate::DecodeError::Expected(#expected)
                })
            }
        }

        #[automatically_derived]
        impl #impl_generics #krate::plaintext::TakesMap for #sink #ty_generics #where_clause {
            type Map = #map #ty_generics;

            fn map(
                self,
                _: ::core::option::Option<usize>,
            ) -> ::core::result::Result<Self::Map, Self::Error> {
                ::core::result::Result::Ok(#map {
                    #(#empty_slots)*
                    __marker: ::core::marker::PhantomData,
                })
            }
        }

        #[automatically_derived]
        #[allow(clippy::type_complexity)]
        impl #impl_generics #krate::MapSink for #map #ty_generics #where_clause {
            type Ok = #name #ty_generics;
            type Error = #krate::DecodeError;
            type Entry<#s>
                = #entry_ty
            where
                Self: #s;

            // Keys are matched, not positions: entry order in a stored
            // ciphertext is not authenticated, and it is what lets fields
            // have different types at all.
            fn entry(
                &mut self,
                #key_arg: &str,
            ) -> ::core::result::Result<Self::Entry<'_>, Self::Error> {
                match #key_arg {
                    #(#arms)*
                    // Unknown keys are refused rather than skipped: a
                    // skipped value is one nobody checked.
                    _ => ::core::result::Result::Err(#krate::DecodeError::unknown_key(#key_arg)),
                }
            }

            fn end(self) -> ::core::result::Result<Self::Ok, Self::Error> {
                ::core::result::Result::Ok(#name { #(#inits)* })
            }
        }

        #[automatically_derived]
        impl #impl_generics #krate::typed::Decrypt for #name #ty_generics #where_clause {
            type Sink = #sink #ty_generics;
            fn sink() -> Self::Sink {
                #sink(::core::marker::PhantomData)
            }
        }
    }
}

/// A fieldless enum reads one int leaf and matches its value against the
/// discriminants, whatever width the leaf was written at. Anything else,
/// a value that is no variant's included, is refused by the enum's name.
/// Going through `FromScalar` gives the enum its `Decrypt` through the
/// blanket impl.
fn enum_target(
    krate: &syn::Path,
    input: &DeriveInput,
    variants: &[VariantInfo],
    bindings: &Bindings,
) -> TokenStream {
    let Bindings { value, ty, int, .. } = bindings;
    let name = &input.ident;
    let expected = name.to_string();
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let arms = variants.iter().map(|variant| {
        let ident = &variant.ident;
        let discriminant = u128::from(variant.discriminant);
        quote! {
            ::core::option::Option::Some(#discriminant) => ::core::option::Option::Some(#name::#ident),
        }
    });
    quote! {
        #[automatically_derived]
        impl #impl_generics #krate::FromScalar for #name #ty_generics #where_clause {
            const EXPECTED: &'static str = #expected;
            // Its own `None`, even with no variant at zero to read.
            const NULL_TYPE: ::core::option::Option<#krate::FixedType> =
                #krate::FixedType::plain(#krate::Width::U32);

            fn from_scalar(
                #ty: ::core::option::Option<#krate::Logical>,
                #value: #krate::Physical<'_>,
            ) -> ::core::option::Option<Self> {
                match (#ty, #value) {
                    (::core::option::Option::None, #krate::Physical::Int(#int)) => {
                        match #krate::Int::to_u128(#int) {
                            #(#arms)*
                            _ => ::core::option::Option::None,
                        }
                    }
                    _ => ::core::option::Option::None,
                }
            }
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

    /// Entry order is not authenticated, so the decode matches the key and
    /// hands back that field's own sink — a positional decode would be wrong.
    #[rustfmt::skip]
    #[test]
    fn each_key_routes_to_its_own_field_sink() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
                age: u32,
            }
        });

        assert_contains(&out, quote!(struct __UserDecryptSink));
        assert_contains(&out, quote!(struct __UserDecryptMap));
        assert_contains(&out, quote!("name" =>));
        assert_contains(&out, quote!("age" =>));
        assert_contains(
            &out,
            quote!(::recipher_aead::typed::Either::Left(
                ::recipher_aead::typed::Forward(
                    ::recipher_aead::Sink::checked(<String as ::recipher_aead::typed::Decrypt>::sink()),
                    ::recipher_aead::typed::Slot(&mut self.__field_0),
                )
            )),
        );
        // The last field is the chain's tail.
        assert_contains(
            &out,
            quote!(::recipher_aead::typed::Either::Right(
                ::recipher_aead::typed::Forward(
                    ::recipher_aead::Sink::checked(<u32 as ::recipher_aead::typed::Decrypt>::sink()),
                    ::recipher_aead::typed::Slot(&mut self.__field_1),
                )
            )),
        );
        assert_contains(
            &out,
            quote!(type Entry<'__s> = ::recipher_aead::typed::Either<),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::typed::Forward<
                <<String as ::recipher_aead::typed::Decrypt>::Sink as ::recipher_aead::Sink>::Checked,
                ::recipher_aead::typed::Slot<'__s, String>,
            >,),
        );
    }

    /// The lifetime of an entry sink has a name that the input does not
    /// use. A struct with a lifetime named `'__s` gets `'__s1`, so the
    /// lifetime of the entry sink does not shadow it.
    #[rustfmt::skip]
    #[test]
    fn the_lifetime_of_an_entry_sink_has_a_name_the_input_does_not_use() {
        let out = expand(parse_quote! {
            struct Row<'__s> {
                name: String,
                #[aead(skip)]
                origin: ::core::marker::PhantomData<&'__s ()>,
            }
        });

        assert_contains(&out, quote!(type Entry<'__s1> =));
        assert_contains(&out, quote!(::recipher_aead::typed::Slot<'__s1, String>));
        assert_lacks(&out, quote!(type Entry<'__s>));
    }

    /// Each name that the generated functions bind has a name that the
    /// input does not use: `__value`, `__ty`, `__key`, and `__int`. A
    /// const parameter of the input with the same name would take the place
    /// of the binding.
    #[rustfmt::skip]
    #[test]
    fn each_name_that_a_function_binds_has_a_name_the_input_does_not_use() {
        let out = expand(parse_quote!(
            struct Chunk<const __key: usize, const __value: usize, const __ty: usize>([u8; __key]);
        ));
        assert_contains(&out, quote!(fn rewrap(__value1: [u8; __key])));
        assert_contains(&out, quote!(fn reads_null(__ty1: ::recipher_aead::FixedType) -> bool));
        assert_contains(&out, quote!(fn missing_field(__key1: &'static str,)));
        assert_lacks(&out, quote!(__key: &));

        let out = expand(parse_quote!(
            struct Row<const __key: usize, const __value: usize> { body: [u8; __key] }
        ));
        assert_contains(&out, quote!(fn entry(&mut self, __key1: &str,)));
        assert_contains(&out, quote!(::core::option::Option::Some(__value1) => __value1,));
        assert_lacks(&out, quote!(Some(__value) =>));

        let out = expand(parse_quote!(
            enum Level<const __ty: usize, const __value: usize, const __int: usize> { Low, High }
        ));
        assert_contains(&out, quote!(match (__ty1, __value1)));
        assert_contains(&out, quote!((::core::option::Option::None, ::recipher_aead::Physical::Int(__int1)) =>));
    }

    /// The type of the field decides what a missing field is, through its
    /// `Decrypt`, with the key of the field. The spelling of the type plays
    /// no part.
    #[test]
    fn a_missing_field_is_decided_by_the_type_of_the_field() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
                nickname: Option<String>,
            }
        });

        assert_contains(
            &out,
            quote!(name: match self.__field_0 {
                ::core::option::Option::Some(__value) => __value,
                ::core::option::Option::None => {
                    <String as ::recipher_aead::typed::Decrypt>::missing_field("name")?
                }
            }),
        );
        assert_contains(
            &out,
            quote!(<Option<String> as ::recipher_aead::typed::Decrypt>::missing_field("nickname")?),
        );
        assert_lacks(&out, quote!(DecodeError::MissingField));
    }

    /// Belt and braces over the walk's own duplicate rejection: last-wins
    /// would overwrite a field that has already been decoded.
    #[test]
    fn a_duplicate_key_is_refused() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
            }
        });

        assert_contains(&out, quote!(if self.__field_0.is_some()));
        assert_contains(
            &out,
            quote!(::recipher_aead::DecodeError::duplicate_key(__key)),
        );
    }

    /// Unknown keys are refused, not skipped: a skipped value is one nobody
    /// checked.
    #[test]
    fn an_unknown_key_is_refused() {
        let out = expand(parse_quote! {
            struct User {
                name: String,
            }
        });

        assert_contains(
            &out,
            quote!(::recipher_aead::DecodeError::unknown_key(__key)),
        );
    }

    /// A passthrough field is built through `Passthrough`, which only accepts a
    /// passthrough, and a sealed field through `Forward`, which refuses one.
    #[rustfmt::skip]
    #[test]
    fn a_passthrough_field_is_read_through_clear() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(passthrough)]
                tenant: String,
                ssn: String,
            }
        });

        assert_contains(
            &out,
            quote!(::recipher_aead::Sink::checked(::recipher_aead::typed::Passthrough::<String, _>::new(
                ::recipher_aead::typed::Slot(&mut self.__field_0),
            ))),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::typed::Forward(
                ::recipher_aead::Sink::checked(<String as ::recipher_aead::typed::Decrypt>::sink()),
                ::recipher_aead::typed::Slot(&mut self.__field_1),
            )),
        );
    }

    /// A skipped field has no slot and no key: it is rebuilt with `Default`.
    #[test]
    fn a_skipped_field_is_rebuilt_with_default() {
        let out = expand(parse_quote! {
            struct Row {
                #[aead(skip)]
                id: u64,
                ssn: String,
            }
        });

        assert_lacks(&out, quote!("id" =>));
        assert_lacks(&out, quote!(__field_0: ::core::option::Option<u64>));
        assert_contains(&out, quote!(id: ::core::default::Default::default()));
    }

    /// Mirrors the `Encrypt` side: a newtype decodes as its inner type and
    /// is rewrapped, so no map sink is involved.
    #[test]
    fn newtype_is_transparent() {
        let out = expand(parse_quote!(
            struct Wrapper(String);
        ));

        assert_contains(&out, quote!(struct __WrapperDecryptWrap));
        assert_contains(
            &out,
            quote!(type Sink = ::recipher_aead::typed::Wrapped<
                <String as ::recipher_aead::typed::Decrypt>::Sink,
                __WrapperDecryptWrap,
            >),
        );
        assert_contains(&out, quote!(::core::result::Result::Ok(Wrapper(__value))));
        assert_lacks(&out, quote!(struct __WrapperDecryptMap));
    }

    /// A newtype asks its inner type what a missing field of the newtype
    /// is, and rewraps the answer. So a newtype over an `Option` is `None`
    /// when the stored map lacks its field, as the `Option` is.
    #[test]
    fn a_newtype_forwards_a_missing_field_to_its_inner_type() {
        let out = expand(parse_quote!(
            struct Nickname(Option<String>);
        ));

        assert_contains(
            &out,
            quote!(
                fn missing_field(
                    __key: &'static str,
                ) -> ::core::result::Result<Self, ::recipher_aead::DecodeError> {
                    <Option<String> as ::recipher_aead::typed::Decrypt>::missing_field(__key)
                    .and_then(<__NicknameDecryptWrap as ::recipher_aead::typed::Rewrap<Option<String> >>::rewrap)
                }
            ),
        );
    }

    /// A field-less struct accepts only the empty map: any entry at all is a
    /// forgery attempt against a shape that has no fields to hold it.
    #[test]
    fn empty_struct_refuses_any_entry() {
        let out = expand(parse_quote!(
            struct Marker {}
        ));

        assert_contains(
            &out,
            quote!(type Entry<'__s> = ::recipher_aead::typed::Nothing),
        );
        assert_contains(
            &out,
            quote!(::recipher_aead::DecodeError::unknown_key(__key)),
        );
        assert_contains(&out, quote!(::core::result::Result::Ok(Marker {})));
    }

    /// A fieldless enum is a scalar target: one int leaf, matched against
    /// the discriminants, and its `Decrypt` comes from the blanket impl.
    #[test]
    fn a_fieldless_enum_is_a_scalar_target() {
        let out = expand(parse_quote! {
            enum Status {
                Active,
                Suspended = 7,
            }
        });

        assert_contains(&out, quote!(::recipher_aead::FromScalar for Status));
        assert_contains(&out, quote!(const EXPECTED: &'static str = "Status"));
        assert_contains(&out, quote!(::recipher_aead::Int::to_u128(__int)));
        assert_contains(
            &out,
            quote!(::core::option::Option::Some(0u128) => ::core::option::Option::Some(Status::Active)),
        );
        assert_contains(
            &out,
            quote!(::core::option::Option::Some(7u128) => ::core::option::Option::Some(Status::Suspended)),
        );
        assert_lacks(&out, quote!(typed::Decrypt for Status));
    }

    /// Every type parameter must itself be a target, and the generated
    /// items must use every parameter the struct declares.
    #[test]
    fn generic_parameters_are_bound_and_carried() {
        let out = expand(parse_quote! {
            struct Holder<'a, T, const N: usize> {
                value: T,
                bytes: [u8; N],
                tag: &'a str,
            }
        });

        assert_contains(
            &out,
            quote!(impl<'a, T: ::recipher_aead::typed::Decrypt, const N: usize>),
        );
        assert_contains(&out, quote!(fn() -> Holder<'a, T, N>));
        assert_contains(
            &out,
            quote!(struct __HolderDecryptMap<'a, T, const N: usize>),
        );
    }

    /// The generated items take the struct's visibility, since the impl's
    /// associated type names them.
    #[test]
    fn generated_items_take_the_structs_visibility() {
        let out = expand(parse_quote! {
            pub(crate) struct User {
                name: String,
            }
        });

        assert_contains(&out, quote!(pub(crate) struct __UserDecryptSink));
        assert_contains(&out, quote!(pub(crate) struct __UserDecryptMap));
    }

    #[test]
    fn crate_attribute_redirects_every_path() {
        let out = expand(parse_quote! {
            #[aead(crate = "::vitaminc::aead")]
            struct User {
                name: String,
            }
        });

        assert_contains(&out, quote!(::vitaminc::aead::typed::Decrypt for User));
        assert!(
            !out.contains("recipher_aead"),
            "expansion still references the default crate path:\n{out}"
        );
    }

    #[test]
    fn unknown_container_attribute_is_rejected() {
        let err = derive(parse_quote! {
            #[aead(bogus = "x")]
            struct User {
                name: String,
            }
        })
        .expect_err("unknown container attribute should be rejected");

        assert!(err.to_string().contains("unsupported container attribute"));
    }
}
