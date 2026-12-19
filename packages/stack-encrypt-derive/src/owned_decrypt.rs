//! Emit an owned `DecryptSource` declaration, and `DecryptField`, so the
//! record can be a field of another record.
//!
//! Decryption follows the same layout as the owned encryption:
//!
//! - A `struct = ..` record opens each field through the field type's
//!   `DecryptField`. Each field opens under its context, extended by the
//!   caller's context if there is one. The passthrough fields are moved back
//!   into the plaintext.
//! - A `plaintext = T` record opens its one recoverable field under the
//!   context the caller supplies. A `context_field` record opens it under the
//!   context it stores, once that context has passed the caller's check.
use crate::owned_encrypt::{encrypt_input, spanned_predicate, threaded_input};
use crate::shape::{check, struct_literal_path, trait_impl, zip_wiping, Field, Record};
use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{parse_quote, DeriveInput, Member, Result, Type};

pub(crate) fn derive(input: DeriveInput) -> Result<TokenStream> {
    let record = Record::parse(&input)?;
    let krate = &record.krate;
    let name = &input.ident;
    let explicit = record.fields.iter().any(|f| f.decrypt);
    // Each group recovers one plaintext, or one plaintext field. `None` means
    // the whole value.
    let groups: Vec<(Option<&Member>, Vec<&Field>)> = if explicit {
        let opened: Vec<&Field> = record.fields.iter().filter(|f| f.decrypt).collect();
        if record.by_field {
            opened.into_iter().map(|f| (f.from(), vec![f])).collect()
        } else {
            if opened.len() > 1 {
                return Err(syn::Error::new_spanned(
                    name,
                    "several fields are marked `decrypt` but the record is one value: one plaintext \
                     cannot be recovered from two fields. Mark only the ciphertext field, or encrypt \
                     a struct field by field with `#[stash(struct = ..)]`.",
                ));
            }
            vec![(None, opened)]
        }
    } else if record.by_field {
        record
            .derived()
            .into_iter()
            .map(|f| (f.from(), vec![f]))
            .collect()
    } else {
        vec![(None, record.derived())]
    };
    let checks = if explicit {
        TokenStream::new()
    } else {
        let checks = groups
            .iter()
            .map(|(from, fields)| check(&record, name, *from, fields));
        quote!(#(#checks)*)
    };
    let (definition_check, body_check) = if input.generics.params.is_empty() {
        (quote!(const _: () = { #checks };), TokenStream::new())
    } else {
        (TokenStream::new(), quote!(let () = const { #checks };))
    };

    let input_type = decrypt_input(&record);
    let written = &record.written;
    let p = &written.plaintext;
    let ctx = &written.field_context;
    let k = &written.key_source;
    let context = &written.context;
    let context_arg = &written.given_context;
    let (plaintexts, generic) = record.sources(parse_quote!(#p));
    let mut impls = Vec::new();
    for plaintext in plaintexts {
        let mut generics = input.generics.clone();
        if generic {
            generics.params.push(parse_quote!(#p));
        }
        let predicates = &mut generics.make_where_clause().predicates;
        predicates.push(parse_quote!(Self: 'static));
        if generic {
            predicates.push(parse_quote!(#p: #krate::__private::Zeroize + 'static));
        }
        let body = if record.by_field {
            struct_body(&record, &plaintext, &groups, explicit)?
        } else {
            value_body(
                &record,
                &plaintext,
                &groups[0].1,
                explicit,
                generic,
                predicates,
            )
        };
        impls.push(trait_impl(
            &input,
            &generics,
            quote!(#krate::__private::DecryptSource<#plaintext>),
            quote! {
                type ContextInput = #input_type;
                fn decryption<#k: 'static>(self, #context: Self::ContextInput) -> #krate::__private::Decryption<#plaintext, #k> {
                    #body_check #body
                }
            },
        ));
        if !generic {
            impls.push(protected(&input, &record, &plaintext));
        }
    }

    // `DecryptField`: as a field of another record, this record opens
    // through its own `DecryptSource`, under the context that record gives
    // the field.
    let mut generics = input.generics.clone();
    generics
        .params
        .push(parse_quote!(#p: #krate::__private::Zeroize));
    generics.params.push(parse_quote!(#ctx));
    let predicates = &mut generics.make_where_clause().predicates;
    predicates.push(parse_quote!(Self: #krate::__private::DecryptSource<#p>));
    predicates.push(
        parse_quote!(#ctx: Into<<Self as #krate::__private::DecryptSource<#p>>::ContextInput>),
    );
    let field = trait_impl(
        &input,
        &generics,
        quote!(#krate::__private::DecryptField<#p, #ctx>),
        quote! {
            fn decryption_field<#k: 'static>(self, #context_arg: #ctx) -> Option<#krate::__private::Decryption<#p, #k>> {
                Some(<Self as #krate::__private::DecryptSource<#p>>::decryption(self, #context_arg.into()))
            }
        },
    );
    Ok(quote!(#(#impls)* #field #definition_check))
}

/// The caller's input on the decrypt side. A `context_field` record takes a
/// check of the stored context. A `struct` record takes an extension. Any
/// other record takes the caller context the encrypt side required.
fn decrypt_input(record: &Record) -> Type {
    let krate = &record.krate;
    if record.parts.any() {
        let parts = record.parts_type(true);
        return if record.parts.caller_any() {
            parse_quote!(#krate::__private::RequiredContext<#parts>)
        } else {
            parse_quote!(#krate::__private::OptionalContext<#parts>)
        };
    }
    if let Some(field) = record.context_field() {
        let ty = &field.ty;
        parse_quote!(#krate::__private::ExpectedContext<#ty>)
    } else {
        encrypt_input(record)
    }
}

/// A `struct = ..` record. Each field opens under its context, extended by the
/// caller's context. The fields are zipped so that a field recovered before a
/// later field fails is wiped. The plaintext is then rebuilt, with the
/// passthrough fields moved back.
fn struct_body(
    record: &Record,
    plaintext: &Type,
    groups: &[(Option<&Member>, Vec<&Field>)],
    explicit: bool,
) -> Result<TokenStream> {
    let krate = &record.krate;
    let k = &record.written.key_source;
    let context = &record.written.context;
    let context_arg = &record.written.given_context;
    let error = &record.written.context_error;
    let literal = struct_literal_path(plaintext)?;
    let mut operations = Vec::new();
    for (index, (_, fields)) in groups.iter().enumerate() {
        let operation = if explicit {
            let field = fields[0];
            let ty = &field.ty;
            let member = &field.member;
            let own = record.context_expr(field);
            quote_spanned!(ty.span()=> <#ty as #krate::__private::DecryptSource<_>>::decryption::<#k>(self.#member, ::core::convert::Into::into(#own)))
        } else {
            let field = fields[0];
            let ty = &field.ty;
            let member = &field.member;
            let own = record.context_expr(field);
            quote_spanned!(ty.span()=> <#ty as #krate::__private::DecryptField<_, #krate::__private::CallerContext>>::decryption_field::<#k>(self.#member, #own).unwrap_or_else(|| #krate::__private::Decryption::failed(#krate::__private::Error::NotOpened)))
        };
        operations.push((operation, record.written.group_binding(index)));
    }
    let opened = groups
        .iter()
        .zip(&operations)
        .map(|((from, _), (_, local))| quote!(#from: #local));
    let carried = record
        .fields
        .iter()
        .filter(|f| f.is_passthrough())
        .map(|field| {
            let from = field.from().unwrap_or_else(|| unreachable!("a `from`"));
            let member = &field.member;
            quote!(#from: self.#member)
        });
    let output = quote!(#literal { #(#opened,)* #(#carried),* });
    // A field opened before a later field is refused is wiped, not dropped as
    // it is.
    let zipped = zip_wiping(operations, output);
    let declared = if record.parts.any() {
        // The stored parts are read from the row, and the caller's parts
        // are checked against them. A part the row stores and the caller
        // passes must agree. A part the caller alone supplies follows the
        // stored ones, as on encrypt.
        let mut stored = quote!(#krate::__private::StoredParts::none());
        if let Some(part) = &record.parts.stored_scope {
            let member = &part.member;
            stored = quote!(#stored.scope(::core::clone::Clone::clone(&self.#member)));
        }
        if let Some(part) = &record.parts.stored_bind {
            let member = &part.member;
            stored = quote!(#stored.bind(::core::clone::Clone::clone(&self.#member)));
        }
        quote! {
            let #context: #krate::__private::DeclaredContext =
                match #krate::__private::CheckedInput::checked(#context, #stored) {
                    ::core::result::Result::Ok(#context_arg) => #context_arg,
                    ::core::result::Result::Err(#error) => return #krate::__private::Decryption::failed(#error),
                };
        }
    } else {
        quote!(let #context: #krate::__private::DeclaredContext = ::core::convert::Into::into(#context);)
    };
    Ok(quote! {
        #declared
        #zipped
    })
}

/// A `plaintext = T` record. Its one recoverable field opens under the
/// required context. A `context_field` record first checks the context it
/// stores against the caller's expectation, and builds that context from it.
/// A record that is a field of a `struct = ..` record also opens under the
/// scopes and bindings of that record (`ExpectedContext::decryption_context`).
fn value_body(
    record: &Record,
    plaintext: &Type,
    fields: &[&Field],
    explicit: bool,
    generic: bool,
    predicates: &mut syn::punctuated::Punctuated<syn::WherePredicate, syn::Token![,]>,
) -> TokenStream {
    let krate = &record.krate;
    let k = &record.written.key_source;
    let threaded = threaded_input(record);
    let context = &record.written.context;
    let context_arg = &record.written.given_context;
    let error = &record.written.context_error;
    let stored = record.context_field().map(|field| {
        let member = &field.member;
        quote! {
            let #context = match #context.decryption_context(self.#member) {
                ::core::result::Result::Ok(#context_arg) => <#threaded as #krate::__private::AcceptsContext>::supplied(::core::convert::Into::into(#context_arg)),
                ::core::result::Result::Err(#error) => return #krate::__private::Decryption::failed(#error),
            };
        }
    });
    // In a generic impl, the where clause states, for each field, what the
    // body is checked against. A concrete impl reports the error at the field
    // alone.
    for field in fields.iter().filter(|_| generic) {
        let ty = &field.ty;
        if explicit {
            predicates.push(spanned_predicate(
                ty.span(),
                quote!(#ty: #krate::__private::DecryptSource<#plaintext>),
            ));
            predicates.push(spanned_predicate(
                ty.span(),
                quote!(#threaded: ::core::convert::Into<<#ty as #krate::__private::DecryptSource<#plaintext>>::ContextInput>),
            ));
        } else {
            predicates.push(spanned_predicate(
                ty.span(),
                quote!(#ty: #krate::__private::DecryptField<#plaintext, #threaded>),
            ));
        }
    }
    let operation = if explicit {
        let field = fields[0];
        let ty = &field.ty;
        let member = &field.member;
        quote_spanned!(ty.span()=> <#ty as #krate::__private::DecryptSource<#plaintext>>::decryption::<#k>(self.#member, ::core::convert::Into::into(#context)))
    } else {
        let calls: Vec<_> = fields
            .iter()
            .map(|field| {
                let ty = &field.ty;
                let member = &field.member;
                quote_spanned!(ty.span()=> <#ty as #krate::__private::DecryptField<#plaintext, #threaded>>::decryption_field::<#k>(self.#member, ::core::clone::Clone::clone(&#context)))
            })
            .collect();
        // Run every inspection before chaining them. A context error belongs
        // to the whole declaration, not to an `Option::or_else` closure.
        let locals: Vec<_> = (0..calls.len())
            .map(|n| record.written.candidate_binding(n))
            .collect();
        let bindings = calls
            .iter()
            .zip(&locals)
            .map(|(call, local)| quote!(let #local = #call;));
        let first = &locals[0];
        let rest = &locals[1..];
        quote!({ #(#bindings)* #first #(.or(#rest))* .unwrap_or_else(|| #krate::__private::Decryption::failed(#krate::__private::Error::NotOpened)) })
    };
    quote!(#stored #operation)
}

/// `DecryptSource<Protected<P>>`, so a caller can decrypt straight into a
/// `Protected` that wipes the plaintext when it is dropped:
/// `Protected::<User>::decrypt_from(record, &cipher)`. It takes the same
/// context input as `DecryptSource<P>`. A record generic over its plaintext
/// gets none, because its generic impl could already cover `Protected<_>`.
fn protected(input: &DeriveInput, record: &Record, plaintext: &Type) -> TokenStream {
    let krate = &record.krate;
    let k = &record.written.key_source;
    let context = &record.written.context;
    let mut generics = input.generics.clone();
    generics
        .make_where_clause()
        .predicates
        .push(parse_quote!(Self: #krate::__private::DecryptSource<#plaintext>));
    trait_impl(
        input,
        &generics,
        quote!(#krate::__private::DecryptSource<#krate::__private::Protected<#plaintext>>),
        quote! {
            type ContextInput = <Self as #krate::__private::DecryptSource<#plaintext>>::ContextInput;
            fn decryption<#k: 'static>(self, #context: Self::ContextInput) -> #krate::__private::Decryption<#krate::__private::Protected<#plaintext>, #k> {
                <Self as #krate::__private::DecryptSource<#plaintext>>::decryption::<#k>(self, #context)
                    .map(#krate::__private::Protected::new)
            }
        },
    )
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
    fn each_name_that_a_struct_decryption_writes_has_a_name_the_input_does_not_use() {
        let text = expand(parse_quote! {
            #[stash(struct = User, scope = "user", scope(id: u64))]
            struct Row<
                const __P: usize,
                const __Ctx: usize,
                const __K: usize,
                const __context: usize,
                const context: usize,
                const error: usize,
                const __group_0: usize,
                const __decryptable: usize,
            > {
                age: Age,
                email: Email,
            }
        });

        for fragment in [
            "__P1 : :: stack_encrypt :: __private :: Zeroize",
            "DecryptField < __P1 , __Ctx1 >",
            "fn decryption < __K1 : 'static > (self , __context1 :",
            "(self , context1 : __Ctx1)",
            "Ok (context1) => context1",
            "Err (error1)",
            "__group1_0",
            "let __decryptable1 : usize",
        ] {
            assert!(
                text.contains(fragment),
                "the expansion should write `{fragment}`: {text}"
            );
        }
    }

    #[test]
    fn each_name_that_a_plaintext_decryption_writes_has_a_name_the_input_does_not_use() {
        let text = expand(parse_quote! {
            struct Pair<const __candidate_0: usize> {
                c: Ciphertext,
                hm: Term,
            }
        });

        for fragment in ["let __candidate1_0 =", "let __candidate1_1 ="] {
            assert!(
                text.contains(fragment),
                "the expansion should write `{fragment}`: {text}"
            );
        }
    }
}
