//! Names for the generic parameters and the bindings that the derives
//! write.
//!
//! A derive writes generic parameters of its own, such as the type of the
//! sink in `visit<__S>` and the lifetime of a borrow in `&'__r Name`. The
//! code of the input is in the scope of each of them: its generics, its
//! field types, and its name. So each one has a name that no identifier of
//! the input has. Otherwise a parameter of the input with the same name is
//! declared twice (E0403, E0496). A type alias of the same name in a field
//! type would also name the derive's parameter.
//!
//! The path of `#[aead(crate = "..")]` is in the scope of each parameter
//! too: the derive writes `__S: krate::plaintext::AnySink`. The path is a
//! string literal, so its identifiers are not tokens of the input. So
//! [`Names::of`] takes the path, and a parameter has a name that no
//! identifier of the path has either.
//!
//! A derive also binds names in patterns: the parameters of its functions
//! and closures, and its `let` and `match` bindings, such as `__sink` and
//! `__walk`. Such a name is not a new binding when an item of the same name
//! is in scope. That item can be any of these:
//!
//! - a constant or a static;
//! - a unit struct or a unit variant;
//! - a const parameter.
//!
//! A plain `__walk` then names that item, or the compiler refuses it. The
//! compiler refuses `mut __walk` too. So a binding also has a name that no
//! identifier of the input has. This covers a const parameter of the input,
//! as in `struct Bytes<const __walk: usize>([u8; __walk])`. It also covers
//! a constant that the input names.
//!
//! A constant in scope at the derive that the input does not name can still
//! take the place of a binding. `Span::mixed_site()` does not prevent this.
//! For that span, the compiler still finds a constant or a const parameter
//! in scope at the derive. It does the same for a binding of
//! `macro_rules!`.
//!
//! Such a constant would need a name that a derive binds, such as `__walk`.
//! The bindings start with `__` and are in lower case. The naming lints of
//! Rust warn about a constant with such a name. So this case is left open.
//!
//! `stack-encrypt-derive` has a copy of this module, in
//! `packages/stack-encrypt-derive/src/names.rs`. One proc-macro crate
//! cannot export a helper to another, so each crate has its own copy. Keep
//! the rule of the two copies the same.

use std::collections::HashSet;

use proc_macro2::{Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::DeriveInput;

/// The identifiers of the input, from which a derive picks the names of
/// its own parameters.
pub(crate) struct Names {
    /// Each identifier of the input, without its `r#`. The name of a
    /// lifetime is in it without its `'`.
    taken: HashSet<String>,
}

impl Names {
    /// The identifiers of `input`, and of `krate`, the path to the crate
    /// that the derived code names. The identifiers of `input` are in its
    /// attributes, its name, its generics, and its fields.
    pub(crate) fn of(input: &DeriveInput, krate: &syn::Path) -> Self {
        fn collect(tokens: TokenStream, taken: &mut HashSet<String>) {
            for token in tokens {
                match token {
                    TokenTree::Ident(ident) => {
                        taken.insert(ident.unraw().to_string());
                    }
                    TokenTree::Group(group) => collect(group.stream(), taken),
                    TokenTree::Punct(_) | TokenTree::Literal(_) => {}
                }
            }
        }
        let mut taken = HashSet::new();
        collect(input.to_token_stream(), &mut taken);
        collect(krate.to_token_stream(), &mut taken);
        Self { taken }
    }

    /// `base`, or `base` with the first number after it that the input
    /// does not use.
    fn unused(&self, base: &str) -> String {
        (0..)
            .map(|n| match n {
                0 => base.to_owned(),
                n => format!("{base}{n}"),
            })
            .find(|name| !self.taken.contains(name))
            .expect("a finite input leaves a number free")
    }

    /// A type parameter or a binding named `base`, or `base` with a number
    /// after it. A binding is the parameter of a function or a closure, or
    /// a `let` or `match` binding. The rule is the same for both: no
    /// identifier of the input has the name, whatever it names.
    pub(crate) fn ident(&self, base: &str) -> syn::Ident {
        syn::Ident::new(&self.unused(base), Span::call_site())
    }

    /// A lifetime named `'base`, or `'base` with a number after it.
    pub(crate) fn lifetime(&self, base: &str) -> syn::Lifetime {
        syn::Lifetime::new(&format!("'{}", self.unused(base)), Span::call_site())
    }
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;

    use super::*;

    #[test]
    fn a_name_that_the_input_does_not_use_is_kept() {
        let names = Names::of(
            &parse_quote!(
                struct Email(String);
            ),
            &parse_quote!(::recipher_aead),
        );

        assert_eq!(names.ident("__S"), "__S", "the base should be free");
        assert_eq!(
            names.lifetime("__r").to_string(),
            "'__r",
            "the base lifetime should be free"
        );
    }

    #[test]
    fn a_name_that_the_input_uses_anywhere_gets_a_number() {
        let names = Names::of(
            &parse_quote!(
                struct Wrapper<'__r, __S, const __S1: usize>([__R; __S1], &'__r __S);
            ),
            &parse_quote!(::recipher_aead),
        );

        assert_eq!(
            names.ident("__S"),
            "__S2",
            "a type and a const parameter should both take a name"
        );
        assert_eq!(
            names.ident("__R"),
            "__R1",
            "a name in a field type, such as a type alias, should be taken"
        );
        assert_eq!(
            names.lifetime("__r").to_string(),
            "'__r1",
            "a lifetime of the input should be taken"
        );
    }

    #[test]
    fn a_binding_takes_a_number_when_a_const_parameter_has_its_name() {
        let names = Names::of(
            &parse_quote!(
                struct Bytes<const __walk: usize>([u8; __walk]);
            ),
            &parse_quote!(::recipher_aead),
        );

        assert_eq!(
            names.ident("__walk"),
            "__walk1",
            "a const parameter should take the name of a binding"
        );
        assert_eq!(
            names.ident("__sink"),
            "__sink",
            "a name that the input does not use should be kept"
        );
    }

    #[test]
    fn a_name_in_the_crate_path_gets_a_number() {
        let names = Names::of(
            &parse_quote!(
                struct Email(String);
            ),
            &parse_quote!(__S::aead),
        );

        assert_eq!(
            names.ident("__S"),
            "__S1",
            "an identifier of the crate path should take a name"
        );
    }

    #[test]
    fn a_raw_identifier_takes_the_name_without_its_prefix() {
        let names = Names::of(
            &parse_quote!(
                struct Wrapper<r#__R>(r#__R);
            ),
            &parse_quote!(::recipher_aead),
        );

        assert_eq!(names.ident("__R"), "__R1", "`r#__R` should take `__R`");
    }

    #[test]
    fn a_lifetime_inside_a_field_type_is_taken() {
        let names = Names::of(
            &parse_quote!(
                struct Callback(for<'__s> fn(&'__s str));
            ),
            &parse_quote!(::recipher_aead),
        );

        assert_eq!(
            names.lifetime("__s").to_string(),
            "'__s1",
            "a lifetime bound inside a field type should be taken"
        );
    }
}
