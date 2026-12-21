//! Names for the generic parameters and the bindings that the derives
//! write.
//!
//! A derive writes generic parameters of its own, such as the plaintext
//! type `__P` of a `DecryptSource<__P>` impl and the lifetime `'__source`
//! of an encryption. The code of the input is in the scope of each of them:
//! its generics, its field types, and its attributes. So each one has a
//! name that no identifier of the input has. Otherwise a parameter of the
//! input with the same name is declared twice (E0403, E0496). A type alias
//! of the same name in a field type would also name the derive's parameter.
//!
//! The path of `#[stash(crate = "..")]` is in the scope of each parameter
//! too: the derive writes `T: krate::__private::JsonQueries`. The path is a
//! string literal, so its identifiers are not tokens of the input. So
//! [`Names::of`] takes the path, and a parameter has a name that no
//! identifier of the path has either.
//!
//! A derive also binds names in patterns: the parameters of its functions
//! and closures, and its `let` and `match` bindings, such as `__context`
//! and `__source`. Such a name is not a new binding when an item of the
//! same name is in scope. That item can be any of these:
//!
//! - a constant or a static;
//! - a unit struct or a unit variant;
//! - a const parameter.
//!
//! A plain `__context` then names that item, or the compiler refuses it.
//! So a binding also has a name that no identifier of the input has. This
//! covers a const parameter of the input, as in
//! `struct Record<const __context: usize>`. It also covers a constant that
//! the input names.
//!
//! A constant in scope at the derive that the input does not name can still
//! take the place of a binding. `Span::mixed_site()` does not prevent this.
//! For that span, the compiler still finds a constant or a const parameter
//! in scope at the derive. It does the same for a binding of
//! `macro_rules!`.
//!
//! Such a constant would need a name that a derive binds, such as
//! `__context`. The bindings start with `__`, or are words in lower case,
//! such as `context`. The naming lints of Rust warn about a constant with
//! such a name. So this case is left open.
//!
//! `recipher-derive` has a copy of this module, in
//! `packages/recipher-derive/src/names.rs`. One proc-macro crate cannot
//! export a helper to another, so each crate has its own copy. Keep the rule
//! of the two copies the same. A test of this crate runs the same inputs
//! through both copies, and fails when the names that they pick differ.
//! This copy also has [`Names::indexed`], for the binding of each field.

use std::collections::HashSet;

use proc_macro2::{Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::DeriveInput;

/// The identifiers of the input, from which a derive picks the names of
/// its own parameters.
#[cfg_attr(test, derive(Debug))]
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
            .unwrap_or_else(|| unreachable!("a finite input leaves a number free"))
    }

    /// A type parameter or a binding named `base`, or `base` with a number
    /// after it. A binding is the parameter of a function or a closure, or
    /// a `let` or `match` binding. The rule is the same for both: no
    /// identifier of the input has the name, whatever it names.
    pub(crate) fn ident(&self, base: &str) -> syn::Ident {
        syn::Ident::new(&self.unused(base), Span::call_site())
    }

    /// The binding of the item at `index`, such as `__field_0` for the
    /// base `__field`. When an identifier of the input starts with
    /// `__field_`, a number goes before the `_`, as in `__field1_0`. A number
    /// after the index could give the binding of another index.
    pub(crate) fn indexed(&self, base: &str, index: usize) -> syn::Ident {
        let prefix = (0..)
            .map(|n| match n {
                0 => format!("{base}_"),
                n => format!("{base}{n}_"),
            })
            .find(|prefix| !self.taken.iter().any(|name| name.starts_with(prefix)))
            .unwrap_or_else(|| unreachable!("a finite input leaves a number free"));
        syn::Ident::new(&format!("{prefix}{index}"), Span::call_site())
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
            &parse_quote!(::stack_encrypt),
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
            &parse_quote!(::stack_encrypt),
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
                struct Record<const __context: usize>([u8; __context]);
            ),
            &parse_quote!(::stack_encrypt),
        );

        assert_eq!(
            names.ident("__context"),
            "__context1",
            "a const parameter should take the name of a binding"
        );
        assert_eq!(
            names.ident("__source"),
            "__source",
            "a name that the input does not use should be kept"
        );
    }

    #[test]
    fn an_indexed_binding_takes_a_number_before_its_index() {
        let free = Names::of(
            &parse_quote!(
                struct Record(u32);
            ),
            &parse_quote!(::stack_encrypt),
        );
        let taken = Names::of(
            &parse_quote!(
                struct Record<const __field_1: usize>([u8; __field_1]);
            ),
            &parse_quote!(::stack_encrypt),
        );

        assert_eq!(
            free.indexed("__field", 1),
            "__field_1",
            "the base should be free"
        );
        assert_eq!(
            taken.indexed("__field", 1),
            "__field1_1",
            "a const parameter that starts with the prefix should take it"
        );
        assert_eq!(
            taken.indexed("__field", 11),
            "__field1_11",
            "every index should take the new prefix"
        );
    }

    #[test]
    fn a_raw_identifier_takes_the_name_without_its_prefix() {
        let names = Names::of(
            &parse_quote!(
                struct Wrapper<r#__R>(r#__R);
            ),
            &parse_quote!(::stack_encrypt),
        );

        assert_eq!(names.ident("__R"), "__R1", "`r#__R` should take `__R`");
    }

    #[test]
    fn a_lifetime_inside_a_field_type_is_taken() {
        let names = Names::of(
            &parse_quote!(
                struct Callback(for<'__s> fn(&'__s str));
            ),
            &parse_quote!(::stack_encrypt),
        );

        assert_eq!(
            names.lifetime("__s").to_string(),
            "'__s1",
            "a lifetime bound inside a field type should be taken"
        );
    }

    #[test]
    fn a_name_in_the_crate_path_gets_a_number() {
        let names = Names::of(
            &parse_quote!(
                struct Record(u32);
            ),
            &parse_quote!(T),
        );

        assert_eq!(
            names.ident("T"),
            "T1",
            "an identifier of the crate path should take a name"
        );
    }

    /// The copy of this module in `recipher-derive` picks the same names
    /// for the same inputs.
    #[test]
    fn the_copy_in_recipher_derive_picks_the_same_names() {
        use crate::recipher_names;

        let cases: [(DeriveInput, syn::Path); 6] = [
            (
                parse_quote!(
                    struct Email(String);
                ),
                parse_quote!(::stack_encrypt),
            ),
            (
                parse_quote!(
                    struct Wrapper<'__r, __S, const __S1: usize>([__R; __S1], &'__r __S);
                ),
                parse_quote!(::stack_encrypt),
            ),
            (
                parse_quote!(
                    struct Record<const __context: usize>([u8; __context]);
                ),
                parse_quote!(::stack_encrypt),
            ),
            (
                parse_quote!(
                    struct Wrapper<r#__R>(r#__R);
                ),
                parse_quote!(::stack_encrypt),
            ),
            (
                parse_quote!(
                    struct Callback(for<'__s> fn(&'__s str));
                ),
                parse_quote!(::stack_encrypt),
            ),
            (
                parse_quote!(
                    struct Record(u32);
                ),
                parse_quote!(T::__S),
            ),
        ];
        for (input, krate) in &cases {
            let ours = Names::of(input, krate);
            let theirs = recipher_names::Names::of(input, krate);
            let input = input.to_token_stream();
            for base in ["__S", "__S1", "__R", "__context", "__source", "T"] {
                assert_eq!(
                    ours.ident(base),
                    theirs.ident(base),
                    "both copies should pick the same name for `{base}` in `{input}`"
                );
            }
            for base in ["__r", "__s"] {
                assert_eq!(
                    ours.lifetime(base).to_string(),
                    theirs.lifetime(base).to_string(),
                    "both copies should pick the same lifetime for `'{base}` in `{input}`"
                );
            }
        }
    }
}
