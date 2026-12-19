//! Names for the generic parameters that the derives write.
//!
//! A derive writes generic parameters of its own, such as the type of the
//! sink in `visit<__S>` and the lifetime of a borrow in `&'__r Name`. The
//! code of the input is in the scope of each of them: its generics, its
//! field types, and its name. So each one has a name that no identifier of
//! the input has. Otherwise a parameter of the input with the same name is
//! declared twice (E0403, E0496). A type alias of the same name in a field
//! type would also name the derive's parameter.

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
    /// The identifiers of `input`: its attributes, its name, its generics,
    /// and its fields.
    pub(crate) fn of(input: &DeriveInput) -> Self {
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

    /// A type parameter named `base`, or `base` with a number after it.
    pub(crate) fn ty(&self, base: &str) -> syn::Ident {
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
        let names = Names::of(&parse_quote!(
            struct Email(String);
        ));

        assert_eq!(names.ty("__S"), "__S", "the base should be free");
        assert_eq!(
            names.lifetime("__r").to_string(),
            "'__r",
            "the base lifetime should be free"
        );
    }

    #[test]
    fn a_name_that_the_input_uses_anywhere_gets_a_number() {
        let names = Names::of(&parse_quote!(
            struct Wrapper<'__r, __S, const __S1: usize>([__R; __S1], &'__r __S);
        ));

        assert_eq!(
            names.ty("__S"),
            "__S2",
            "a type and a const parameter should both take a name"
        );
        assert_eq!(
            names.ty("__R"),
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
    fn a_raw_identifier_takes_the_name_without_its_prefix() {
        let names = Names::of(&parse_quote!(
            struct Wrapper<r#__R>(r#__R);
        ));

        assert_eq!(names.ty("__R"), "__R1", "`r#__R` should take `__R`");
    }

    #[test]
    fn a_lifetime_inside_a_field_type_is_taken() {
        let names = Names::of(&parse_quote!(
            struct Callback(for<'__s> fn(&'__s str));
        ));

        assert_eq!(
            names.lifetime("__s").to_string(),
            "'__s1",
            "a lifetime bound inside a field type should be taken"
        );
    }
}
