//! `segment!`: one segment of a path, checked when the program compiles.
//!
//! `stack_encrypt::segment!` passes `$crate` and its own input here, so the
//! expansion names `stack-encrypt` however the caller reaches it.
//!
//! The literal is refused here when it is empty. A segment is any other
//! text. The rule of the key descriptor
//! ([`is_plain_segment`](crate::attrs::is_plain_segment)) is not applied
//! here: the descriptor escapes a segment that the rule does not allow. The
//! derive still applies that rule to its own attributes.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::quote;
use syn::LitStr;

/// The expansion of `segment_with_crate!($crate; "text")`.
pub(crate) fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let mut tokens = input.into_iter();
    let mut krate = TokenStream::new();
    for token in tokens.by_ref() {
        match &token {
            TokenTree::Punct(punct) if punct.as_char() == ';' => break,
            // A `$crate` passed through a declarative macro can arrive
            // wrapped in an undelimited group.
            TokenTree::Group(group) if group.delimiter() == Delimiter::None => {
                krate.extend(group.stream());
            }
            _ => krate.extend([token]),
        }
    }
    let text: LitStr = syn::parse2(tokens.collect()).map_err(|error| {
        syn::Error::new(
            error.span(),
            "`segment!` takes one string literal, such as `segment!(\"users\")`",
        )
    })?;
    if text.value().is_empty() {
        return Err(syn::Error::new(
            text.span(),
            "a path segment cannot be empty: name the data, such as `segment!(\"users\")`",
        ));
    }
    Ok(quote! {
        #krate::context::PathSegment::__checked(#krate::nonempty!(#text))
    })
}
