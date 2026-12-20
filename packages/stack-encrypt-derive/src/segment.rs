//! `segment!`: one segment of a path, checked when the program compiles.
//!
//! `stack_encrypt::segment!` passes `$crate` and its own input here, so the
//! expansion names `stack-encrypt` however the caller reaches it.
//!
//! The literal is refused here when it breaks the rule of a segment
//! ([`refusal`]). The rule of the key descriptor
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
    if let Some(message) = refusal(&text.value()) {
        return Err(syn::Error::new(text.span(), message));
    }
    Ok(quote! {
        #krate::context::PathSegment::__checked(#krate::nonempty!(#text))
    })
}

/// The message that refuses `text`, or `None` when `text` is a path
/// segment.
///
/// This is a copy of the rule of `stack_encrypt::context::PathSegment`.
/// The data form of a declaration reads its segments with that rule. A
/// proc-macro crate cannot depend on the crate it serves, so the rule is
/// copied. The test below reads the fixture that the stack-encrypt test of
/// the rule reads, so the copy cannot drift from it.
fn refusal(text: &str) -> Option<&'static str> {
    if text.is_empty() {
        Some("a path segment cannot be empty: name the data, such as `segment!(\"users\")`")
    } else if text.chars().any(char::is_control) {
        Some(
            "a path segment cannot have a control character, such as a NUL byte, a tab, or a \
             newline",
        )
    } else if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        Some(
            "a path segment cannot begin or end with whitespace. A space inside it is allowed, \
             such as `segment!(\"first name\")`",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::refusal;

    /// The texts under `key` in the fixture that the stack-encrypt test of
    /// the rule reads.
    fn list(key: &str) -> Vec<String> {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../stack-encrypt/tests/fixtures/path_segments.json"
        ))
        .expect("the fixture should be JSON");
        let list: Vec<String> = fixture[key]
            .as_array()
            .unwrap_or_else(|| panic!("the fixture should have the list {key:?}"))
            .iter()
            .map(|text| text.as_str().expect("each entry should be text").to_owned())
            .collect();
        assert!(!list.is_empty(), "the list {key:?} should not be empty");
        list
    }

    #[test]
    fn takes_each_segment_of_the_shared_fixture() {
        for text in list("segments") {
            assert_eq!(refusal(&text), None, "{text:?} should be a segment");
        }
    }

    #[test]
    fn refuses_each_text_of_the_shared_fixture_that_is_not_a_segment() {
        for text in list("not_segments") {
            assert!(refusal(&text).is_some(), "{text:?} should not be a segment");
        }
    }

    #[test]
    fn takes_a_space_inside_a_segment() {
        assert_eq!(refusal("first name"), None);
    }

    #[test]
    fn takes_a_segment_that_begins_with_a_digit() {
        assert_eq!(refusal("2fa_secret"), None);
    }

    #[test]
    fn names_the_rule_that_the_text_breaks() {
        for (text, rule) in [
            ("", "cannot be empty"),
            ("a\0b", "control character"),
            ("a\tb", "control character"),
            ("a\nb", "control character"),
            (" name", "begin or end with whitespace"),
            ("name ", "begin or end with whitespace"),
        ] {
            let message = refusal(text).unwrap_or_else(|| panic!("{text:?} should be refused"));
            assert!(
                message.contains(rule),
                "the message for {text:?} should name the rule {rule:?}, got: {message}"
            );
        }
    }
}
