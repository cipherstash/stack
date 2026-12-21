//! A `None` stores no document. A `JsonDocument` is a document, so it is
//! not encrypted from an `Option`. The rule is the same under the default
//! options and under the options of the caller. A `Vec` of documents is not
//! encrypted from a `Vec` of `Option`s either. An `Option<JsonDocument>`
//! takes an `Option`.

use stack_encrypt::context::PathSegment;
use stack_encrypt::index::json::{JsonDocument, JsonOptions, JsonPlaintext};
use stack_encrypt::target::{DeclaredJsonTarget, DeclaredTarget};

type Column = (PathSegment, (PathSegment, ()));

fn default_options() {
    let _ = <JsonDocument as DeclaredTarget<Option<JsonPlaintext>, Column>>::declaration();
}

fn options_of_the_caller() {
    let _ = <JsonDocument as DeclaredJsonTarget<Option<serde_json::Value>, Column>>::json_declaration(
        JsonOptions::new(),
    );
}

fn each_element() {
    let _ = <Vec<JsonDocument> as DeclaredTarget<Vec<Option<JsonPlaintext>>, Column>>::declaration();
}

fn main() {}
