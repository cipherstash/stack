//! The Rust payload-bindings emitter: renders `eql_domains::CATALOG` to the
//! committed `crates/eql-bindings/src/v3/<family>.rs` structs + `DomainType`
//! impls and the generated `inventory.rs` (`all()`), the same generate-to-
//! committed-source mechanism `generate.rs` uses for SQL. Token stream via
//! `quote!`, formatted by `prettyplease::unparse` then the repo's stable
//! `rustfmt` (prettyplease is rustfmt-clean but not rustfmt-identical), with
//! the `// @generated` ownership marker prepended as line 1.

use std::path::{Path, PathBuf};

use proc_macro2::TokenStream;
use quote::{format_ident, quote};

use eql_domains::{Domain, DomainFamily, Term, CATALOG, ENVELOPE_KEYS, RANGE_BOUND_KEYS};
use recipher_aead::plaintext::ValueKind;

use crate::consts::RUST_GENERATED_MARKER;
use crate::context::v4_optional_query_terms;
use crate::render::EqlVersion;
use crate::writer::{
    ensure_generated_paths_writable, normalized_set, remove_generated_orphans,
    write_generated_file, GeneratedKind, WriteError,
};

/// Format a token stream into committed Rust source. `prettyplease::unparse`
/// gives deterministic, parseable output; the `@generated` marker is prepended
/// as line 1 (syn/prettyplease drop free-standing line comments, so it cannot
/// live inside the token stream); then the whole file is run through `rustfmt`
/// so it is byte-for-byte what `cargo fmt --check` (`mise run test:crates`)
/// expects.
pub fn format_rs(tokens: TokenStream) -> String {
    let file: syn::File = syn::parse2(tokens).expect("emit syntactically valid Rust");
    let body = prettyplease::unparse(&file);
    let with_marker = format!("{RUST_GENERATED_MARKER}\n{body}");
    rustfmt(&with_marker)
}

/// Pipe Rust source through the repo's `rustfmt` (stdin → stdout). Fails loudly:
/// codegen is a dev-time tool and `rustfmt` is always present where `cargo fmt`
/// runs. `rustfmt` preserves the leading `// @generated` line comment, so the
/// marker stays exactly line 1.
fn rustfmt(src: &str) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("rustfmt")
        .args(["--edition", "2021"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustfmt (is the Rust toolchain on PATH?)");
    child
        .stdin
        .take()
        .expect("rustfmt stdin")
        .write_all(src.as_bytes())
        .expect("write to rustfmt");
    let out = child.wait_with_output().expect("wait for rustfmt");
    assert!(
        out.status.success(),
        "rustfmt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("rustfmt output is UTF-8")
}

/// Capability label for a domain's single catalog-derived doc line, keyed on
/// the bare domain name. The match is keyed on the `&str` bare name (finer than
/// the typed [`eql_domains::Role`], which collapses `match`/`search` into
/// `Ord`), so it cannot be made exhaustive at the type level. Instead the
/// catch-all `panic!`s: an unmapped bare-domain name aborts codegen loudly,
/// forcing a deliberate label choice rather than silently emitting generic-but-
/// wrong doc text — preserving the "compile-checked catalog" guarantee.
fn capability_label(domain_name: &str) -> &'static str {
    match domain_name {
        "" => "storage-only domain",
        "eq" => "equality domain",
        "ord" | "ord_ore" | "ord_ope" => "ordering domain",
        "match" => "match domain",
        "search" | "search_ore" => "search domain",
        other => panic!(
            "unmapped bare domain name {other:?} — add it to capability_label \
             in crates/eql-codegen/src/bindings.rs"
        ),
    }
}

/// The schema-qualified domain a payload struct binds, e.g.
/// `public.eql_v4_integer_eq`. The bindings name it literally, per version,
/// where the SQL surface writes the `{{prefix}}` placeholder.
fn domain_name(version: EqlVersion, full: &str) -> String {
    format!("public.{}_{full}", version.prefix())
}

/// [`domain_name`] for the v3 payload enums, which describe v3 only.
fn v3_domain_name(full: &str) -> String {
    domain_name(EqlVersion::V3, full)
}

/// The module a version's bindings live in: `v3`, `v4`.
fn module_name(version: EqlVersion) -> String {
    format!("v{}", version.number())
}

/// Render the catalog-derived struct doc lines for a domain: a summary line
/// (`` `public.<name>` — <label>. ``) and a detail line listing the supported
/// SQL operators and the required payload keys. Every part is derived from data
/// the catalog already carries — the capability label, the operator union
/// (`Term::operators_for_terms`), and the key list (`ENVELOPE_KEYS` ++
/// `Term::term_json_keys`) — so it stays deterministic and cannot drift from the
/// payload shape. No free-form prose and no field docs: per-field semantics live
/// on the shared term newtypes (`terms.rs`) and per-family caveats in `mod.rs`.
fn struct_doc_lines(version: EqlVersion, full: &str, domain: &Domain) -> [String; 3] {
    // Leading space matches the `///` doc-comment convention (`#[doc = " …"]`):
    // rustfmt renders it as `/// …` and ts-rs as ` * …`. Without it the emitted
    // JSDoc/`///` lose the space after the prefix (`*`text`). schemars strips the
    // single leading space, so JSON Schema `description` is unaffected.
    let summary = format!(
        " `{}` — {}.",
        domain_name(version, full),
        capability_label(domain.name)
    );

    let ops = Term::operators_for_terms(domain.terms);
    let ops_str = if ops.is_empty() {
        "none".to_string()
    } else {
        ops.iter()
            .map(|o| format!("`{o}`"))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let keys_str = ENVELOPE_KEYS
        .iter()
        .copied()
        .chain(Term::term_json_keys(domain.terms))
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(" ");

    // A stored EQL v4 type has the optional key of `labels_field`.
    let optional = match version {
        EqlVersion::V3 => "",
        EqlVersion::V4 => " Optional key: `l`, the [`Labels`] of the declaration.",
    };
    let detail = format!(" Operators: {ops_str}. Required keys: {keys_str}.{optional}");
    // Blank middle line so rustdoc/schemars/ts-rs treat the summary as the short
    // description and the operators/keys line as the body.
    [summary, String::new(), detail]
}

/// Rust API navigation, separate from the shared wire-format descriptions
/// exported to TypeScript and JSON Schema. The site groups domain variants by
/// plaintext family, including their query operands.
fn reference_docs(family: &DomainFamily) -> TokenStream {
    // The page and the link's label come from one match, so the label cannot
    // disagree with the hand-written types beside the generated ones: the
    // SteVec types in json.rs say "EQL JSON reference", and the generated
    // `Json` storage struct must say the same, not "EQL json reference".
    let (page, label) = match family.name {
        "integer" | "smallint" | "bigint" | "numeric" | "real" | "double" => {
            ("numbers", family.name)
        }
        "date" | "timestamp" => ("dates-and-times", family.name),
        "text" => ("text", family.name),
        "boolean" => ("booleans", family.name),
        "json" => ("json", "JSON"),
        other => panic!("missing CipherStash documentation page for {other:?}"),
    };
    let reference = format!(
        " See the [EQL {label} reference](https://cipherstash.com/docs/reference/eql/{page}) \
         for SQL domain variants, operators, and query examples."
    );
    quote! {
        #[cfg_attr(doc, doc = "")]
        #[cfg_attr(doc, doc = #reference)]
    }
}

/// One payload struct + its three-method `DomainType` impl. A catalog-derived
/// struct doc (summary + operators + required keys — see [`struct_doc_lines`]),
/// no field docs. Term fields come from `Term::payload_terms`, matching on the
/// enum for the field key and its newtype. The `schema` method returns
/// `schemars::Schema` (1.x).
fn render_struct(eql: EqlVersion, family: &DomainFamily, domain: &Domain) -> TokenStream {
    let full = domain.full_name(family.name);
    let ident = format_ident!("{}", domain.struct_ident(family.name));
    let sql_domain = domain_name(eql, &full);
    let [doc_summary, doc_blank, doc_detail] = struct_doc_lines(eql, &full, domain);
    let reference = reference_docs(family);
    let (encryption, version, context) = encryption_attrs(eql, family, domain, false);
    let error = typed_output_attr(eql, family, domain);
    let ts_export = ts_export(eql);
    let schema_id = schema_id_override(eql);

    // The envelope triple is hardcoded (not looped over `ENVELOPE_KEYS`) because
    // each key maps to a distinct Rust type: `v: SchemaVersion`, `i: Identifier`,
    // `c: Ciphertext`. The order and membership must stay in lockstep with
    // `eql_domains::ENVELOPE_KEYS` — `envelope_fields_match_catalog_keys` (below)
    // fails if that ever diverges.
    let mut fields = TokenStream::new();
    fields.extend(quote! { #version pub v: SchemaVersion, });
    fields.extend(quote! { #context pub i: Identifier, });
    fields.extend(quote! { pub c: Ciphertext, });
    for term in Term::payload_terms(domain.terms) {
        let fid = format_ident!("{}", term.json_key());
        let ty = term_type(eql, family, term, term.binding_newtype());
        let attrs = term_field_attrs(eql, term, false);
        fields.extend(quote! { #attrs pub #fid: #ty, });
    }
    fields.extend(labels_field(eql, &version));

    // The domain's required term keys, threaded through the trait so
    // `from_v2::TargetDomain::parse` resolves them from the inventory alone —
    // Some(&[]) for a storage-only scalar (None is reserved for the
    // hand-written SteVec shapes). Parity with the catalog is pinned by
    // eql-bindings `tests/catalog_parity.rs`.
    let term_keys = Term::term_json_keys(domain.terms);

    quote! {
        #[doc = #doc_summary]
        #[doc = #doc_blank]
        #[doc = #doc_detail]
        #reference
        #encryption
        #error
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, JsonSchema)]
        #ts_export
        #[serde(deny_unknown_fields)]
        pub struct #ident {
            #fields
        }

        impl DomainType for #ident {
            fn sql_domain_static() -> &'static str {
                #sql_domain
            }
            fn sql_domain(&self) -> &'static str {
                Self::sql_domain_static()
            }
            fn term_json_keys_static() -> Option<&'static [&'static str]> {
                Some(&[#(#term_keys),*])
            }
            fn term_json_keys(&self) -> Option<&'static [&'static str]> {
                Self::term_json_keys_static()
            }
            fn parse_value(&self, value: &serde_json::Value) -> Result<(), serde_json::Error> {
                #ident::deserialize(value).map(|_| ())
            }
            fn schema(&self) -> Schema {
                schema_for!(#ident)
            }
            #schema_id
        }
    }
}

/// The key `l` of a stored EQL v4 type: the labels of its declaration,
/// other than the path. It is the last field, so its key comes last in the
/// JSON. The key is optional. A value with no such label leaves it out, so
/// its JSON is the same as a value of the type without the field.
///
/// `attrs` are the `stack-encrypt` attributes of the field: `default`, the
/// attribute of `v`, so the older target writes no labels. On a type with
/// the typed half ([`typed_output_attr`]), the type `Labels` says that the
/// field stores every label. A stored type of EQL v3, and every query type,
/// has no `l`.
///
/// The `ts` attribute makes the key optional in the TypeScript type too:
/// `l?: Labels`, where `Labels` is a `Record` of JSON values. The derive of
/// ts-rs does not read `default` or `skip_serializing_if` as optional. The
/// JSON Schema leaves `l` out of `required`, because schemars reads
/// `default`.
fn labels_field(eql: EqlVersion, attrs: &TokenStream) -> TokenStream {
    match eql {
        EqlVersion::V3 => quote!(),
        EqlVersion::V4 => quote! {
            #attrs
            #[serde(default, skip_serializing_if = "Labels::is_empty")]
            #[ts(as = "Option<_>", optional)]
            pub l: Labels,
        },
    }
}

/// The families whose stored EQL v4 types are built from the typed output
/// of a declaration, through the attributes of the typed half of the
/// derives: text, boolean, and every number, date, and timestamp family.
///
/// `json` is not in the list, because it is not a scalar family. A visitor
/// written by hand in `eql-bindings` builds `JsonTreeDocument`, the stored
/// document of the JSON tree family. It reads the typed output of a
/// `json_tree()`.
pub const TYPED_OUTPUT_FAMILIES: &[&str] = &[
    "text",
    "boolean",
    "smallint",
    "integer",
    "bigint",
    "real",
    "double",
    "numeric",
    "date",
    "timestamp",
];

/// Whether `domain` gets the attribute of the typed half of the derives:
/// a scalar EQL v4 domain of a family in [`TYPED_OUTPUT_FAMILIES`].
///
/// A domain with a match term gets it too. Its `bf` stores the match terms
/// under EQL's options, `MatchTerms<EqlMatch>`. The type of the terms names
/// the options, so the visitor refuses terms under any other options.
pub fn is_built_from_typed_output(eql: EqlVersion, family: &DomainFamily, domain: &Domain) -> bool {
    eql == EqlVersion::V4 && domain.is_scalar() && TYPED_OUTPUT_FAMILIES.contains(&family.name)
}

/// The attribute of the typed half of the `stack-encrypt` derives, for a
/// stored EQL v4 type: `#[stash(error = crate::encryption::OutputError)]`,
/// on the struct. The type has the older half already.
///
/// The derive writes the visitor of the type, a `Transcode` impl, one
/// `StoredStruct` impl for each `#[stash(plaintext = ..)]` attribute, and
/// an `IntoOutput` impl. So `output.transcode::<TextEq>()` builds the type
/// from the typed output of a declaration, and `stored.into_output()` gives
/// it back.
///
/// No field takes an attribute of the typed half. The type of each field
/// says which encrypted component it stores, through `EncryptedFrom`:
///
/// | Field | Type | Its component |
/// |---|---|---|
/// | `v` | `SchemaVersion` | none |
/// | `i` | `Identifier` | the path |
/// | `c` | `Ciphertext` | the sealed value |
/// | `hm`, `ob`, `op` | the type of the term | one term |
/// | `bf` | `BloomFilter` | the match terms under `EqlMatch` |
/// | `l` | `Labels` | every label |
///
/// The order of the term fields is the order of the terms: `hm`, then `ob`
/// or `op`, then `bf`. The older half reads `context_field` on `i`, and `default` on
/// `v` and `l`. The typed half ignores both.
///
/// The attribute is empty for a domain that [`is_built_from_typed_output`]
/// refuses.
fn typed_output_attr(eql: EqlVersion, family: &DomainFamily, domain: &Domain) -> TokenStream {
    if !is_built_from_typed_output(eql, family, domain) {
        return TokenStream::new();
    }
    quote!(#[stash(error = crate::encryption::OutputError)])
}

/// The operator of Stack Encrypt that a query sends for the SQL operator
/// `symbol`. A query of `op::Eq` is the operand of `=` and of `<>`.
fn query_operator(symbol: &str) -> Option<TokenStream> {
    Some(match symbol {
        "=" | "<>" => quote!(stack_encrypt::op::Eq),
        "<" => quote!(stack_encrypt::op::Lt),
        "<=" => quote!(stack_encrypt::op::Lte),
        ">" => quote!(stack_encrypt::op::Gt),
        ">=" => quote!(stack_encrypt::op::Gte),
        "@@" => quote!(stack_encrypt::op::Matches),
        _ => return None,
    })
}

/// Whether the query type of `domain` is built from the typed output of a
/// query, through `#[derive(stack_encrypt::QueryTarget)]`.
///
/// It is for an EQL v4 query type that stores one term, of a domain that
/// [`is_built_from_typed_output`]. A query of one operator derives one
/// term. So a query type of two terms, such as `TextOrdQuery`, does not
/// get it. A query type of optional terms, such as `TextSearchQuery`, does
/// not get it either.
pub fn is_query_built_from_typed_output(
    eql: EqlVersion,
    family: &DomainFamily,
    domain: &Domain,
) -> bool {
    is_built_from_typed_output(eql, family, domain)
        && encryption_gap(eql, family, domain).is_none()
        && Term::payload_terms(domain.terms).len() == 1
}

/// The attributes of `#[derive(stack_encrypt::QueryTarget)]`, for the
/// query type of `domain`.
///
/// The query type is the query struct of its own stored domain, for each
/// operator of the terms of that domain. EQL's SQL compares a stored
/// domain with its own query domain alone. Every other pair in a family
/// raises. So `TextEqQuery` has `op::Eq` for `TextEq`, and for no other
/// stored type.
///
/// The attributes are empty for a domain that
/// [`is_query_built_from_typed_output`] refuses.
fn query_target_attrs(eql: EqlVersion, family: &DomainFamily, domain: &Domain) -> TokenStream {
    if !is_query_built_from_typed_output(eql, family, domain) {
        return TokenStream::new();
    }
    let stored = format_ident!("{}", domain.struct_ident(family.name));
    satisfies_attrs(&stored, Term::operators_for_terms(domain.terms))
}

/// The attributes of `#[derive(stack_encrypt::QueryTarget)]` for a query
/// struct of `stored`, for the query operator of each SQL operator in
/// `symbols`. `=` and `<>` are both the query of `op::Eq`, so it is named
/// once.
fn satisfies_attrs<'a>(
    stored: &syn::Ident,
    symbols: impl IntoIterator<Item = &'a str>,
) -> TokenStream {
    let mut operators: Vec<TokenStream> = Vec::new();
    for symbol in symbols {
        let operator = query_operator(symbol)
            .unwrap_or_else(|| panic!("the SQL operator {symbol} has no query operator"));
        if !operators
            .iter()
            .any(|seen| seen.to_string() == operator.to_string())
        {
            operators.push(operator);
        }
    }
    let shown = operators
        .iter()
        .map(|operator| {
            let text = operator.to_string().replace(' ', "");
            format!("`{}`", text.trim_start_matches("stack_encrypt::"))
        })
        .collect::<Vec<_>>();
    let doc = format!(
        " Built from the typed output of a query, with `#[derive(QueryTarget)]`. It is the query \
         struct of [`{stored}`] for {}. So `keyset.encrypt_with(field.query::<{first}>(), value)` \
         returns it for a field of that type, with no type on the `let`.",
        list_with_and(&shown),
        first = shown[0].trim_matches('`'),
    );
    quote! {
        #[doc = ""]
        #[doc = #doc]
        #[derive(stack_encrypt::QueryTarget)]
        #[stash(satisfies(#(#operators = #stored),*))]
    }
}

/// `items` joined for a sentence: `a`, `a and b`, or `a, b, and c`.
fn list_with_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

/// The attributes of `#[derive(stack_encrypt::QueryTarget)]`, for the range
/// query type of `family` and the order term `term`.
///
/// The range query type is the query struct of `op::Between` for each
/// stored domain that `between(column, range)` takes, and that is built
/// from the typed output. Its `lo` and `hi` fields are the two bounds. Its
/// query takes a pair of two values of the plaintext of the family, such
/// as `(i32, i32)`.
fn range_query_target_attrs(family: &DomainFamily, term: Term) -> TokenStream {
    let eql = crate::range::RANGE_VERSION;
    let stored: Vec<_> = family
        .range_columns(term)
        .into_iter()
        .filter(|domain| {
            is_built_from_typed_output(eql, family, domain)
                && encryption_gap(eql, family, domain).is_none()
        })
        .map(|domain| format_ident!("{}", domain.struct_ident(family.name)))
        .collect();
    if stored.is_empty() {
        return TokenStream::new();
    }
    let (_, rust) = plaintext_of(family.name).expect("a derived family names its plaintext");
    let plaintext: syn::Type = syn::parse_str(rust).expect("plaintext is a type path");
    let shown_plaintext = rust.rsplit("::").next().unwrap_or(rust);
    let shown = stored
        .iter()
        .map(|stored| format!("[`{stored}`]"))
        .collect::<Vec<_>>();
    let doc = format!(
        " Built from the typed output of a query of `op::Between`, with \
         `#[derive(QueryTarget)]`. It is the query struct of {} for `op::Between`. Its query \
         takes a pair of two bounds, `({shown_plaintext}, {shown_plaintext})`. `lo` stores the \
         low bound, and `hi` the high bound.",
        list_with_and(&shown)
    );
    quote! {
        #[doc = ""]
        #[doc = #doc]
        #[derive(stack_encrypt::QueryTarget)]
        #[stash(plaintext = (#plaintext, #plaintext))]
        #[stash(satisfies(#(stack_encrypt::op::Between = #stored),*))]
    }
}

/// One query-operand payload struct + its `DomainType` impl for a capability
/// domain: the storage struct MINUS the `c` ciphertext. A query operand carries
/// only index terms (no stored ciphertext), so its `eql_v3.query_<name>` domain
/// admits exactly `{v, i, <terms>}` — `deny_unknown_fields` makes a stray `c`
/// (or any storage key) a parse error, mirroring the SQL `query_<name>` domain
/// CHECK. Emitted only for term-bearing domains: a storage-only
/// domain has no operators, so no query operand.
fn render_query_struct(eql: EqlVersion, family: &DomainFamily, domain: &Domain) -> TokenStream {
    let query_name = domain.query_name(family.name);
    let ident = format_ident!("{}Query", domain.struct_ident(family.name));
    // Query operands live in the public-API schema, NOT `public`: they are
    // never valid column types.
    let sql_domain = format!("{}.{query_name}", eql.prefix());
    let reference = reference_docs(family);
    let (encryption, version, context) = encryption_attrs(eql, family, domain, true);
    let ts_export = ts_export(eql);
    let schema_id = schema_id_override(eql);

    // Query doc: same capability label + operator union as storage, but the
    // required-key list drops `c` (query operands omit the ciphertext).
    let summary = format!(
        " `{sql_domain}` — {} query operand.",
        capability_label(domain.name)
    );
    let ops = Term::operators_for_terms(domain.terms);
    let ops_str = ops
        .iter()
        .map(|o| format!("`{o}`"))
        .collect::<Vec<_>>()
        .join(" ");
    let quoted = |keys: &mut dyn Iterator<Item = &str>| {
        keys.map(|k| format!("`{k}`")).collect::<Vec<_>>().join(" ")
    };
    // An EQL v4 query whose terms are optional carries the one its operator
    // reads (ADR-0002, amended 2026-10-19): each term is an `Option`, absent
    // from the JSON when `None`, and the SQL domain requires one of them.
    let optional = eql == EqlVersion::V4 && v4_optional_query_terms(domain);
    let detail = if optional {
        format!(
            " Operators: {ops_str}. Required keys: {}, and at least one of {}: a query carries \
             the term its operator reads.",
            quoted(&mut ["v", "i"].into_iter()),
            quoted(&mut Term::term_json_keys(domain.terms).into_iter()),
        )
    } else {
        format!(
            " Operators: {ops_str}. Required keys: {}.",
            quoted(
                &mut ["v", "i"]
                    .into_iter()
                    .chain(Term::term_json_keys(domain.terms))
            )
        )
    };

    // Envelope minus `c`: `v`/`i` only. Kept in lockstep with the storage
    // struct's envelope triple (see `envelope_fields_match_catalog_keys`).
    let mut fields = TokenStream::new();
    fields.extend(quote! { #version pub v: SchemaVersion, });
    fields.extend(quote! { #context pub i: Identifier, });
    for term in Term::payload_terms(domain.terms) {
        let fid = format_ident!("{}", term.json_key());
        let ty = term_type(eql, family, term, query_term_newtype(eql, term));
        let attrs = term_field_attrs(eql, term, optional);
        fields.extend(if optional {
            quote! {
                #[serde(default, skip_serializing_if = "Option::is_none")]
                #attrs
                pub #fid: Option<#ty>,
            }
        } else {
            quote! { #attrs pub #fid: #ty, }
        });
    }
    let term_keys = Term::term_json_keys(domain.terms);
    let projections = render_query_projections(eql, family, domain);
    let query_target = query_target_attrs(eql, family, domain);

    quote! {
        #[doc = #summary]
        #[doc = ""]
        #[doc = #detail]
        #reference
        #encryption
        #query_target
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, JsonSchema)]
        #ts_export
        #[serde(deny_unknown_fields)]
        pub struct #ident {
            #fields
        }

        impl DomainType for #ident {
            fn sql_domain_static() -> &'static str {
                #sql_domain
            }
            fn sql_domain(&self) -> &'static str {
                Self::sql_domain_static()
            }
            fn term_json_keys_static() -> Option<&'static [&'static str]> {
                Some(&[#(#term_keys),*])
            }
            fn term_json_keys(&self) -> Option<&'static [&'static str]> {
                Self::term_json_keys_static()
            }
            fn parse_value(&self, value: &serde_json::Value) -> Result<(), serde_json::Error> {
                #ident::deserialize(value).map(|_| ())
            }
            fn schema(&self) -> Schema {
                schema_for!(#ident)
            }
            #schema_id
        }

        #projections
    }
}

/// One range query-operand struct + its `DomainType` impl: the operand of
/// `eql_v4.between(column, range)` for the ordering term `term`, holding both
/// bounds of one `BETWEEN` (ADR-0009 decision 7). EQL v4 only: no v3 domain
/// carries a range, so [`render_family_bindings`] emits these for v4 alone.
///
/// The fields are the envelope's `v` and `i`, then the bounds under
/// [`RANGE_BOUND_KEYS`], each the term type the family's single-bound query
/// struct for the same term holds (`OreBlockTerm<i32>` for an integer's `ob`,
/// `OpeTerm<i32>` for its `op`, [`term_type`]):
/// the single-bound domain's `ob` or `op` value, in a `{v, i, lo, hi}`
/// envelope. Each struct derives `QueryTarget`
/// ([`range_query_target_attrs`]), so the typed route builds the envelope.
/// The dynamic route does not build it (see [`RANGE_BOUND_KEYS`]).
fn render_range_query_struct(family: &DomainFamily, term: Term) -> TokenStream {
    let eql = crate::range::RANGE_VERSION;
    let ident = format_ident!("{}", family.range_struct_ident(term));
    let sql_domain = crate::range::range_sql_domain(family, term);
    let reference = reference_docs(family);
    let schema_id = schema_id_override(eql);
    let term_name = crate::range::term_label(term);
    let summary =
        format!(" `{sql_domain}` — {term_name} range query operand: both bounds of one `BETWEEN`.");
    let columns = family
        .range_columns(term)
        .iter()
        .map(|d| format!("`{}`", domain_name(eql, &d.full_name(family.name))))
        .collect::<Vec<_>>()
        .join(" ");
    let keys_str = crate::range::range_required_keys()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(" ");
    let detail = format!(
        " Function: `{prefix}.between(column, range)`, both bounds included. Columns: \
         {columns}. Required keys: {keys_str}.",
        prefix = eql.prefix()
    );
    let ty = term_type(eql, family, term, term.binding_newtype());
    let attrs = term_field_attrs(eql, term, false);
    let [lo, hi] = RANGE_BOUND_KEYS.map(|k| format_ident!("{k}"));
    let bound_keys = RANGE_BOUND_KEYS;
    let query_target = range_query_target_attrs(family, term);
    let (low, high) = if query_target.is_empty() {
        (TokenStream::new(), TokenStream::new())
    } else {
        (quote!(#[stash(low)]), quote!(#[stash(high)]))
    };

    quote! {
        #[doc = #summary]
        #[doc = ""]
        #[doc = #detail]
        #reference
        #query_target
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct #ident {
            pub v: SchemaVersion,
            pub i: Identifier,
            #low
            #attrs
            pub #lo: #ty,
            #high
            #attrs
            pub #hi: #ty,
        }

        impl DomainType for #ident {
            fn sql_domain_static() -> &'static str {
                #sql_domain
            }
            fn sql_domain(&self) -> &'static str {
                Self::sql_domain_static()
            }
            fn term_json_keys_static() -> Option<&'static [&'static str]> {
                Some(&[#(#bound_keys),*])
            }
            fn term_json_keys(&self) -> Option<&'static [&'static str]> {
                Self::term_json_keys_static()
            }
            fn parse_value(&self, value: &serde_json::Value) -> Result<(), serde_json::Error> {
                #ident::deserialize(value).map(|_| ())
            }
            fn schema(&self) -> Schema {
                schema_for!(#ident)
            }
            #schema_id
        }
    }
}

/// The newtype of a query struct's `term` field: the term's own
/// ([`Term::binding_newtype`]). The exception is an EQL v4 match term, whose
/// newtype is `QueryBloomFilter`, with the same JSON as `BloomFilter`. Stack
/// Encrypt derives into it the filter of the tokens a query keeps. A query
/// keeps its two-letter words only when the whole query is one two-letter
/// word. A stored value's filter contains them all.
pub fn query_term_newtype(eql: EqlVersion, term: Term) -> &'static str {
    if eql == EqlVersion::V4 && term == Term::Bloom {
        "QueryBloomFilter"
    } else {
        term.binding_newtype()
    }
}

/// The Rust type of a struct field carrying `term`, in a struct of
/// `family`. An EQL v4 order term is Stack Encrypt's own term over the
/// family's plaintext, as [`Term::v4_format`] names it (`OreBlockTerm<Date>`,
/// `OpeTerm<i32>`): typed by its scheme and by what it orders, and checked
/// for its structure when it is read. Any other term is `newtype`, the
/// shared binding newtype the caller picked.
pub fn term_type(
    eql: EqlVersion,
    family: &DomainFamily,
    term: Term,
    newtype: &'static str,
) -> TokenStream {
    match (eql, term.v4_format()) {
        (EqlVersion::V4, Some(format)) => {
            let ty = format_ident!("{}", format.rust_type);
            let (_, rust) = plaintext_of(family.name)
                .expect("a family with an order term names its Rust plaintext");
            let plaintext: syn::Type =
                syn::parse_str(rust).expect("a family's Rust plaintext is a type path");
            quote!(#ty<#plaintext>)
        }
        _ => {
            let ty = format_ident!("{newtype}");
            quote!(#ty)
        }
    }
}

/// The attributes a field of [`term_type`] needs: none for a binding
/// newtype, and for a Stack Encrypt term, its JSON shape for TypeScript and
/// JSON Schema (`OreBlockHex`, `OpeHex`), which describe the hex string the
/// term serializes as. `optional` for a field that holds an `Option`.
fn term_field_attrs(eql: EqlVersion, term: Term, optional: bool) -> TokenStream {
    match (eql, term.v4_format()) {
        (EqlVersion::V4, Some(format)) => {
            let shape = if optional {
                format!("Option<{}>", format.json_shape)
            } else {
                format.json_shape.to_string()
            };
            quote! {
                #[ts(as = #shape)]
                #[schemars(with = #shape)]
            }
        }
        _ => TokenStream::new(),
    }
}

/// What a family module imports for its terms, in first-use order: the
/// names it takes from its version's `terms` module, `Ciphertext` first
/// (each stored struct's newtype, [`Term::binding_newtype`], each query
/// struct's, [`query_term_newtype`], and a v4 order term's JSON shape),
/// and the Stack Encrypt term types it names (`OreBlockTerm`, `OpeTerm`).
struct FamilyTerms {
    terms: Vec<&'static str>,
    sem: Vec<&'static str>,
}

fn family_terms<'d>(eql: EqlVersion, domains: impl Iterator<Item = &'d Domain>) -> FamilyTerms {
    fn add(list: &mut Vec<&'static str>, name: &'static str) {
        if !list.contains(&name) {
            list.push(name);
        }
    }
    let mut used = FamilyTerms {
        terms: vec!["Ciphertext"],
        sem: Vec::new(),
    };
    for d in domains {
        for term in Term::payload_terms(d.terms) {
            match (eql, term.v4_format()) {
                (EqlVersion::V4, Some(format)) => {
                    add(&mut used.terms, format.json_shape);
                    add(&mut used.sem, format.rust_type);
                }
                _ => {
                    add(&mut used.terms, term.binding_newtype());
                    add(&mut used.terms, query_term_newtype(eql, term));
                }
            }
        }
    }
    used
}

/// The name of the projection of `domain`'s query twin that carries `term`
/// alone: `TextSearchEqualityQuery`, `TextSearchOrderQuery`,
/// `TextSearchMatchQuery`. Named by what the term answers, not by its key,
/// so the order projection of the ORE twin would read `…OrderQuery` too.
pub fn query_projection_ident(family: &DomainFamily, domain: &Domain, term: Term) -> String {
    let role = match term {
        Term::Hm => "Equality",
        Term::Ore | Term::Ope => "Order",
        Term::Bloom => "Match",
    };
    format!("{}{role}Query", domain.struct_ident(family.name))
}

/// For a producible EQL v4 query twin whose terms are optional, one
/// projection per term: a struct carrying the envelope and that term alone,
/// deriving `EncryptTarget` so it derives only that term, and converting into
/// the twin. Stack Encrypt builds the twin through the projection of the
/// index that answers the query's operator, so a query never derives a term
/// its operator does not read (a match term, which text shorter than one
/// 3-gram cannot make, is derived only for `@@`). Not domains: no
/// `DomainType`, not in the inventory. Empty for every other domain.
///
/// Each projection derives `QueryTarget` too. It is the query struct of the
/// stored domain for each operator of its term. So each operator of the
/// stored domain has one query struct, and `encrypt_with` needs no type on
/// the `let`. The twin has optional terms, so it derives no `QueryTarget`.
/// A program converts a projection into it.
fn render_query_projections(
    eql: EqlVersion,
    family: &DomainFamily,
    domain: &Domain,
) -> TokenStream {
    if eql != EqlVersion::V4
        || !v4_optional_query_terms(domain)
        || encryption_gap(eql, family, domain).is_some()
    {
        return TokenStream::new();
    }
    let stored = format_ident!("{}", domain.struct_ident(family.name));
    let twin = format_ident!("{}Query", domain.struct_ident(family.name));
    let query_domain = format!("{}.{}", eql.prefix(), domain.query_name(family.name));
    let (_, rust) = plaintext_of(family.name).expect("a derived family names its plaintext");
    let plaintext_ty: syn::Type = syn::parse_str(rust).expect("plaintext is a type path");
    let shown = rust.rsplit("::").next().unwrap_or(rust);
    let terms = Term::payload_terms(domain.terms);
    terms
        .iter()
        .map(|&term| {
            let ident = format_ident!("{}", query_projection_ident(family, domain, term));
            let fid = format_ident!("{}", term.json_key());
            let tid = term_type(eql, family, term, query_term_newtype(eql, term));
            let symbols: Vec<&str> = Term::operators_for_terms(domain.terms)
                .into_iter()
                .filter(|op| Term::extractor_for_operator(domain.terms, op) == Some(term.extractor()))
                .collect();
            let ops = symbols
                .iter()
                .map(|op| format!("`{op}`"))
                .collect::<Vec<_>>()
                .join(" ");
            let query_target = satisfies_attrs(&stored, symbols.iter().copied());
            let summary = format!(
                " The `{query_domain}` query operand for {ops}: the `{}` term alone.",
                term.json_key()
            );
            let detail = format!(
                " `{ident}` has the `{}` term alone, of a `{shown}`. Convert it into [`{twin}`] to \
                 bind it in SQL.",
                term.json_key()
            );
            let others: TokenStream = terms
                .iter()
                .filter(|&&other| other != term)
                .map(|other| {
                    let oid = format_ident!("{}", other.json_key());
                    quote!(#oid: None,)
                })
                .collect();
            quote! {
                #[doc = #summary]
                #[doc = ""]
                #[doc = #detail]
                #[doc = " Encryption context: `NonEmpty<Identifier>`, constructed with `Identifier::for_column(table, column)` and stored in `i`."]
                #[derive(stack_encrypt::EncryptTarget)]
                #[stash(plaintext = #plaintext_ty)]
                #query_target
                #[derive(Clone, Debug, PartialEq)]
                pub struct #ident {
                    #[stash(default)]
                    pub v: SchemaVersion,
                    #[stash(context_field)]
                    pub i: Identifier,
                    pub #fid: #tid,
                }

                impl From<#ident> for #twin {
                    fn from(query: #ident) -> Self {
                        #twin {
                            v: query.v,
                            i: query.i,
                            #fid: Some(query.#fid),
                            #others
                        }
                    }
                }
            }
        })
        .collect()
}

/// The `(family, domain)` pairs whose generated v4 structs carry the opt-in
/// `stack-encrypt` derives: the storage and equality domains of every family
/// whose plaintext eql-bindings names (`plaintext_of`), which for the `json`
/// family is the storage domain alone, the ordered domains
/// (`ord` and `ord_ope` with an OPE term, `ord_ore` with a block ORE term) of
/// those whose order terms the engine derives, and text match and search
/// (`search` and `search_ore`). Every other stored domain has a reason
/// in [`encryption_gap`], and a test holds the two together so a new domain
/// cannot arrive without either a derive or a reason.
///
/// Listed in catalog order, which is the order the generated target table
/// lists them in.
pub const ENCRYPTION_DOMAINS: &[(&str, &str)] = &[
    ("integer", ""),
    ("integer", "eq"),
    ("integer", "ord_ore"),
    ("integer", "ord"),
    ("integer", "ord_ope"),
    ("smallint", ""),
    ("smallint", "eq"),
    ("smallint", "ord_ore"),
    ("smallint", "ord"),
    ("smallint", "ord_ope"),
    ("bigint", ""),
    ("bigint", "eq"),
    ("bigint", "ord_ore"),
    ("bigint", "ord"),
    ("bigint", "ord_ope"),
    ("date", ""),
    ("date", "eq"),
    ("date", "ord_ore"),
    ("date", "ord"),
    ("date", "ord_ope"),
    ("timestamp", ""),
    ("timestamp", "eq"),
    ("timestamp", "ord_ore"),
    ("timestamp", "ord"),
    ("timestamp", "ord_ope"),
    ("numeric", ""),
    ("numeric", "eq"),
    ("numeric", "ord_ore"),
    ("numeric", "ord"),
    ("numeric", "ord_ope"),
    ("text", ""),
    ("text", "eq"),
    ("text", "match"),
    ("text", "ord_ore"),
    ("text", "ord"),
    ("text", "ord_ope"),
    ("text", "search_ore"),
    ("text", "search"),
    ("boolean", ""),
    ("real", ""),
    ("real", "eq"),
    ("real", "ord_ore"),
    ("real", "ord"),
    ("real", "ord_ope"),
    ("double", ""),
    ("double", "eq"),
    ("double", "ord_ore"),
    ("double", "ord"),
    ("double", "ord_ope"),
    ("json", ""),
];

/// Why no `eql_v3` struct derives Stack Encrypt's traits.
pub const V3_ENCRYPTION_GAP: &str =
    "Stack Encrypt produces EQL v4 only: its output is not byte-for-byte compatible with \
     cipherstash-client's, which writes the eql_v3 domains";

/// The plaintext a family's v4 domains are produced from: its
/// [`ValueKind`], whose name a plan field's `"type"` key spells, and the
/// Rust type the derive and the by-name dispatch name. `None` for a family eql-bindings
/// names no Rust plaintext type for yet. A date, a timestamp and a decimal
/// are Stack Encrypt's own types (`stack_encrypt::value`, re-exported as
/// `v4::plaintext`), which can be wiped where jiff's and rust_decimal's
/// cannot.
/// A JSON document is Stack Encrypt's `JsonPlaintext`, re-exported
/// there too: it can be wiped where a `serde_json::Value` cannot, and it
/// seals as one leaf, the document's JSON text.
pub fn plaintext_of(family: &str) -> Option<(ValueKind, &'static str)> {
    Some(match family {
        "text" => (ValueKind::String, "String"),
        "smallint" => (ValueKind::Int16, "i16"),
        "integer" => (ValueKind::Int32, "i32"),
        "bigint" => (ValueKind::Int64, "i64"),
        "boolean" => (ValueKind::Bool, "bool"),
        "real" => (ValueKind::Float32, "f32"),
        "double" => (ValueKind::Float64, "f64"),
        "date" => (ValueKind::Date, "crate::v4::plaintext::Date"),
        "timestamp" => (ValueKind::Timestamp, "crate::v4::plaintext::Timestamp"),
        "numeric" => (ValueKind::Decimal, "crate::v4::plaintext::Decimal"),
        "json" => (ValueKind::Json, "crate::v4::plaintext::JsonPlaintext"),
        _ => return None,
    })
}

/// Why a stored domain carries no `stack-encrypt` derive yet, or `None` when
/// it does. Derived from the catalog's own facts (family, terms), not from a
/// per-domain list, so it answers for a domain added tomorrow. No `eql_v3`
/// domain carries one ([`V3_ENCRYPTION_GAP`]).
pub fn encryption_gap(
    version: EqlVersion,
    family: &DomainFamily,
    domain: &Domain,
) -> Option<&'static str> {
    if version == EqlVersion::V3 {
        return Some(V3_ENCRYPTION_GAP);
    }
    if ENCRYPTION_DOMAINS.contains(&(family.name, domain.name)) {
        return None;
    }
    Some(if !domain.is_scalar() {
        "the JSON index is a new operation in the engine (#1060)"
    } else if plaintext_of(family.name).is_none() {
        "eql-bindings has no Rust plaintext type for this family yet: the engine and the Go SDK \
         carry the kind"
    } else {
        // Reached by any unlisted domain of a family whose plaintext is
        // specified (a domain added to such a family, say): nothing in the
        // catalog today.
        "this domain derives the way its family's other domains do; it is not listed in \
         ENCRYPTION_DOMAINS yet"
    })
}

/// Keep attributes in the generator so regeneration preserves the opt-in
/// derives without enabling other domains before their operations and
/// plaintext contracts are supported ([`ENCRYPTION_DOMAINS`]). Only a v4
/// struct gets them, and the v4 module exists only with the `stack-encrypt`
/// feature (`eql_bindings::v4`), so the attributes are not gated again.
fn encryption_attrs(
    version: EqlVersion,
    family: &DomainFamily,
    domain: &Domain,
    query: bool,
) -> (TokenStream, TokenStream, TokenStream) {
    if encryption_gap(version, family, domain).is_some() {
        return Default::default();
    }
    let decrypt = (!query).then(|| quote!(#[derive(stack_encrypt::DecryptSource)]));
    let (_, rust) = plaintext_of(family.name).expect("a derived family names its plaintext");
    let plaintext_ty: syn::Type = syn::parse_str(rust).expect("plaintext is a type path");
    let shown = rust.rsplit("::").next().unwrap_or(rust);
    let plaintext_doc = |named: &str| {
        if query {
            let terms = match (
                domain.terms.contains(&Term::Bloom),
                domain.terms.contains(&Term::Hm),
                domain.terms.contains(&Term::Ope) || domain.terms.contains(&Term::Ore),
            ) {
                (true, _, _) => "match",
                (false, true, true) => "equality and order",
                (false, false, true) => "order",
                _ => "equality",
            };
            let null = nullable_terms(domain).then(|| {
                format!(
                    " Also implements `EncryptTarget<Option<{shown}>>`. The query for a `None` \
                     finds the stored nulls."
                )
            });
            let main = format!(
                " Plaintext input: {named}. Implements `EncryptTarget<{shown}>` to build {terms} \
                 query terms. Query operands do not decrypt."
            );
            (main, null)
        } else if nullable_terms(domain) {
            // A null is padded to a value's length only where values have
            // one length. The ciphertext of a text value is as long as the
            // text.
            let length = if family.name == "text" {
                " Text has no fixed length, so a `None` is sealed without padding. The length of \
                 the sealed null can show that the value is absent."
            } else if family.name == "json" {
                " A JSON document has no fixed length, so a `None` is sealed without padding. \
                 The length of the sealed null can show that the value is absent. A JSON \
                 `null` is a document, not a `None`."
            } else {
                " A `None` is sealed with padding, to the length of a value."
            };
            let main = format!(
                " Plaintext input and decrypted output: {named}. Implements \
                 `EncryptTarget<{shown}>` and `DecryptSource<{shown}>`."
            );
            let null = format!(
                " Both traits are also implemented for `Option<{shown}>`.{length} A `None` gets \
                 the terms of a null. Only the equality index has a term for a null."
            );
            (main, Some(null))
        } else {
            let main = format!(
                " Plaintext input and decrypted output: {named}. Implements \
                 `EncryptTarget<{shown}>` and `DecryptSource<{shown}>`."
            );
            (main, None)
        }
    };
    // rustdoc refuses an explicit target that names the label's own path.
    let link = if shown == rust {
        format!("[`{shown}`]")
    } else {
        format!("[`{shown}`]({rust})")
    };
    let (plaintext, null) = plaintext_doc(&link);
    let null = null.map(|null| {
        quote! {
            #[doc = ""]
            #[doc = #null]
        }
    });
    // A type whose terms a null has (none, or equality's alone) may be
    // sealed, or queried, from an `Option` too (#1298).
    let nullable =
        nullable_terms(domain).then(|| quote!(#[stash(plaintext = Option<#plaintext_ty>)]));
    // The twin of an optional-term query is built by its projections
    // (`render_query_projections`), one per index, so it carries no derive.
    if query && v4_optional_query_terms(domain) {
        let projections = Term::payload_terms(domain.terms)
            .into_iter()
            .map(|term| format!("[`{}`]", query_projection_ident(family, domain, term)))
            .collect::<Vec<_>>()
            .join(", ");
        let built = format!(
            " Plaintext input: {link}, through one projection per index: \
             {projections}. Each projection implements `EncryptTarget<{shown}>` and `Into<Self>`. \
             A query contains only the term of the index for its operator. Query operands do not \
             decrypt."
        );
        return (
            quote! {
                #[doc = ""]
                #[doc = #built]
            },
            quote!(),
            quote!(),
        );
    }
    (
        quote! {
            #[doc = ""]
            #[doc = #plaintext]
            #null
            #[doc = ""]
            #[doc = " Encryption context: `NonEmpty<Identifier>`, constructed with `Identifier::for_column(table, column)` and stored in `i`."]
            #[doc = " See the [complete encryption example](crate::encryption#example)."]
            #[derive(stack_encrypt::EncryptTarget)]
            #decrypt
            #[stash(plaintext = #plaintext_ty)]
            #nullable
        },
        quote!(#[stash(default)]),
        quote!(#[stash(context_field)]),
    )
}

/// Whether a null has every term the domain carries, so its type may be
/// sealed or queried from an `Option` of its plaintext (#1298): a null has
/// an equality term (`hm`, vitaminc-normalize 0.8) and no other.
pub(crate) fn nullable_terms(domain: &Domain) -> bool {
    domain.terms.iter().all(|term| *term == Term::Hm)
}

/// A v4 struct's `DomainType::schema_id` overrides: the trait's defaults name
/// the v3 schema base. Both forms, since the inventory's `PhantomData` handles
/// reach the type-level one.
fn schema_id_override(version: EqlVersion) -> TokenStream {
    match version {
        EqlVersion::V3 => quote!(),
        EqlVersion::V4 => quote! {
            fn schema_id_base_static() -> &'static str {
                super::SCHEMA_ID_BASE
            }
            fn schema_id(&self) -> String {
                format!("{}{}.json", super::SCHEMA_ID_BASE, self.domain())
            }
        },
    }
}

/// The ts-rs export attribute. The v3 structs export to the committed
/// TypeScript bindings; the v4 structs derive `TS` but export nothing until
/// `@cipherstash/eql` 4.0 decides how it presents them.
fn ts_export(version: EqlVersion) -> TokenStream {
    match version {
        EqlVersion::V3 => quote!(#[ts(export, export_to = "v3/")]),
        EqlVersion::V4 => quote!(),
    }
}

/// The `use` header every family module shares: the term types the family
/// names, the trait, and the version's own `SchemaVersion`.
fn family_imports(version: EqlVersion, used: &FamilyTerms) -> TokenStream {
    let used_idents: Vec<_> = used.terms.iter().map(|t| format_ident!("{t}")).collect();
    let sem = (!used.sem.is_empty()).then(|| {
        let idents = used.sem.iter().map(|t| format_ident!("{t}"));
        quote!(use stack_encrypt::index::{ #(#idents),* };)
    });
    let module = format_ident!("{}", module_name(version));
    // A stored EQL v4 type has the labels of its declaration (`labels_field`).
    let labels = (version == EqlVersion::V4).then(|| quote!(Labels,));
    quote! {
        use schemars::{schema_for, JsonSchema, Schema};
        #sem

        use crate::#module::terms::{ #(#used_idents),* };
        use crate::#module::{DomainType, #labels SchemaVersion};
        use crate::Identifier;
        use serde::{Deserialize, Serialize};
        use ts_rs::TS;
    }
}

/// Render a whole family module (`integer.rs`, `text.rs`, …): the import header
/// (exactly the term newtypes the family uses) followed by every domain's
/// storage struct + impl, then a query twin for each term-bearing domain.
pub fn render_family_bindings(version: EqlVersion, family: &DomainFamily) -> String {
    let used = family_terms(version, family.domains.iter());
    let imports = family_imports(version, &used);

    // Storage structs for every domain, then a query twin for each term-bearing
    // domain (storage-only domains have no operators, so no query operand),
    // then, for v4, a range query operand per ordering term.
    let ranges = match version {
        EqlVersion::V3 => Vec::new(),
        EqlVersion::V4 => family.range_terms(),
    };
    let structs: TokenStream = family
        .domains
        .iter()
        .map(|d| render_struct(version, family, d))
        .chain(
            family
                .domains
                .iter()
                .filter(|d| !d.terms.is_empty())
                .map(|d| render_query_struct(version, family, d)),
        )
        .chain(
            ranges
                .into_iter()
                .map(|t| render_range_query_struct(family, t)),
        )
        .collect();

    let mod_doc = format!(
        " The `{}` encrypted-domain family — generated from the eql-domains catalog.",
        family.name
    );

    let file = quote! {
        #![doc = #mod_doc]

        #imports

        #structs
    };

    format_rs(file)
}

/// Render a bindings module for the **scalar domains only** of a mixed family —
/// currently just `json` (its bare `public.eql_v3_json` storage struct). A
/// filtered twin of [`render_family_bindings`]: the SteVec domains' structs stay
/// hand-written in `json.rs` (their fields/serde aren't catalog-derivable), so
/// this must skip them or it would emit clashing/incorrect struct bodies. The
/// output is written to `<family>_storage.rs` (e.g. `json_storage.rs`), NOT
/// `<family>.rs`, so it never clobbers the hand-written module — the hand-written
/// `json.rs` re-exports the generated struct (`pub use ...::Json;`) so
/// `super::json::Json` resolves for the inventory/payload renderers.
pub fn render_scalar_only_bindings(version: EqlVersion, family: &DomainFamily) -> String {
    let used = family_terms(version, family.domains.iter().filter(|d| d.is_scalar()));
    let imports = family_imports(version, &used);

    // Scalar storage structs only, then a query twin for each term-bearing scalar
    // domain (a bare storage domain has empty terms, so no query operand).
    let structs: TokenStream = family
        .domains
        .iter()
        .filter(|d| d.is_scalar())
        .map(|d| render_struct(version, family, d))
        .chain(
            family
                .domains
                .iter()
                .filter(|d| d.is_scalar() && !d.terms.is_empty())
                .map(|d| render_query_struct(version, family, d)),
        )
        .collect();

    let mod_doc = match version {
        EqlVersion::V3 => format!(
            " The generated scalar (storage) domain(s) of the `{}` encrypted-domain family — \
             generated from the eql-domains catalog. The family's SteVec domains are hand-written \
             in `{}.rs`.",
            family.name, family.name
        ),
        EqlVersion::V4 => format!(
            " The generated scalar (storage) domain(s) of the `{}` encrypted-domain family — \
             generated from the eql-domains catalog. EQL v4 has no SteVec bindings yet.",
            family.name
        ),
    };

    let file = quote! {
        #![doc = #mod_doc]

        #imports

        #structs
    };

    format_rs(file)
}

/// Render the generated `crates/eql-bindings/src/v4/inventory.rs`: every v4
/// scalar stored type in `all()` and every query twin in `all_query()`, in
/// CATALOG order. v4 has no SteVec bindings, so unlike v3 its `all()` holds
/// scalar domains only.
pub fn render_v4_inventory_rs() -> String {
    let scalar = || {
        eql_domains::families_with_scalar_domains().flat_map(|f| {
            f.domains
                .iter()
                .filter(|d| d.is_scalar())
                .map(move |d| (f, d))
        })
    };
    let all_entries: TokenStream = scalar()
        .map(|(f, d)| {
            let m = format_ident!("{}", f.name);
            let s = format_ident!("{}", d.rust_struct_name(f.name));
            quote! { Box::new(PhantomData::<super::#m::#s>), }
        })
        .collect();
    let query_entries: TokenStream = scalar()
        .filter(|(_, d)| !d.terms.is_empty())
        .map(|(f, d)| {
            let m = format_ident!("{}", f.name);
            let s = format_ident!("{}Query", d.struct_ident(f.name));
            quote! { Box::new(PhantomData::<super::#m::#s>), }
        })
        .collect();
    // The document families' hand-written types: the stored document in
    // `all()`, its query operands in `all_query()`. The entry `->`
    // returns is neither a column nor an operand, so it is in neither.
    let document = |roles: &'static [eql_domains::DocumentRole]| -> TokenStream {
        eql_domains::DOCUMENT_FAMILIES
            .iter()
            .flat_map(|f| f.domains.iter().map(move |d| (f, d)))
            .filter(|(_, d)| roles.contains(&d.role))
            .map(|(f, d)| {
                let m = format_ident!("{}", f.name);
                let s = format_ident!("{}", d.rust);
                quote! { Box::new(PhantomData::<super::#m::#s>), }
            })
            .collect()
    };
    let all_entries = {
        let documents = document(&[eql_domains::DocumentRole::Stored]);
        quote! { #all_entries #documents }
    };
    let query_entries = {
        let documents = document(&[
            eql_domains::DocumentRole::Query,
            eql_domains::DocumentRole::LeafQuery,
            eql_domains::DocumentRole::ElementsQuery,
            eql_domains::DocumentRole::PredicateQuery,
        ]);
        quote! { #query_entries #documents }
    };
    let range_entries: TokenStream = eql_domains::families_with_scalar_domains()
        .flat_map(|f| f.range_terms().into_iter().map(move |t| (f, t)))
        .map(|(f, t)| {
            let m = format_ident!("{}", f.name);
            let s = format_ident!("{}", f.range_struct_ident(t));
            quote! { Box::new(PhantomData::<super::#m::#s>), }
        })
        .collect();

    let mod_doc = " The `all()` / `all_query()` / `all_range_query()` inventories — every v4 \
                   stored, query-operand and range query-operand payload type in \
                   eql-domains::CATALOG order. Generated from the catalog.";

    let file = quote! {
        #![doc = #mod_doc]

        use std::marker::PhantomData;

        use super::DomainType;

        /// Every v4 stored-payload domain type, in `eql-domains::CATALOG`
        /// order, then each document family's stored document — generated.
        /// v4 has no SteVec bindings.
        pub fn all() -> Vec<Box<dyn DomainType>> {
            vec![
                #all_entries
            ]
        }

        /// Every v4 QUERY-operand twin (`eql_v4.query_<name>`), in
        /// `eql-domains::CATALOG` order, then each document family's
        /// containment needle and ordering operand — generated.
        pub fn all_query() -> Vec<Box<dyn DomainType>> {
            vec![
                #query_entries
            ]
        }

        /// Every v4 RANGE query operand (`eql_v4.query_<family>_range_<term>`),
        /// one per family and ordering term, in `eql-domains::CATALOG` order —
        /// generated. The operand of `eql_v4.between`; EQL v3 has none.
        pub fn all_range_query() -> Vec<Box<dyn DomainType>> {
            vec![
                #range_entries
            ]
        }
    };

    format_rs(file)
}

/// Render the generated `crates/eql-bindings/src/v3/inventory.rs`: just `all()`
/// in CATALOG order, referencing the family structs through `super::`. The
/// `pub mod` declarations, the trait re-export, the trait/newtypes, and the
/// architectural module doc all stay hand-written (mod.rs / domain_type.rs /
/// terms.rs).
pub fn render_inventory_rs() -> String {
    let all_entries: TokenStream = CATALOG
        .iter()
        .flat_map(|f| {
            let m = format_ident!("{}", f.name);
            f.domains
                .iter()
                .map(move |d| {
                    let s = format_ident!("{}", d.rust_struct_name(f.name));
                    quote! { Box::new(PhantomData::<super::#m::#s>), }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    // The QUERY-operand inventory: one twin per term-bearing scalar domain,
    // in CATALOG order. Kept SEPARATE from `all()` — `all()` is the stored +
    // SteVec inventory that `from_v2::TargetDomain` and `catalog_parity`
    // resolve against, and query twins must not appear there as conversion
    // targets. `all_query()` gives the schema export (and query validation) a
    // handle on the twins without polluting `all()`.
    let query_entries: TokenStream = eql_domains::scalar_families()
        .flat_map(|f| {
            let m = format_ident!("{}", f.name);
            f.domains
                .iter()
                .filter(|d| !d.terms.is_empty())
                .map(move |d| {
                    let s = format_ident!("{}Query", d.struct_ident(f.name));
                    quote! { Box::new(PhantomData::<super::#m::#s>), }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    let mod_doc = " The `all()` / `all_query()` inventories — every v3 stored and \
                   query-operand payload type in eql-domains::CATALOG order. \
                   Generated from the catalog; the DomainType trait, the shared \
                   newtypes, and the architectural module doc stay hand-written \
                   (domain_type.rs / terms.rs / mod.rs).";

    let file = quote! {
        #![doc = #mod_doc]

        use std::marker::PhantomData;

        use super::domain_type::DomainType;

        /// Every v3 stored-payload + SteVec domain type, in
        /// `eql-domains::CATALOG` order — generated. This is the inventory
        /// `from_v2::TargetDomain` resolves conversion targets against; query
        /// twins are NOT here (see [`all_query`]).
        pub fn all() -> Vec<Box<dyn DomainType>> {
            vec![
                #all_entries
            ]
        }

        /// Every v3 QUERY-operand twin (`eql_v3.query_<name>`, the enveloped
        /// term-only operand), in `eql-domains::CATALOG` order — generated.
        /// Separate from [`all`] so query domains never resolve as stored
        /// conversion targets; used by the JSON Schema export and query
        /// validation.
        pub fn all_query() -> Vec<Box<dyn DomainType>> {
            vec![
                #query_entries
            ]
        }
    };

    format_rs(file)
}

/// The stored-payload domains of the catalog, in CATALOG order: every flat
/// scalar domain (including the bare `public.eql_v3_json` storage domain) plus
/// the SteVec document (`public.eql_v3_json_search`). The SteVec entry/query
/// shapes are inventory members but not stored column payloads, so they are
/// excluded — exactly the set `eql_bindings::from_v2` accepts as conversion
/// targets ([`render_payload_rs`]'s `DomainPayload` variants).
pub(crate) fn stored_payload_domains(
) -> impl Iterator<Item = (&'static DomainFamily, &'static Domain)> {
    CATALOG
        .iter()
        .flat_map(|f| f.domains.iter().map(move |d| (f, d)))
        .filter(|(f, d)| d.is_scalar() || d.full_name(f.name) == "json_search")
}

/// Render the generated `crates/eql-bindings/src/v3/payload.rs`: the
/// `DomainPayload` enum spanning every stored-payload domain — one variant
/// per catalog (family, domain) pair mapping to its binding struct, plus the
/// SteVec document for the `jsonb` family — with its
/// construct-from-known-domain `parse` constructor.
///
/// Serialize-only by design: the enum is `#[serde(untagged)]` so its wire
/// form is exactly the inner struct's, and it deliberately derives NO
/// `Deserialize` — cross-token payloads (`integer_eq` vs `bigint_eq`) are
/// byte-identical on the wire, so a variant can never be inferred from bytes
/// (the "Why there is no discriminated enum" rule in the v3 module docs);
/// it can only be constructed from a known target domain. Likewise no ts-rs
/// or schemars derives: this is a Rust-side ergonomics type, not a new wire
/// shape, so it must not churn the exported TS/JSON-Schema surface.
pub fn render_payload_rs() -> String {
    let mut variants = TokenStream::new();
    let mut parse_arms = TokenStream::new();
    let mut inner_arms = TokenStream::new();
    for (f, d) in stored_payload_domains() {
        let module = format_ident!("{}", f.name);
        let strukt = format_ident!("{}", d.rust_struct_name(f.name));
        let full = d.full_name(f.name);
        let doc = format!(" The `{}` payload.", v3_domain_name(&full));
        variants.extend(quote! {
            #[doc = #doc]
            #strukt(super::#module::#strukt),
        });
        // Match on the installed typname (the `eql_v3_`-prefixed unqualified
        // SQL name), the same name `DomainType::domain` reports.
        let typname = f.domain_name(d);
        parse_arms.extend(quote! {
            #typname => Some(super::#module::#strukt::deserialize(value).map(Self::#strukt)),
        });
        inner_arms.extend(quote! {
            Self::#strukt(payload) => payload,
        });
    }

    let mod_doc = " The generated `DomainPayload` enum — every stored-payload v3 \
                   domain in one Rust type. Generated from the catalog; the \
                   DomainType trait, the shared newtypes, and the architectural \
                   module doc stay hand-written (domain_type.rs / terms.rs / mod.rs).";

    let file = quote! {
        #![doc = #mod_doc]

        use serde::{Deserialize, Serialize};

        use super::domain_type::DomainType;

        /// Every stored-payload v3 domain in one type: one variant per flat
        /// scalar domain in `eql-domains::CATALOG` plus the SteVec document
        /// (`public.eql_v3_json`). Generated from the catalog, so it cannot drift
        /// when the catalog grows.
        ///
        /// Serialization is exactly the inner struct's (`#[serde(untagged)]`
        /// adds no tagging), so typing a payload never changes the wire.
        /// Deliberately NO `Deserialize`: cross-token payloads are
        /// byte-identical on the wire (see "Why there is no discriminated
        /// enum" in the v3 module docs), so a variant is only constructible
        /// from a KNOWN domain — [`DomainPayload::parse`] or
        /// [`crate::from_v2::from_v2_typed`] — never inferred from bytes.
        #[derive(Clone, Debug, PartialEq, Serialize)]
        #[serde(untagged)]
        pub enum DomainPayload {
            #variants
        }

        impl DomainPayload {
            /// Strictly parse `value` as `domain`'s payload, KEEPING the
            /// parsed value — the constructor counterpart of
            /// [`DomainType::parse_value`] (which validates and discards).
            /// `domain` is the unqualified installed name (`"eql_v3_integer_eq"`,
            /// `"eql_v3_json"`, …). `None` when `domain` is not a stored-payload domain (the
            /// SteVec entry/query shapes included); `Some(Err)` when the
            /// strict parse fails (`deny_unknown_fields`, the
            /// `SchemaVersion`/`SteVecForm` pins).
            pub fn parse(
                domain: &str,
                value: &serde_json::Value,
            ) -> Option<Result<Self, serde_json::Error>> {
                match domain {
                    #parse_arms
                    _ => None,
                }
            }

            /// The inner payload as a [`DomainType`] trait object.
            pub fn as_domain_type(&self) -> &dyn DomainType {
                match self {
                    #inner_arms
                }
            }

            /// Fully-qualified SQL domain name, e.g. `"public.eql_v3_integer_eq"`.
            pub fn sql_domain(&self) -> &'static str {
                self.as_domain_type().sql_domain()
            }

            /// Unqualified SQL domain name, e.g. `"eql_v3_integer_eq"` — the name
            /// [`DomainPayload::parse`] accepts.
            pub fn domain(&self) -> &'static str {
                self.as_domain_type().domain()
            }
        }
    };

    format_rs(file)
}

/// The catalog's QUERY-operand domains, in a stable order: a query twin for
/// every term-bearing scalar domain (`eql_v3.query_<name>`), then the SteVec
/// containment needle (`eql_v3.query_json`). Exactly the shapes the generated
/// `QueryPayload` spans and `from_v2_query` can target. Returned as
/// `(module, variant ident, struct ident, unqualified query-domain name)`; the
/// SteVec needle keeps the `SteVec` variant name the `from_v2` query path
/// already uses (its struct is the hand-written `SteVecQuery`).
fn query_payload_domains() -> Vec<(String, String, String, String)> {
    let mut out: Vec<(String, String, String, String)> = eql_domains::scalar_families()
        .flat_map(|f| {
            f.domains
                .iter()
                .filter(|d| !d.terms.is_empty())
                .map(move |d| {
                    let q = format!("{}Query", d.struct_ident(f.name));
                    (f.name.to_string(), q.clone(), q, d.query_name(f.name))
                })
        })
        .collect();
    out.push((
        "json".into(),
        "SteVec".into(),
        "SteVecQuery".into(),
        "query_json".into(),
    ));
    out
}

/// Render the generated `crates/eql-bindings/src/v3/query_payload.rs`: the
/// `QueryPayload` enum spanning every QUERY-operand domain — a variant per
/// term-bearing scalar query twin (`eql_v3.query_<name>`) plus the SteVec
/// containment needle (`eql_v3.query_json`) — with its
/// construct-from-known-domain `parse` constructor.
///
/// Generated for the same reason as [`render_payload_rs`]'s `DomainPayload`:
/// enveloped, per-capability query payloads are catalog-per-domain
/// (one twin per capability domain), so the variant set IS the catalog and must
/// reshape with it. Serialize-only + `#[serde(untagged)]` + no ts-rs/schemars,
/// exactly like `DomainPayload`: the enum adds no wire shape (each variant
/// serializes as its inner struct) and must not churn the exported TS/JSON.
pub fn render_query_payload_rs() -> String {
    let mut variants = TokenStream::new();
    let mut parse_arms = TokenStream::new();
    let mut inner_arms = TokenStream::new();
    for (module, variant, strukt, key) in query_payload_domains() {
        let m = format_ident!("{module}");
        let v = format_ident!("{variant}");
        let s = format_ident!("{strukt}");
        // Every query-operand domain lives in eql_v3.
        let doc = format!(" The `eql_v3.{key}` query operand.");
        variants.extend(quote! {
            #[doc = #doc]
            #v(super::#m::#s),
        });
        parse_arms.extend(quote! {
            #key => Some(super::#m::#s::deserialize(value).map(Self::#v)),
        });
        inner_arms.extend(quote! {
            Self::#v(payload) => payload,
        });
    }

    let mod_doc = " The generated `QueryPayload` enum — every v3 QUERY-operand \
                   domain in one Rust type. Generated from the catalog; the \
                   DomainType trait, the shared newtypes, and the architectural \
                   module doc stay hand-written (domain_type.rs / terms.rs / mod.rs).";

    let file = quote! {
        #![doc = #mod_doc]

        use serde::{Deserialize, Serialize};

        use super::domain_type::DomainType;

        /// Every v3 QUERY-operand shape in one type: one variant per term-bearing
        /// scalar query twin (`eql_v3.query_<name>`, the enveloped term-only
        /// operand — `{v, i, <terms>}`, no `c`) plus the SteVec containment
        /// needle (`eql_v3.query_json`). Generated from the catalog, so it
        /// cannot drift when the catalog grows.
        ///
        /// Serialization is exactly the inner struct's (`#[serde(untagged)]`
        /// adds no tagging), so typing a query operand never changes the wire.
        /// Deliberately NO `Deserialize`: cross-token operands are byte-identical
        /// on the wire, so a variant is only constructible from a KNOWN domain
        /// — [`QueryPayload::parse`] or [`crate::from_v2::from_v2_query_typed`] —
        /// never inferred from bytes. No ts-rs/schemars: it adds no wire shape.
        #[derive(Clone, Debug, PartialEq, Serialize)]
        #[serde(untagged)]
        pub enum QueryPayload {
            #variants
        }

        impl QueryPayload {
            /// Strictly parse `value` as `domain`'s query payload, KEEPING the
            /// parsed value — the query-side counterpart of
            /// [`super::DomainPayload::parse`]. `domain` is the unqualified name
            /// (`"query_integer_eq"`, `"query_json"`, …). `None` when `domain`
            /// is not a query-operand domain; `Some(Err)` when the strict parse
            /// fails (`deny_unknown_fields` rejects a stray `c`).
            pub fn parse(
                domain: &str,
                value: &serde_json::Value,
            ) -> Option<Result<Self, serde_json::Error>> {
                match domain {
                    #parse_arms
                    _ => None,
                }
            }

            /// The inner payload as a [`DomainType`] trait object.
            pub fn as_domain_type(&self) -> &dyn DomainType {
                match self {
                    #inner_arms
                }
            }

            /// Fully-qualified SQL domain name, e.g. `"eql_v3.query_integer_eq"`.
            pub fn sql_domain(&self) -> &'static str {
                self.as_domain_type().sql_domain()
            }

            /// Unqualified SQL domain name, e.g. `"query_integer_eq"` — the name
            /// [`QueryPayload::parse`] accepts.
            pub fn domain(&self) -> &'static str {
                self.as_domain_type().domain()
            }
        }
    };

    format_rs(file)
}

/// Relative path (from repo root) of a version's generated bindings directory.
fn bindings_dir(version: EqlVersion) -> String {
    format!("crates/eql-bindings/src/{}", module_name(version))
}

/// Render every binding file to memory (NO filesystem writes): one
/// `(<dir>/<family>.rs, body)` per catalog family in CATALOG order, then
/// `payload.rs` (the `DomainPayload` enum) and `inventory.rs`. Kept separate
/// from the write orchestration so a render panic
/// — an unmapped bare-domain name in [`capability_label`], or a missing/failing
/// `rustfmt` in [`format_rs`] — aborts BEFORE [`generate_bindings`] deletes any
/// committed source.
fn render_bindings(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut rendered: Vec<(PathBuf, String)> = eql_domains::scalar_families()
        .map(|f| {
            (
                dir.join(format!("{}.rs", f.name)),
                render_family_bindings(EqlVersion::V3, f),
            )
        })
        .collect();
    // Mixed families (a family with ≥1 scalar domain that is not wholly scalar —
    // `json` today) are excluded from `scalar_families()`, so their scalar
    // storage domain(s) render into a separate `<family>_storage.rs` module while
    // the SteVec `<family>.rs` stays hand-written. Derived from the same generic
    // `families_with_scalar_domains()` seam the SQL materializer iterates rather
    // than naming a family, so a second mixed family is picked up automatically.
    for f in eql_domains::families_with_scalar_domains().filter(|f| !f.is_scalar()) {
        rendered.push((
            dir.join(format!("{}_storage.rs", f.name)),
            render_scalar_only_bindings(EqlVersion::V3, f),
        ));
    }
    rendered.push((dir.join("payload.rs"), render_payload_rs()));
    rendered.push((dir.join("query_payload.rs"), render_query_payload_rs()));
    rendered.push((dir.join("inventory.rs"), render_inventory_rs()));
    rendered
}

/// Render the v4 bindings: one module per family with a scalar domain (a
/// mixed family's scalar domains under its own name, since v4 has no
/// hand-written SteVec module to sit beside), and the Stack Encrypt target
/// table and dispatch (`targets.rs`, declared under the `targets` feature in
/// the hand-written `v4/mod.rs`), and a typed query's impls
/// (`answers.rs`, `stack-encrypt` alone). Stack Encrypt produces v4 only, so the
/// target table lives here.
fn render_v4_bindings(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut rendered: Vec<(PathBuf, String)> = eql_domains::families_with_scalar_domains()
        .map(|f| {
            let body = if f.is_scalar() {
                render_family_bindings(EqlVersion::V4, f)
            } else {
                render_scalar_only_bindings(EqlVersion::V4, f)
            };
            (dir.join(format!("{}.rs", f.name)), body)
        })
        .collect();
    rendered.push((dir.join("targets.rs"), crate::targets::render_targets_rs()));
    rendered.push((dir.join("answers.rs"), crate::targets::render_answers_rs()));
    rendered.push((dir.join("inventory.rs"), render_v4_inventory_rs()));
    rendered.push((dir.join("term_formats.rs"), render_v4_term_formats_rs()));
    rendered
}

/// Render the generated `crates/eql-bindings/src/v4/term_formats.rs`: for
/// each term EQL v4 stores in its own format ([`Term::v4_format`]), the type
/// that names that term's JSON for TypeScript and JSON Schema (`OreBlockHex`,
/// `OpeHex`). A field holds Stack Encrypt's term; these say what its JSON
/// is, with the catalog's pattern, the one the domain CHECKs are made from.
pub fn render_v4_term_formats_rs() -> String {
    let every = [Term::Hm, Term::Ore, Term::Bloom, Term::Ope];
    let shapes: TokenStream = every
        .into_iter()
        .filter_map(|term| term.v4_format().map(|format| (term, format)))
        .map(|(term, format)| {
            let ident = format_ident!("{}", format.json_shape);
            let name = format.json_shape;
            let pattern = format.pattern();
            let description = format.description;
            let summary = format!(
                " The JSON of an EQL v4 `{}` term. {description}",
                term.json_key()
            );
            let detail = format!(
                " Names the JSON of a [`stack_encrypt::index::{}`] field for TypeScript and JSON \
                 Schema, and holds no term itself. Its pattern, `{pattern}`, takes the prefixes \
                 the domain CHECKs require.",
                format.rust_type
            );
            quote! {
                #[doc = #summary]
                #[doc = ""]
                #[doc = #detail]
                #[derive(Clone, Debug, TS)]
                pub struct #ident(pub String);

                impl JsonSchema for #ident {
                    fn schema_name() -> Cow<'static, str> {
                        #name.into()
                    }

                    fn json_schema(_: &mut SchemaGenerator) -> Schema {
                        json_schema!({
                            "type": "string",
                            "pattern": #pattern,
                            "description": #description,
                        })
                    }
                }
            }
        })
        .collect();
    format_rs(quote! {
        //! Generated: the JSON of the terms EQL v4 stores in its own format,
        //! for TypeScript and JSON Schema. See `eql_domains::V4TermFormat`.

        use std::borrow::Cow;

        use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
        use ts_rs::TS;

        #shapes
    })
}

/// Regenerate every committed Rust binding file under `out_root`: one
/// `<family>.rs` per catalog family plus the `inventory.rs` `all()` list.
/// Hand-written `terms.rs` / `domain_type.rs` / `mod.rs` carry no marker, so
/// they are never cleaned or clobbered. Returns the written paths.
///
/// Ordering is render-all → preflight → write-all (atomic) → delete-orphans:
/// everything is rendered to memory first, then every current file is written
/// (each via an atomic same-dir temp+rename) BEFORE any stale generated file is
/// deleted. A render panic aborts before the filesystem is touched, and because
/// deletion happens only after all writes succeed, a write error mid-run can
/// never leave committed source deleted-but-not-rewritten. The orphan sweep
/// prunes `<family>.rs` for a type dropped from the catalog, marker-aware so the
/// hand-written `terms.rs` / `domain_type.rs` / `mod.rs` are always preserved.
pub fn generate_bindings(out_root: &Path) -> Result<Vec<PathBuf>, WriteError> {
    let v3 = out_root.join(bindings_dir(EqlVersion::V3));
    let v4 = out_root.join(bindings_dir(EqlVersion::V4));

    let mut rendered = render_bindings(&v3);
    rendered.extend(render_v4_bindings(&v4));
    let targets: Vec<PathBuf> = rendered.iter().map(|(p, _)| p.clone()).collect();

    ensure_generated_paths_writable(&targets, GeneratedKind::Rust)?;

    let mut written = Vec::with_capacity(rendered.len());
    for (p, body) in &rendered {
        write_generated_file(p, body, GeneratedKind::Rust)?;
        written.push(p.clone());
    }
    let keep = normalized_set(&written);
    remove_generated_orphans(&v3, GeneratedKind::Rust, &keep)?;
    remove_generated_orphans(&v4, GeneratedKind::Rust, &keep)?;

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eql_domains::CATALOG;
    use quote::quote;

    fn family(name: &str) -> &'static eql_domains::DomainFamily {
        CATALOG.iter().find(|f| f.name == name).expect("family")
    }

    /// Declared field idents of `struct_name` in generated source, in order.
    fn field_idents(src: &str, struct_name: &str) -> Vec<String> {
        let file = syn::parse_file(src).expect("generated source parses");
        for item in &file.items {
            if let syn::Item::Struct(s) = item {
                if s.ident == struct_name {
                    return s
                        .fields
                        .iter()
                        .map(|f| f.ident.as_ref().expect("named field").to_string())
                        .collect();
                }
            }
        }
        panic!("struct {struct_name} not found in generated source");
    }

    #[test]
    fn a_v4_stored_struct_has_l_last_and_a_v3_or_query_struct_has_none() {
        let v4 = render_family_bindings(EqlVersion::V4, family("text"));
        assert_eq!(
            field_idents(&v4, "TextEq"),
            ["v", "i", "c", "hm", "l"],
            "a v4 stored type with a term should have `l` last"
        );
        assert_eq!(
            field_idents(&v4, "Text"),
            ["v", "i", "c", "l"],
            "a v4 stored type with no term should have `l` last"
        );
        assert_eq!(
            field_idents(&v4, "TextEqQuery"),
            ["v", "i", "hm"],
            "a v4 query type should have no `l`"
        );
        assert!(
            v4.contains("use crate::v4::{DomainType, Labels, SchemaVersion};"),
            "a v4 family file should import `Labels`"
        );

        let v3 = render_family_bindings(EqlVersion::V3, family("text"));
        assert_eq!(
            field_idents(&v3, "TextEq"),
            ["v", "i", "c", "hm"],
            "a v3 stored type should have no `l`"
        );
        assert!(
            !v3.contains("Labels"),
            "a v3 family file should not name `Labels`"
        );
    }

    /// The `#[stash(..)]` items of `struct_name` in generated source: those
    /// on the struct, then those on each field, in order.
    fn stash_items(src: &str, struct_name: &str) -> (Vec<String>, Vec<(String, Vec<String>)>) {
        let items = |attrs: &[syn::Attribute]| -> Vec<String> {
            attrs
                .iter()
                .filter(|attr| attr.path().is_ident("stash"))
                .map(|attr| {
                    attr.meta
                        .require_list()
                        .expect("a stash attribute is a list")
                        .tokens
                        .to_string()
                })
                .collect()
        };
        let file = syn::parse_file(src).expect("generated source parses");
        for item in &file.items {
            if let syn::Item::Struct(s) = item {
                if s.ident == struct_name {
                    let fields = s
                        .fields
                        .iter()
                        .map(|field| {
                            let ident = field.ident.as_ref().expect("named field").to_string();
                            (ident, items(&field.attrs))
                        })
                        .collect();
                    return (items(&s.attrs), fields);
                }
            }
        }
        panic!("struct {struct_name} not found in generated source");
    }

    /// Whether `struct_name` has the one `#[stash(..)]` item of the typed
    /// half: `error` on the struct.
    fn has_typed_half(src: &str, struct_name: &str) -> bool {
        let (on_struct, _) = stash_items(src, struct_name);
        on_struct.iter().any(|item| item.starts_with("error"))
    }

    /// The `satisfies(..)` pairs of `struct_name`, without spaces, or
    /// `None` when it has no `satisfies(..)`.
    fn satisfies_of(src: &str, struct_name: &str) -> Option<String> {
        let (on_struct, _) = stash_items(src, struct_name);
        on_struct
            .iter()
            .find(|item| item.starts_with("satisfies"))
            .map(|item| item.replace(' ', "").replace("stack_encrypt::op::", ""))
    }

    /// The `plaintext = ..` items of `struct_name`, without spaces.
    fn plaintexts_of(src: &str, struct_name: &str) -> Vec<String> {
        let (on_struct, _) = stash_items(src, struct_name);
        on_struct
            .iter()
            .filter(|item| item.starts_with("plaintext"))
            .map(|item| item.replace(' ', ""))
            .collect()
    }

    #[test]
    fn each_v4_query_struct_states_the_plaintext_of_its_query() {
        let integer = render_family_bindings(EqlVersion::V4, family("integer"));
        let text = render_family_bindings(EqlVersion::V4, family("text"));
        let date = render_family_bindings(EqlVersion::V4, family("date"));
        let cases = [
            (
                &integer,
                "IntegerEqQuery",
                vec!["plaintext=i32", "plaintext=Option<i32>"],
            ),
            (&integer, "IntegerOrdQuery", vec!["plaintext=i32"]),
            (
                &integer,
                "IntegerRangeOreQuery",
                vec!["plaintext=(i32,i32)"],
            ),
            (
                &integer,
                "IntegerRangeOpeQuery",
                vec!["plaintext=(i32,i32)"],
            ),
            (
                &text,
                "TextEqQuery",
                vec!["plaintext=String", "plaintext=Option<String>"],
            ),
            (&text, "TextMatchQuery", vec!["plaintext=String"]),
            (
                &text,
                "TextRangeOreQuery",
                vec!["plaintext=(String,String)"],
            ),
            (
                &date,
                "DateRangeOreQuery",
                vec!["plaintext=(crate::v4::plaintext::Date,crate::v4::plaintext::Date)"],
            ),
        ];
        for (src, ident, plaintexts) in cases {
            assert_eq!(
                plaintexts_of(src, ident),
                plaintexts,
                "{ident} should state each plaintext of its query once"
            );
        }
    }

    #[test]
    fn each_v4_query_type_of_one_term_is_the_query_struct_of_its_own_stored_type() {
        let order = "Eq=STORED,Lt=STORED,Lte=STORED,Gt=STORED,Gte=STORED";
        for name in [
            "smallint",
            "integer",
            "bigint",
            "real",
            "double",
            "numeric",
            "date",
            "timestamp",
        ] {
            let family = family(name);
            let src = render_family_bindings(EqlVersion::V4, family);
            let stem = format!("{}{}", name[..1].to_uppercase(), &name[1..]);
            let cases = [
                (format!("{stem}EqQuery"), format!("Eq={stem}Eq")),
                (
                    format!("{stem}OrdOreQuery"),
                    order.replace("STORED", &format!("{stem}OrdOre")),
                ),
                (
                    format!("{stem}OrdQuery"),
                    order.replace("STORED", &format!("{stem}Ord")),
                ),
                (
                    format!("{stem}OrdOpeQuery"),
                    order.replace("STORED", &format!("{stem}OrdOpe")),
                ),
                (
                    format!("{stem}RangeOreQuery"),
                    format!("Between={stem}OrdOre"),
                ),
                (
                    format!("{stem}RangeOpeQuery"),
                    format!("Between={stem}Ord,Between={stem}OrdOpe"),
                ),
            ];
            for (ident, pairs) in cases {
                assert_eq!(
                    satisfies_of(&src, &ident),
                    Some(format!("satisfies({pairs})")),
                    "{ident} should be the query struct of its own stored type"
                );
            }
        }

        let text = render_family_bindings(EqlVersion::V4, family("text"));
        let cases = [
            ("TextEqQuery", Some("satisfies(Eq=TextEq)")),
            ("TextMatchQuery", Some("satisfies(Matches=TextMatch)")),
            (
                "TextRangeOreQuery",
                Some("satisfies(Between=TextOrdOre,Between=TextSearchOre)"),
            ),
            (
                "TextRangeOpeQuery",
                Some("satisfies(Between=TextOrd,Between=TextOrdOpe,Between=TextSearch)"),
            ),
            ("TextSearchEqualityQuery", Some("satisfies(Eq=TextSearch)")),
            (
                "TextSearchOrderQuery",
                Some("satisfies(Lt=TextSearch,Lte=TextSearch,Gt=TextSearch,Gte=TextSearch)"),
            ),
            (
                "TextSearchMatchQuery",
                Some("satisfies(Matches=TextSearch)"),
            ),
            (
                "TextSearchOreEqualityQuery",
                Some("satisfies(Eq=TextSearchOre)"),
            ),
            (
                "TextSearchOreOrderQuery",
                Some(
                    "satisfies(Lt=TextSearchOre,Lte=TextSearchOre,Gt=TextSearchOre,\
                     Gte=TextSearchOre)",
                ),
            ),
            (
                "TextSearchOreMatchQuery",
                Some("satisfies(Matches=TextSearchOre)"),
            ),
            ("TextOrdQuery", None),
            ("TextOrdOpeQuery", None),
            ("TextOrdOreQuery", None),
            ("TextSearchQuery", None),
            ("TextSearchOreQuery", None),
        ];
        for (ident, pairs) in cases {
            assert_eq!(
                satisfies_of(&text, ident).as_deref(),
                pairs,
                "{ident}: a query type of two terms, or of optional terms, is no query struct. \
                 A query type of one term is the query struct of its operators"
            );
        }
        for projection in [
            "TextSearchEqualityQuery",
            "TextSearchOrderQuery",
            "TextSearchMatchQuery",
            "TextSearchOreEqualityQuery",
            "TextSearchOreOrderQuery",
            "TextSearchOreMatchQuery",
        ] {
            assert_eq!(
                plaintexts_of(&text, projection),
                ["plaintext=String"],
                "{projection} should state the plaintext of its query once"
            );
        }
        for range in ["TextRangeOreQuery", "TextRangeOpeQuery"] {
            let (_, fields) = stash_items(&text, range);
            let roles: Vec<_> = fields
                .iter()
                .map(|(field, items)| (field.as_str(), items.clone()))
                .collect();
            assert_eq!(
                roles,
                [
                    ("v", vec![]),
                    ("i", vec![]),
                    ("lo", vec!["low".to_owned()]),
                    ("hi", vec!["high".to_owned()]),
                ],
                "{range} should store the low bound in `lo` and the high bound in `hi`"
            );
        }

        for name in ["text", "integer"] {
            let v3 = render_family_bindings(EqlVersion::V3, family(name));
            assert!(
                !v3.contains("QueryTarget"),
                "a v3 query type of {name} should not derive `QueryTarget`"
            );
        }
    }

    #[test]
    fn each_operator_of_a_v4_text_type_has_one_query_struct() {
        let text = render_family_bindings(EqlVersion::V4, family("text"));
        let file = syn::parse_file(&text).expect("generated source parses");
        let mut structs_of_each_pair: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for item in &file.items {
            let syn::Item::Struct(each) = item else {
                continue;
            };
            let ident = each.ident.to_string();
            let Some(satisfies) = satisfies_of(&text, &ident) else {
                continue;
            };
            let pairs = satisfies
                .trim_start_matches("satisfies(")
                .trim_end_matches(')')
                .split(',')
                .map(str::to_owned)
                .collect::<Vec<_>>();
            for pair in pairs {
                structs_of_each_pair
                    .entry(pair)
                    .or_default()
                    .push(ident.clone());
            }
        }
        for stored in ["TextSearch", "TextSearchOre"] {
            for operator in ["Eq", "Lt", "Lte", "Gt", "Gte", "Matches", "Between"] {
                let pair = format!("{operator}={stored}");
                assert!(
                    structs_of_each_pair.contains_key(&pair),
                    "`{pair}` should have a query struct"
                );
            }
        }
        for (pair, structs) in &structs_of_each_pair {
            assert_eq!(
                structs.len(),
                1,
                "`{pair}` should have one query struct, not {structs:?}"
            );
        }
    }

    #[test]
    fn each_v4_scalar_type_gets_the_typed_half_of_the_derives() {
        let families: [(&str, &[&str]); 10] = [
            (
                "text",
                &[
                    "Text",
                    "TextEq",
                    "TextMatch",
                    "TextOrdOre",
                    "TextOrd",
                    "TextOrdOpe",
                    "TextSearchOre",
                    "TextSearch",
                ],
            ),
            ("boolean", &["Boolean"]),
            (
                "smallint",
                &[
                    "Smallint",
                    "SmallintEq",
                    "SmallintOrdOre",
                    "SmallintOrd",
                    "SmallintOrdOpe",
                ],
            ),
            (
                "integer",
                &[
                    "Integer",
                    "IntegerEq",
                    "IntegerOrdOre",
                    "IntegerOrd",
                    "IntegerOrdOpe",
                ],
            ),
            (
                "bigint",
                &[
                    "Bigint",
                    "BigintEq",
                    "BigintOrdOre",
                    "BigintOrd",
                    "BigintOrdOpe",
                ],
            ),
            (
                "real",
                &["Real", "RealEq", "RealOrdOre", "RealOrd", "RealOrdOpe"],
            ),
            (
                "double",
                &[
                    "Double",
                    "DoubleEq",
                    "DoubleOrdOre",
                    "DoubleOrd",
                    "DoubleOrdOpe",
                ],
            ),
            (
                "numeric",
                &[
                    "Numeric",
                    "NumericEq",
                    "NumericOrdOre",
                    "NumericOrd",
                    "NumericOrdOpe",
                ],
            ),
            (
                "date",
                &["Date", "DateEq", "DateOrdOre", "DateOrd", "DateOrdOpe"],
            ),
            (
                "timestamp",
                &[
                    "Timestamp",
                    "TimestampEq",
                    "TimestampOrdOre",
                    "TimestampOrd",
                    "TimestampOrdOpe",
                ],
            ),
        ];
        for (name, types) in families {
            let src = render_family_bindings(EqlVersion::V4, family(name));
            for &ident in types {
                let (on_struct, fields) = stash_items(&src, ident);
                assert!(
                    on_struct.contains(&"error = crate :: encryption :: OutputError".to_owned()),
                    "{ident} should name its error: {on_struct:?}"
                );
                for (field, items) in fields {
                    let expected: &[&str] = match field.as_str() {
                        "v" | "l" => &["default"],
                        "i" => &["context_field"],
                        _ => &[],
                    };
                    assert_eq!(
                        items, expected,
                        "{ident}.{field} should have the attributes of the older half only: \
                         its type says its encrypted component"
                    );
                }
            }
        }

        let text = render_family_bindings(EqlVersion::V4, family("text"));
        for ident in ["TextEqQuery", "TextMatchQuery", "TextSearchQuery"] {
            assert!(
                !has_typed_half(&text, ident),
                "{ident} is a query, so it should not get the typed half"
            );
        }
        let boolean = render_family_bindings(EqlVersion::V4, family("boolean"));
        let v3 = render_family_bindings(EqlVersion::V3, family("text"));
        assert!(
            !has_typed_half(&v3, "TextEq"),
            "no EQL v3 type should get the typed half"
        );
        for src in [&text, &boolean, &v3] {
            assert!(
                !src.contains("Transcode") && !src.contains("IntoOutput"),
                "the generated file should write no impl of the typed half itself"
            );
        }
    }

    #[test]
    fn integer_family_structs_have_pinned_shape() {
        let out = render_family_bindings(EqlVersion::V3, family("integer"));
        assert!(out.starts_with(crate::consts::RUST_GENERATED_MARKER));
        for s in [
            "struct Integer ",
            "struct IntegerEq ",
            "struct IntegerOrdOre ",
            "struct IntegerOrd ",
            "struct IntegerOrdOpe ",
        ] {
            assert!(out.contains(s), "missing {s}");
        }
        // 5 storage structs + 4 query twins (every term-bearing domain).
        assert_eq!(
            out.matches(
                "#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, JsonSchema)]"
            )
            .count(),
            9
        );
        assert_eq!(out.matches("#[ts(export, export_to = \"v3/\")]").count(), 9);
        assert_eq!(out.matches("#[serde(deny_unknown_fields)]").count(), 9);
        assert!(out.contains("`public.eql_v3_integer_eq` — equality domain."));
        assert!(out.contains("`public.eql_v3_integer` — storage-only domain."));
        assert!(out.contains("`public.eql_v3_integer_ord` — ordering domain."));
        assert!(out.contains("`public.eql_v3_integer_ord_ope` — ordering domain."));
        assert!(!out.contains("Envelope version"));
        assert!(!out.contains("HMAC-SHA-256 equality term"));
        assert_eq!(field_idents(&out, "Integer"), ["v", "i", "c"]);
        assert_eq!(field_idents(&out, "IntegerEq"), ["v", "i", "c", "hm"]);
        assert_eq!(field_idents(&out, "IntegerOrdOre"), ["v", "i", "c", "ob"]);
        // `_ord` is the OPE-backed default, so it mirrors `_ord_ope`, not `_ord_ore`.
        assert_eq!(field_idents(&out, "IntegerOrd"), ["v", "i", "c", "op"]);
        assert_eq!(field_idents(&out, "IntegerOrdOpe"), ["v", "i", "c", "op"]);
        assert!(out.contains("impl DomainType for IntegerEq"));
        assert!(out.contains("fn sql_domain_static()"));
        assert!(out.contains("\"public.eql_v3_integer_eq\""));
        assert!(out.contains("fn sql_domain(&self)"));
        assert!(out.contains("fn schema(&self) -> Schema"));
        assert!(out.contains("schema_for!(IntegerEq)"));
        assert!(out.contains("use crate::v3::terms::"));
        assert!(!out.contains("BloomFilter"));
    }

    #[test]
    fn query_twins_drop_c_and_name_query_domains() {
        // Every term-bearing capability domain gets a `<Name>Query`
        // twin = the storage struct minus `c`, on the `eql_v3.query_<name>`
        // domain (prefix naming). Storage-only domains (no
        // operators) get no twin.
        let out = render_family_bindings(EqlVersion::V3, family("integer"));
        for s in [
            "struct IntegerEqQuery ",
            "struct IntegerOrdOreQuery ",
            "struct IntegerOrdQuery ",
            "struct IntegerOrdOpeQuery ",
        ] {
            assert!(out.contains(s), "missing {s}");
        }
        assert!(
            !out.contains("struct IntegerQuery "),
            "storage-only `integer` has no operators, so no query twin"
        );
        // Query operand = envelope minus `c`, then the term(s).
        assert_eq!(field_idents(&out, "IntegerEqQuery"), ["v", "i", "hm"]);
        assert_eq!(field_idents(&out, "IntegerOrdOreQuery"), ["v", "i", "ob"]);
        assert_eq!(field_idents(&out, "IntegerOrdQuery"), ["v", "i", "op"]);
        assert_eq!(field_idents(&out, "IntegerOrdOpeQuery"), ["v", "i", "op"]);
        assert!(out.contains("\"eql_v3.query_integer_eq\""));
        assert!(out.contains("impl DomainType for IntegerEqQuery"));
        assert!(out.contains("schema_for!(IntegerEqQuery)"));
        assert!(out.contains("`eql_v3.query_integer_eq` — equality domain query operand."));
        // Query twin term keys mirror the storage domain's.
        assert!(out.contains(r#"&["op"]"#));

        // Dual-term text domains keep BOTH terms in the query twin, still no `c`.
        // `_ord` and `_search` are OPE-backed (`op`); `_ord_ore` and
        // `_search_ore` keep `ob`.
        let text = render_family_bindings(EqlVersion::V3, family("text"));
        assert_eq!(field_idents(&text, "TextOrdQuery"), ["v", "i", "hm", "op"]);
        assert_eq!(
            field_idents(&text, "TextOrdOreQuery"),
            ["v", "i", "hm", "ob"]
        );
        assert_eq!(
            field_idents(&text, "TextSearchQuery"),
            ["v", "i", "hm", "op", "bf"]
        );
        assert_eq!(
            field_idents(&text, "TextSearchOreQuery"),
            ["v", "i", "hm", "ob", "bf"]
        );
        assert!(text.contains("`eql_v3.query_text_match` — match domain query operand."));
    }

    #[test]
    fn struct_doc_carries_derivable_operators_and_required_keys() {
        // The struct doc is derived entirely from catalog data already present:
        // the capability label + the operator union (`Term::operators_for_terms`)
        // + the required-key list (`ENVELOPE_KEYS` ++ `Term::term_json_keys`).
        // No field docs, no new free-form catalog prose.
        let integer = render_family_bindings(EqlVersion::V3, family("integer"));

        // Storage-only: no operators.
        assert!(integer.contains("`public.eql_v3_integer` — storage-only domain."));
        assert!(integer.contains("Operators: none."));
        assert!(integer.contains("Required keys: `v` `i` `c`."));

        // Equality: `=`/`<>` and the `hm` key.
        assert!(integer.contains("`public.eql_v3_integer_eq` — equality domain."));
        assert!(integer.contains("Operators: `=` `<>`."));
        assert!(integer.contains("Required keys: `v` `i` `c` `hm`."));

        // Ordering: full comparison operators and the `ob` key.
        assert!(integer.contains("Operators: `=` `<>` `<` `<=` `>` `>=`."));
        assert!(integer.contains("Required keys: `v` `i` `c` `ob`."));

        // OPE ordering: same operator set, `op` key instead of `ob`.
        assert!(integer.contains("`public.eql_v3_integer_ord_ope` — ordering domain."));
        assert!(integer.contains("Required keys: `v` `i` `c` `op`."));

        // text_ord carries BOTH `hm` and `ob` — the dual-term distinction that
        // previously lived only in hand-written prose is now derivable in the doc.
        let text = render_family_bindings(EqlVersion::V3, family("text"));
        assert!(text.contains("Required keys: `v` `i` `c` `hm` `ob`."));
        assert!(text.contains("`public.eql_v3_text_match` — match domain."));
        assert!(text.contains("Operators: `@@`."));
        assert!(text.contains("Required keys: `v` `i` `c` `bf`."));
    }

    #[test]
    fn text_family_includes_bloom_and_dual_term_ord() {
        let out = render_family_bindings(EqlVersion::V3, family("text"));
        for s in [
            "struct Text ",
            "struct TextEq ",
            "struct TextMatch ",
            "struct TextOrdOre ",
            "struct TextOrd ",
            "struct TextOrdOpe ",
            "struct TextSearchOre ",
            "struct TextSearch ",
        ] {
            assert!(out.contains(s), "missing {s}");
        }
        assert!(out.contains("`public.eql_v3_text_match` — match domain."));
        assert!(out.contains("`public.eql_v3_text_search` — search domain."));
        assert!(out.contains("`public.eql_v3_text_search_ore` — search domain."));
        assert!(out.contains("bf: BloomFilter"));
        // Every ordered text domain is dual-term: equality stays exact via `hm`,
        // and the second term is the ordering one. `_ord` and `_search` are
        // OPE-backed (so `_ord` mirrors `_ord_ope`); `_ord_ore` and `_search_ore`
        // are the by-name block-ORE escape hatches.
        assert_eq!(
            field_idents(&out, "TextOrdOre"),
            ["v", "i", "c", "hm", "ob"]
        );
        assert_eq!(field_idents(&out, "TextOrd"), ["v", "i", "c", "hm", "op"]);
        assert_eq!(
            field_idents(&out, "TextOrdOpe"),
            ["v", "i", "c", "hm", "op"]
        );
        assert_eq!(field_idents(&out, "TextMatch"), ["v", "i", "c", "bf"]);
        assert_eq!(
            field_idents(&out, "TextSearch"),
            ["v", "i", "c", "hm", "op", "bf"]
        );
        assert_eq!(
            field_idents(&out, "TextSearchOre"),
            ["v", "i", "c", "hm", "ob", "bf"]
        );
    }

    /// Every v4 stored filter is `BloomFilter`, whatever other terms the
    /// type has. Every query's filter is `QueryBloomFilter`, built by the
    /// query rule. v3 is untouched.
    #[test]
    fn every_v4_stored_filter_is_one_type() {
        let v4 = render_family_bindings(EqlVersion::V4, family("text"));
        let field = |out: &str, name: &str| {
            let start = out
                .find(&format!("pub struct {name} {{"))
                .unwrap_or_else(|| panic!("no struct {name}"));
            let body = &out[start..];
            let body = &body[..body.find('}').unwrap()];
            body.lines()
                .find(|line| line.contains("pub bf:"))
                .map(|line| line.trim().to_owned())
        };
        assert_eq!(
            field(&v4, "TextSearch").as_deref(),
            Some("pub bf: BloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextSearchOre").as_deref(),
            Some("pub bf: BloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextMatch").as_deref(),
            Some("pub bf: BloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextMatchQuery").as_deref(),
            Some("pub bf: QueryBloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextSearchMatchQuery").as_deref(),
            Some("pub bf: QueryBloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextSearchOreMatchQuery").as_deref(),
            Some("pub bf: QueryBloomFilter,")
        );
        assert_eq!(
            field(&v4, "TextSearchQuery").as_deref(),
            Some("pub bf: Option<QueryBloomFilter>,")
        );
        let v3 = render_family_bindings(EqlVersion::V3, family("text"));
        assert!(!v3.contains("QueryBloomFilter"));
    }

    #[test]
    fn bool_storage_only_family_has_one_struct_no_terms() {
        let out = render_family_bindings(EqlVersion::V3, family("boolean"));
        assert_eq!(out.matches("pub struct ").count(), 1);
        assert!(out.contains("`public.eql_v3_boolean` — storage-only domain."));
        assert_eq!(field_idents(&out, "Boolean"), ["v", "i", "c"]);
        assert!(out.contains("use crate::v3::terms::"));
        assert!(!out.contains("Hmac256"));
        assert!(!out.contains("OreBlock256"));
        assert!(!out.contains("BloomFilter"));
    }

    /// Stack Encrypt produces EQL v4 only (ADR-0002): no v3 struct derives
    /// its traits, and the v4 structs that do name the v4 domain and `v: 4`.
    #[test]
    fn only_v4_structs_derive_stack_encrypt_traits() {
        for f in eql_domains::families_with_scalar_domains() {
            let v3 = if f.is_scalar() {
                render_family_bindings(EqlVersion::V3, f)
            } else {
                render_scalar_only_bindings(EqlVersion::V3, f)
            };
            assert!(!v3.contains("stack_encrypt"), "{}: v3 derives", f.name);
        }
        for (family, domain) in stored_payload_domains().filter(|(_, d)| d.is_scalar()) {
            assert_eq!(
                encryption_gap(EqlVersion::V3, family, domain),
                Some(V3_ENCRYPTION_GAP)
            );
        }
        let text = render_family_bindings(EqlVersion::V4, family("text"));
        assert!(text.contains("derive(stack_encrypt::EncryptTarget)"));
        assert!(text.contains("`public.eql_v4_text_eq` — equality domain."));
        assert!(text.contains("\"eql_v4.query_text_eq\""));
        assert!(
            text.contains("use crate::v4::{DomainType, Labels, SchemaVersion};"),
            "the v4 text file should import `Labels`"
        );
        assert!(!text.contains("eql_v3"));
    }

    #[test]
    fn generate_bindings_writes_family_files_and_inventory_with_markers() {
        let tmp = crate::writer::test_support::tempdir();
        let written = generate_bindings(tmp.path()).unwrap();
        let dir = tmp.path().join("crates/eql-bindings/src/v3");
        let v4 = tmp.path().join("crates/eql-bindings/src/v4");
        // v3: scalar families + json_storage + payload + query_payload +
        // inventory. v4: every family with a scalar domain + targets +
        // answers + inventory + term_formats.
        let families = eql_domains::scalar_families().count();
        let v4_families = eql_domains::families_with_scalar_domains().count();
        assert_eq!(written.len(), (families + 4) + (v4_families + 4));
        assert!(tmp
            .path()
            .join("crates/eql-bindings/src/v4/term_formats.rs")
            .is_file());
        assert!(dir.join("integer.rs").is_file());
        assert!(dir.join("text.rs").is_file());
        assert!(dir.join("json_storage.rs").is_file());
        assert!(dir.join("payload.rs").is_file());
        assert!(dir.join("inventory.rs").is_file());
        assert!(
            !dir.join("targets.rs").exists(),
            "Stack Encrypt targets are v4 only"
        );
        assert!(v4.join("text.rs").is_file());
        assert!(v4.join("json.rs").is_file());
        assert!(v4.join("targets.rs").is_file());
        assert!(v4.join("answers.rs").is_file());
        assert!(v4.join("inventory.rs").is_file());
        for d in [&dir, &v4] {
            assert!(
                !d.join("mod.rs").exists(),
                "mod.rs stays hand-written; not generated"
            );
        }
        for p in &written {
            let body = std::fs::read_to_string(p).unwrap();
            assert!(
                body.starts_with(crate::consts::RUST_GENERATED_MARKER),
                "{p:?}"
            );
        }
    }

    #[test]
    fn render_bindings_is_side_effect_free_and_complete() {
        // generate_bindings renders to memory BEFORE deleting any committed
        // source, so a render panic aborts before deletion. Lock in the
        // load-bearing property: render writes NOTHING to disk. A pre-existing
        // file in the target dir survives the render call untouched, and render
        // returns one entry per family plus json_storage, payload,
        // query_payload and inventory (last).
        let tmp = crate::writer::test_support::tempdir();
        let dir = tmp.path().join(bindings_dir(EqlVersion::V3));
        std::fs::create_dir_all(&dir).unwrap();
        let sentinel = dir.join("integer.rs");
        std::fs::write(&sentinel, "SENTINEL").unwrap();

        let rendered = render_bindings(&dir);

        assert_eq!(rendered.len(), eql_domains::scalar_families().count() + 4);
        assert_eq!(
            std::fs::read_to_string(&sentinel).unwrap(),
            "SENTINEL",
            "render_bindings must not write to disk"
        );
        assert!(rendered.last().unwrap().0.ends_with("inventory.rs"));
        for (p, body) in &rendered {
            assert!(
                body.starts_with(crate::consts::RUST_GENERATED_MARKER),
                "{p:?} body lacks the marker"
            );
        }
    }

    /// Declared variant idents of `enum_name` in generated source, in order.
    fn variant_idents(src: &str, enum_name: &str) -> Vec<String> {
        let file = syn::parse_file(src).expect("generated source parses");
        for item in &file.items {
            if let syn::Item::Enum(e) = item {
                if e.ident == enum_name {
                    return e.variants.iter().map(|v| v.ident.to_string()).collect();
                }
            }
        }
        panic!("enum {enum_name} not found in generated source");
    }

    #[test]
    fn payload_enum_spans_every_stored_domain_in_catalog_order() {
        let out = render_payload_rs();
        assert!(out.starts_with(crate::consts::RUST_GENERATED_MARKER));

        // One variant per catalog (family, domain) pair that is a stored
        // payload: every scalar domain (incl. the bare `eql_v3_json` storage
        // domain) plus the SteVec document (`eql_v3_json_search`). The SteVec
        // entry/query shapes are inventory members but not stored payloads.
        let expected: Vec<String> = CATALOG
            .iter()
            .flat_map(|f| {
                f.domains
                    .iter()
                    .filter(|d| d.is_scalar() || d.full_name(f.name) == "json_search")
                    .map(|d| d.rust_struct_name(f.name))
            })
            .collect();
        assert_eq!(variant_idents(&out, "DomainPayload"), expected);
        assert!(out.contains("SteVecDocument(super::json::SteVecDocument)"));
        assert!(out.contains("Json(super::json::Json)"));
        assert!(!expected.contains(&"SteVecEntry".to_string()));
        assert!(!expected.contains(&"SteVecQuery".to_string()));

        // parse: one arm per stored domain, keyed on the unqualified name,
        // falling through to None for everything else.
        assert!(out.contains(
            "pub fn parse(\n        domain: &str,\n        value: &serde_json::Value,\n    ) -> Option<Result<Self, serde_json::Error>>"
        ));
        assert!(out.contains(r#""eql_v3_integer_eq" =>"#));
        assert!(out.contains("IntegerEq::deserialize(value).map(Self::IntegerEq)"));
        // The bare storage domain and the searchable document have distinct arms.
        assert!(out.contains(r#""eql_v3_json" =>"#));
        assert!(out.contains("Json::deserialize(value).map(Self::Json)"));
        assert!(out.contains(r#""eql_v3_json_search" =>"#));
        assert!(out.contains("SteVecDocument::deserialize(value).map(Self::SteVecDocument)"));
        assert!(out.contains("_ => None,"));
        assert!(out.contains("pub fn as_domain_type(&self) -> &dyn DomainType"));
        assert!(out.contains("pub fn sql_domain(&self) -> &'static str"));
        assert!(out.contains("pub fn domain(&self) -> &'static str"));
    }

    #[test]
    fn query_payload_enum_spans_query_twins_and_stevec_needle() {
        // QueryPayload is generated with one variant per term-bearing
        // scalar query twin (`query_<name>`) plus the SteVec needle
        // (`query_jsonb`), in query_payload_domains() order (scalars, then
        // SteVec). Serialize-only + untagged + no export derives, like
        // DomainPayload.
        let out = render_query_payload_rs();
        assert!(out.starts_with(crate::consts::RUST_GENERATED_MARKER));

        let variants = variant_idents(&out, "QueryPayload");
        // First variant is a scalar twin; last is the SteVec needle.
        assert!(variants.contains(&"IntegerEqQuery".to_string()));
        assert!(variants.contains(&"TextSearchQuery".to_string()));
        assert_eq!(variants.last().unwrap(), "SteVec");
        // No storage-only domain twin (they have no operators).
        assert!(!variants.contains(&"IntegerQuery".to_string()));
        assert!(!variants.contains(&"BooleanQuery".to_string()));
        // One scalar variant per term-bearing scalar domain, + 1 for SteVec.
        let term_bearing: usize = eql_domains::scalar_families()
            .flat_map(|f| f.domains.iter())
            .filter(|d| !d.terms.is_empty())
            .count();
        assert_eq!(variants.len(), term_bearing + 1);

        // parse arms keyed on the unqualified query-domain names.
        assert!(out.contains(r#""query_integer_eq" =>"#));
        assert!(out.contains("IntegerEqQuery::deserialize(value).map(Self::IntegerEqQuery)"));
        assert!(out.contains(r#""query_json" =>"#));
        assert!(out.contains("SteVecQuery::deserialize(value).map(Self::SteVec)"));
        assert!(out.contains("_ => None,"));

        // Serialize-only, untagged, no export derives (mirrors DomainPayload).
        assert!(out.contains("#[derive(Clone, Debug, PartialEq, Serialize)]"));
        assert!(out.contains("#[serde(untagged)]"));
        assert!(
            !out.contains("#[derive(Clone, Debug, PartialEq, Serialize, Deserialize"),
            "QueryPayload must not derive Deserialize"
        );
        assert!(!out.contains("#[ts("), "no ts-rs export on QueryPayload");
        assert!(!out.contains("JsonSchema"), "no schemars on QueryPayload");
        assert!(out.contains("pub fn parse("));
        assert!(out.contains("pub fn as_domain_type(&self) -> &dyn DomainType"));
    }

    #[test]
    fn payload_enum_is_untagged_serialize_only_with_no_export_derives() {
        // The wire form must be exactly the inner struct's, and DomainPayload
        // is a Rust-side ergonomics type: no Deserialize (inference from
        // bytes is unsound — cross-token payloads are byte-identical), and no
        // ts-rs/schemars derives (it must not churn the exported TS/JSON
        // surface).
        let out = render_payload_rs();
        assert!(out.contains("#[derive(Clone, Debug, PartialEq, Serialize)]"));
        assert!(out.contains("#[serde(untagged)]"));
        assert!(
            !out.contains("#[derive(Clone, Debug, PartialEq, Serialize, Deserialize"),
            "DomainPayload must not derive Deserialize"
        );
        assert!(!out.contains("ts_rs"), "no ts-rs on DomainPayload");
        assert!(!out.contains("#[ts("), "no ts-rs export attributes");
        assert!(!out.contains("JsonSchema"), "no schemars on DomainPayload");
        assert!(!out.contains("schema_for!"), "no schema emission");
    }

    #[test]
    fn inventory_enumerates_all_in_catalog_order() {
        let out = render_inventory_rs();
        assert!(out.starts_with(crate::consts::RUST_GENERATED_MARKER));
        assert!(out.contains("pub fn all() -> Vec<Box<dyn DomainType>>"));
        assert!(!out.contains("pub mod "));
        let first = out.find("PhantomData::<super::integer::Integer>").unwrap();
        let last = out
            .find("PhantomData::<super::double::DoubleOrdOpe>")
            .unwrap();
        assert!(first < last);
        for ty in [
            "super::text::Text",
            "super::text::TextEq",
            "super::text::TextMatch",
            "super::text::TextOrdOre",
            "super::text::TextOrd",
            "super::text::TextOrdOpe",
            "super::text::TextSearch",
        ] {
            assert!(
                out.contains(&format!("PhantomData::<{ty}>")),
                "missing {ty}"
            );
        }
        // Both inventories: all() (every CATALOG domain) + all_query() (a twin
        // per term-bearing scalar domain).
        assert!(out.contains("pub fn all() -> Vec<Box<dyn DomainType>>"));
        assert!(out.contains("pub fn all_query() -> Vec<Box<dyn DomainType>>"));
        let entries = out.matches("Box::new(PhantomData::<").count();
        let domains: usize = eql_domains::CATALOG.iter().map(|f| f.domains.len()).sum();
        let query_twins: usize = eql_domains::scalar_families()
            .flat_map(|f| f.domains.iter())
            .filter(|d| !d.terms.is_empty())
            .count();
        assert_eq!(entries, domains + query_twins);
        assert!(out.contains("PhantomData::<super::integer::IntegerEqQuery>"));
    }

    #[test]
    fn generated_impls_thread_term_keys_and_parse_value() {
        // `from_v2` resolves a target domain's required term keys through the
        // trait object (`DomainType::term_json_keys`) and validates converted
        // payloads through `DomainType::parse_value` — both must be emitted on
        // every generated scalar impl, derived from `Term::term_json_keys`.
        let integer = render_family_bindings(EqlVersion::V3, family("integer"));
        assert!(integer.contains("fn term_json_keys_static() -> Option<&'static [&'static str]>"));
        assert!(integer.contains("fn term_json_keys(&self) -> Option<&'static [&'static str]>"));
        assert!(
            integer.contains("fn parse_value("),
            "generated impls must emit parse_value"
        );
        // Storage-only domain: an EMPTY key list (Some, not None — None is the
        // non-scalar SteVec marker).
        assert!(integer.contains("Some(&[])"));
        // Single-term equality domain.
        assert!(integer.contains(r#"&["hm"]"#));
        // OPE ordering domain.
        assert!(integer.contains(r#"&["op"]"#));

        // Multi-term domains list keys in catalog (wire) order.
        let text = render_family_bindings(EqlVersion::V3, family("text"));
        assert!(text.contains(r#"&["hm", "op", "bf"]"#), "text_search keys");
        assert!(
            text.contains(r#"&["hm", "ob", "bf"]"#),
            "text_search_ore keys"
        );
        assert!(text.contains(r#"&["hm", "op"]"#), "text_ord_ope keys");
        assert!(text.contains(r#"&["bf"]"#), "text_match keys");
    }

    #[test]
    fn envelope_fields_match_catalog_keys() {
        // `render_struct` hardcodes the `v`/`i`/`c` envelope triple (each maps to
        // a distinct Rust type) rather than looping `ENVELOPE_KEYS`. Tie the two
        // together: the leading fields of a generated struct must equal
        // `ENVELOPE_KEYS`, in order, so a change to the catalog's envelope keys
        // can't silently diverge from the emitter.
        let out = render_family_bindings(EqlVersion::V3, family("integer"));
        let leading: Vec<String> = field_idents(&out, "Integer");
        let expected: Vec<String> = eql_domains::ENVELOPE_KEYS
            .iter()
            .map(|k| k.to_string())
            .collect();
        assert_eq!(
            leading, expected,
            "the hardcoded envelope triple in render_struct must match \
             eql_domains::ENVELOPE_KEYS (update both together)"
        );
    }

    #[test]
    fn every_catalog_bare_domain_name_has_an_explicit_label() {
        // The "compile-checked catalog" intent: a new bare-domain name must force
        // a capability_label decision, not silently inherit a generic fallback.
        // Every name the catalog actually uses must resolve to one of the known,
        // explicitly-mapped labels.
        let known = [
            "storage-only domain",
            "equality domain",
            "ordering domain",
            "match domain",
            "search domain",
        ];
        for f in eql_domains::scalar_families() {
            for d in f.domains {
                let label = capability_label(d.name);
                assert!(
                    known.contains(&label),
                    "{}.{:?} maps to unexpected label {label:?}",
                    f.name,
                    d.name
                );
            }
        }
    }

    #[test]
    fn render_bindings_skips_non_scalar_families() {
        let tmp = crate::writer::test_support::tempdir();
        let dir = tmp.path().join(bindings_dir(EqlVersion::V3));
        let rendered = render_bindings(&dir);
        // The hand-written SteVec module `json.rs` is never generated...
        assert!(
            !rendered.iter().any(|(p, _)| p.ends_with("json.rs")),
            "json.rs is hand-written; the generator must not emit it"
        );
        // ...but the json family's bare scalar storage domain IS generated into a
        // separate `json_storage.rs` module.
        assert!(
            rendered.iter().any(|(p, _)| p.ends_with("json_storage.rs")),
            "the json family's scalar storage domain must generate json_storage.rs"
        );
        // One file per scalar family + json_storage + payload + query_payload +
        // inventory.
        assert_eq!(rendered.len(), eql_domains::scalar_families().count() + 4);
    }

    #[test]
    fn capability_label_panics_loudly_on_unmapped_name() {
        // An unmapped bare-domain name must abort codegen, not emit generic-but-
        // wrong doc text. Guards against the old silent `_ => "encrypted domain"`
        // fallback creeping back in.
        let err = std::panic::catch_unwind(|| capability_label("totally_new_capability"));
        assert!(
            err.is_err(),
            "capability_label must panic on an unmapped bare domain name"
        );
    }

    #[test]
    fn format_rs_prepends_marker_and_is_rustfmt_clean() {
        // Deliberately mis-spaced input: rustfmt must normalize it, proving the
        // rustfmt pass runs (prettyplease alone would not re-sort imports).
        let out = format_rs(quote! { use b::B; use a::A; pub struct Foo { pub v: u16 } });
        assert_eq!(out.lines().next().unwrap(), RUST_GENERATED_MARKER);
        assert!(out.contains("pub struct Foo"));
        assert!(out.contains("pub v: u16"));
        // rustfmt sorts `use a::A;` before `use b::B;`
        assert!(out.find("use a::A;").unwrap() < out.find("use b::B;").unwrap());
        // Idempotent: re-running rustfmt over the output changes nothing.
        assert_eq!(rustfmt(&out), out);
    }
    /// Plan section 5: catalog-derived coverage, with an explicit reason for
    /// every domain that carries no derive. The catalog is the input, so a
    /// domain added tomorrow fails here until it has a derive or a reason.
    #[test]
    fn every_stored_domain_has_an_encryption_derive_or_a_reason() {
        let mut derived = Vec::new();
        for (family, domain) in stored_payload_domains() {
            match encryption_gap(EqlVersion::V4, family, domain) {
                None => derived.push((family.name, domain.name)),
                // Every reason is a string literal, so "not empty" cannot
                // fail; what can is a reason that describes a different
                // domain than the one it is given. Each reason is tied to the
                // catalog fact that selects it.
                Some(reason) => {
                    let full = domain.full_name(family.name);
                    let expected = if !domain.is_scalar() {
                        "JSON index"
                    } else if plaintext_of(family.name).is_none() {
                        "no Rust plaintext type for this family"
                    } else {
                        panic!("{full}: every domain of a specified family is derived: {reason}")
                    };
                    assert!(reason.contains(expected), "{full}: {reason}");
                }
            }
        }
        // Every derived pair is a real catalog domain, and every catalog
        // derive is listed: the list and the catalog agree both ways.
        assert_eq!(derived, ENCRYPTION_DOMAINS.to_vec());
        // The generated attributes follow the same answer, for the stored
        // struct and its query twin. Exactly the listed pairs derive
        // `EncryptTarget`. Only a stored struct derives `DecryptSource`,
        // because a query operand cannot recover plaintext. Checked here
        // rather than left to the `compile_fail` doctest on the committed
        // text.rs, which fails only after someone regenerates it.
        for (family, domain) in stored_payload_domains() {
            let listed = ENCRYPTION_DOMAINS.contains(&(family.name, domain.name));
            for query in [false, true] {
                let attrs = encryption_attrs(EqlVersion::V4, family, domain, query)
                    .0
                    .to_string();
                // A query whose terms are optional is built by its per-index
                // projections, which derive in its place.
                let projected = query && v4_optional_query_terms(domain);
                assert_eq!(
                    attrs.contains("stack_encrypt :: EncryptTarget"),
                    listed && !projected,
                    "{} (query = {query})",
                    domain.full_name(family.name)
                );
                assert_eq!(
                    attrs.contains("stack_encrypt :: DecryptSource"),
                    listed && !query,
                    "{} (query = {query}): a query operand never decrypts",
                    domain.full_name(family.name)
                );
            }
        }
    }

    #[test]
    fn an_unlisted_equality_only_domain_says_it_is_unlisted() {
        // Not in the catalog, which is why the branch needs a synthetic
        // domain: the only text domain reaching the hm-only branch today has
        // no terms, so a wrong reason there would survive every catalog walk.
        let family = DomainFamily {
            name: "text",
            domains: &[],
        };
        let hm_only = Domain {
            name: "eq_v2",
            terms: &[Term::Hm],
            shape: eql_domains::Shape::Scalar,
        };
        let reason = encryption_gap(EqlVersion::V4, &family, &hm_only).unwrap();
        assert!(
            reason.contains("not listed in ENCRYPTION_DOMAINS"),
            "{reason}"
        );
        assert!(!reason.contains("storage-only"), "{reason}");
    }
}
