//! The declaration of a stored struct: the `Declared` impls.
//!
//! A stored struct with `#[stash(path = ..)]` gets one `Declared<T>` impl
//! for each plaintext. The impl builds the declaration of the struct from
//! three attributes on the struct and from the fields:
//!
//! ```text
//! #[stash(path = "notes")]
//! #[stash(partition(label, TenantId<u64>), bind(UniqueId<u64>))]
//! ```
//!
//! The grammar of `partition(..)` and `bind(..)`:
//!
//! | Written | The component |
//! |---|---|
//! | `partition(TenantId<u64>)` | The caller gives the value at each call: `given::<TenantId<u64>>()` |
//! | `partition(TenantId<u64> = 7)` | The value is fixed: `TenantId::<u64> { 0: 7 }`. A fixed value is an integer literal |
//! | `partition(TenantId<u64> = field(tenant))` | On a stored record only: the value is the passthrough field `tenant` of each plaintext: `from_field::<TenantId<u64>>("tenant")` |
//! | `partition(label, ..)` | Any of the three above, stored as a label: `label(..)` |
//!
//! `bind(..)` takes the same forms. The kind is a Rust type, so a new kind
//! needs no new keyword. A stored struct refuses `= field(name)`: its
//! plaintext is one value, with no fields.
//!
//! Stable Rust cannot write `impl Trait` as an associated type. So the
//! impl names the type of the declaration, adapter by adapter.
//!
//! A proc macro cannot see types. So the code names what the fields add
//! through the struct's `StoredStruct` impl. `IndexedOf` is the ciphertext
//! with the index of each term field. `SegmentOf` is one segment of the
//! path: a label when a field stores the path. The attributes give the
//! rest.

use proc_macro2::{Span, TokenStream};
use quote::{quote, quote_spanned, ToTokens as _};
use syn::meta::ParseNestedMeta;
use syn::parse::ParseStream;
use syn::spanned::Spanned;
use syn::{Expr, ExprLit, Ident, Lit, LitStr, Result, Token, Type, TypePath, UnOp};

/// The value of a partition or a bind.
#[derive(Clone, Debug)]
enum Value {
    /// No value: the caller gives it at each call.
    Given,
    /// An integer literal, such as `7` or `-1`.
    Fixed(Expr),
    /// The passthrough field of a stored record with this name, as in
    /// `field(id)`.
    Field(Ident),
}

/// The role of a component in the declaration: the partition or the bind.
///
/// The order of the variants is the order of the declaration: the
/// partition, then the bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    /// `partition(..)`.
    Partition,
    /// `bind(..)`.
    Bind,
}

impl Role {
    /// Each role, in the order of the declaration.
    const ALL: [Role; 2] = [Role::Partition, Role::Bind];

    /// The key of this role in `#[stash(..)]`, and the name of the method
    /// of the declaration.
    fn key(self) -> &'static str {
        match self {
            Role::Partition => "partition",
            Role::Bind => "bind",
        }
    }

    /// The adapter type of the declaration for this role.
    fn adapter(self) -> &'static str {
        match self {
            Role::Partition => "Partition",
            Role::Bind => "Bind",
        }
    }
}

/// The form of the code of the declaration that the derive writes: its
/// type or its value.
#[derive(Debug, Clone, Copy)]
enum Form {
    /// The type, such as `Labelled<Given<TenantId<u64>>>`.
    Type,
    /// The value, such as `label(given::<TenantId<u64>>())`.
    Value,
}

impl Form {
    /// `tokens` in this form, wrapped as a label when `labelled` is true:
    /// `Labelled<tokens>` for a type, and `label(tokens)` for a value.
    fn labelled(self, labelled: bool, declared: &TokenStream, tokens: TokenStream) -> TokenStream {
        match (labelled, self) {
            (false, _) => tokens,
            (true, Form::Type) => quote!(#declared::Labelled<#tokens>),
            (true, Form::Value) => quote!(#declared::label(#tokens)),
        }
    }
}

/// A partition or a bind, from `partition(..)` or `bind(..)` on the
/// struct.
#[derive(Clone, Debug)]
pub(crate) struct Component {
    /// The role of the component: the partition or the bind.
    role: Role,
    /// The span of the key of the component.
    span: Span,
    /// True when the component is stored as a label: `label` in front.
    labelled: bool,
    /// The kind of the component, such as `TenantId<u64>`.
    kind: TypePath,
    /// Where the value comes from.
    value: Value,
}

/// The item that a `path = ".."` attribute is on. Each item takes one
/// segment, and each has its own refusal of a second one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathItem {
    /// A stored struct: a struct with `plaintext = ..`.
    StoredStruct,
    /// A stored record: a struct with `record = ..`.
    StoredRecord,
    /// A field of a stored record.
    RecordField,
}

impl PathItem {
    /// The refusal of a second segment on the item: a path has one segment
    /// for each node. The text says what to write.
    fn one_segment(self) -> &'static str {
        match self {
            PathItem::StoredStruct => {
                "a path has one segment for each node, and a stored struct is one node. Name it \
                 with one segment, such as `path = \"notes\"`. A value under a parent is a field \
                 of a stored record, and the record states the segment of the parent"
            }
            PathItem::StoredRecord => {
                "a path has one segment for each node, and a stored record is one node. Name it \
                 with one segment, such as `path = \"users\"`"
            }
            PathItem::RecordField => {
                "a field of a stored record has one segment. The record states the segment of the \
                 parent. Name the field with one segment, such as `path = \"email\"`"
            }
        }
    }

    /// The refusal of `field = ".."` on the item, the grammar of the older
    /// derive. The text says what to write.
    fn older_field(self) -> &'static str {
        match self {
            PathItem::StoredRecord => {
                "`field = \"..\"` is the grammar of the older derive. On a stored record, a \
                 partition or a bind reads its value from a passthrough field with `= \
                 field(name)`, as in `bind(UniqueId<u64> = field(id))`. Or leave the value out, \
                 and the caller gives it at each call, as in `bind(UniqueId<u64>)`"
            }
            PathItem::StoredStruct | PathItem::RecordField => {
                "`field = \"..\"` is the grammar of the older derive. On a stored struct, a \
                 partition or a bind takes a kind, such as `bind(UniqueId<u64>)`, and the caller \
                 gives the value at each call. Only a stored record reads a value from a field of \
                 its plaintext"
            }
        }
    }

    /// The refusal of `name: Type` on the item, the grammar of the older
    /// derive. The text says what to write.
    fn older_caller(self) -> &'static str {
        match self {
            PathItem::StoredRecord => {
                "`name: Type` is the grammar of the older derive. On a stored record, a partition \
                 or a bind takes a kind, such as `bind(UniqueId<u64>)`, and the caller gives the \
                 value at each call. To read the value from a passthrough field, write \
                 `bind(UniqueId<u64> = field(id))`"
            }
            PathItem::StoredStruct | PathItem::RecordField => {
                "`name: Type` is the grammar of the older derive. On a stored struct, a partition \
                 or a bind takes a kind, such as `bind(UniqueId<u64>)`, and the caller gives the \
                 value at each call"
            }
        }
    }

    /// The refusal of a value after `=` that the item does not take. The
    /// text says what to write.
    fn not_an_integer(self) -> &'static str {
        match self {
            PathItem::StoredRecord => {
                "a fixed value is an integer literal, such as `7`. To read the value from a \
                 passthrough field, write `field(name)`, as in `bind(UniqueId<u64> = field(id))`. \
                 For any other value, leave the value out, and the caller gives it at each call, \
                 as in `partition(TenantId<u64>)`"
            }
            PathItem::StoredStruct | PathItem::RecordField => {
                "a fixed value is an integer literal, such as `7`. For any other value, leave the \
                 value out, and the caller gives it at each call, as in `partition(TenantId<u64>)`"
            }
        }
    }
}

/// The path of the declaration, from `path = ".."` on the struct.
#[derive(Clone, Debug, Default)]
struct DeclaredPath {
    /// The one segment of the path. `None` with no `path`.
    segment: Option<LitStr>,
}

/// One adapter of the declaration after its indexes: a segment of the
/// path, the partition, or the bind.
struct Adapter {
    /// The name of its type, such as `Path`.
    ty: &'static str,
    /// The name of its method, such as `path`.
    method: &'static str,
    /// Its argument, in the form of the walk.
    argument: TokenStream,
}

/// What [`ContextAttributes::read`] did with an item of `#[stash(..)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// The key is `path`, `partition`, or `bind`. The item is read.
    Read,
    /// The key is another one. Nothing is read.
    OtherKey,
}

/// The message for `field(..)` on a stored struct, whose plaintext is one
/// value with no fields. `argument` is the text inside `field(..)`, as
/// written.
fn field_on_a_stored_struct(argument: &str) -> String {
    format!(
        "`field({argument})` reads a field of the plaintext, and only a stored record has a plaintext \
         with fields. On a stored struct, leave the value out, and the caller gives it at each \
         call, as in `bind(UniqueId<u64>)`"
    )
}

/// The message for `field(..)` with anything but one field name.
const FIELD_NAME: &str = "`field(..)` takes the name of one passthrough field of the stored \
     record, such as `field(id)`";

impl Component {
    /// The component of `role` in `input`: `[label,] KIND [= VALUE]`.
    /// `span` is the span of the key. `item` is the struct that the
    /// attribute is on: only a stored record takes `= field(name)`.
    fn parse(role: Role, span: Span, input: ParseStream, item: PathItem) -> Result<Self> {
        // `label` alone, or `label` before a comma, is the keyword. A kind
        // named `label` would need a path, such as `self::label`.
        let labelled = {
            let fork = input.fork();
            fork.parse::<Ident>()
                .is_ok_and(|ident| ident == "label" && (fork.is_empty() || fork.peek(Token![,])))
        };
        let label = if labelled {
            let label = input.parse::<Ident>()?;
            input.parse::<Option<Token![,]>>()?;
            Some(label)
        } else {
            None
        };
        if input.is_empty() {
            let span = label.map_or_else(|| input.span(), |label| label.span());
            return Err(syn::Error::new(
                span,
                "a partition or a bind needs a kind: the type of its value, such as \
                 `partition(label, TenantId<u64>)`",
            ));
        }
        let kind = match ungrouped_type(input.parse::<Type>()?) {
            Type::Path(path) if path.qself.is_none() => path,
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "the kind of a partition or a bind is a type path, such as `TenantId<u64>`",
                ));
            }
        };
        Self::refuse_the_grammar_of_the_older_derive(&kind, input, item)?;
        let value = if input.parse::<Option<Token![=]>>()?.is_some() {
            Self::parse_value(input, item)?
        } else {
            Value::Given
        };
        if !input.is_empty() {
            return Err(input.error(
                "unexpected tokens: a partition or a bind takes `label`, a kind, and a value, \
                 such as `partition(label, TenantId<u64> = 7)`",
            ));
        }
        Ok(Self {
            role,
            span,
            labelled,
            kind,
            value,
        })
    }

    /// The refusal of `field = ".."` and of `name: Type`, after the kind.
    ///
    /// The older derive took these forms in `bind(..)` and `scope(..)`.
    /// Read in this grammar, `field` would be a kind. The error of the
    /// compiler would then name a type `field` that does not exist. The
    /// message for `item` says what to write there.
    fn refuse_the_grammar_of_the_older_derive(
        kind: &TypePath,
        input: ParseStream,
        item: PathItem,
    ) -> Result<()> {
        let Some(name) = kind.path.get_ident() else {
            return Ok(());
        };
        if name == "field" && input.peek(Token![=]) {
            return Err(syn::Error::new_spanned(name, item.older_field()));
        }
        if input.peek(Token![:]) && !input.peek(Token![::]) {
            return Err(syn::Error::new_spanned(name, item.older_caller()));
        }
        Ok(())
    }

    /// The value after `=`: `field(name)` on a stored record, or an integer
    /// literal.
    ///
    /// A stored struct refuses `field(..)` before its argument is read. So
    /// the message gives the true reason first: the plaintext has no
    /// fields.
    fn parse_value(input: ParseStream, item: PathItem) -> Result<Value> {
        let expr = ungrouped(input.parse()?);
        let Expr::Call(call) = &expr else {
            return Self::integer(expr, item).map(Value::Fixed);
        };
        if !matches!(&*call.func, Expr::Path(path) if path.path.is_ident("field")) {
            return Self::integer(expr, item).map(Value::Fixed);
        }
        if item != PathItem::StoredRecord {
            let argument = call.args.to_token_stream().to_string();
            return Err(syn::Error::new_spanned(
                &expr,
                field_on_a_stored_struct(&argument),
            ));
        }
        match (call.args.len(), call.args.first().cloned().map(ungrouped)) {
            (1, Some(Expr::Path(path))) if path.qself.is_none() => path.path.get_ident().cloned(),
            _ => None,
        }
        .map(Value::Field)
        .ok_or_else(|| syn::Error::new_spanned(&call.args, FIELD_NAME))
    }

    /// `expr` when it is an integer literal, or the refusal of any other
    /// expression. The refusal for `item` says what to write.
    ///
    /// A kind takes a fixed value that is never empty: an integer. A
    /// negative integer is a value of a signed kind, such as
    /// `UniqueId<i64>`. The derive refuses text, because `TenantId("acme")`
    /// is a value that no kind takes.
    fn integer(expr: Expr, item: PathItem) -> Result<Expr> {
        let integer = |expr: &Expr| {
            matches!(
                expr,
                Expr::Lit(ExprLit {
                    lit: Lit::Int(_),
                    ..
                })
            )
        };
        match &expr {
            literal if integer(literal) => Ok(expr),
            Expr::Unary(unary) if matches!(unary.op, UnOp::Neg(_)) => {
                let operand = ungrouped((*unary.expr).clone());
                if integer(&operand) {
                    Ok(Expr::Unary(syn::ExprUnary {
                        expr: Box::new(operand),
                        ..unary.clone()
                    }))
                } else {
                    Err(syn::Error::new_spanned(&expr, item.not_an_integer()))
                }
            }
            _ => Err(syn::Error::new_spanned(&expr, item.not_an_integer())),
        }
    }

    /// This component in the declaration, in `form`. The type is such as
    /// `Labelled<Given<TenantId<u64>>>`. The value is such as
    /// `label(given::<TenantId<u64>>())` or `TenantId::<u64> { 0: 7 }`.
    fn declared(&self, form: Form, declared: &TokenStream) -> TokenStream {
        let kind = &self.kind;
        let inner = match (form, &self.value) {
            (Form::Type, Value::Given) => quote!(#declared::Given<#kind>),
            (Form::Type, Value::Fixed(_)) => quote!(#kind),
            (Form::Type, Value::Field(_)) => quote!(#declared::FromField<#kind>),
            (Form::Value, Value::Given) => quote!(#declared::given::<#kind>()),
            (Form::Value, Value::Field(name)) => {
                let name = name.to_string();
                quote!(#declared::from_field::<#kind>(#name))
            }
            (Form::Value, Value::Fixed(literal)) => {
                let constructor = Self::constructor(kind);
                // The braces and the field name keep the location of the
                // literal. They resolve as code of the derive. So Clippy's
                // `init_numbered_fields` lint does not warn on them.
                let span = literal.span().resolved_at(Span::call_site());
                quote_spanned!(span=> #constructor { 0: #literal })
            }
        };
        form.labelled(self.labelled, declared, inner)
    }

    /// The path of `kind` as an expression: `TenantId::<u64>` for the type
    /// `TenantId<u64>`.
    ///
    /// The derive builds the value with the numbered field, as in
    /// `TenantId::<u64> { 0: 7 }`. A type alias of a tuple struct takes
    /// that form. A call such as `Tenant(7)` does not compile for an alias.
    ///
    /// Clippy's `init_numbered_fields` lint warns on the form in the code of
    /// a program. It does not warn on the code of a macro. So `declared`
    /// resolves the form as code of the derive.
    fn constructor(kind: &TypePath) -> syn::Path {
        let mut path = kind.path.clone();
        for segment in &mut path.segments {
            if let syn::PathArguments::AngleBracketed(arguments) = &mut segment.arguments {
                arguments.colon2_token = Some(Token![::](arguments.lt_token.span));
            }
        }
        path
    }
}

/// What the attributes `path`, `partition`, and `bind` on a stored struct
/// declare.
#[derive(Clone, Debug, Default)]
pub(crate) struct ContextAttributes {
    /// The path of `path = ..`.
    path: DeclaredPath,
    /// The partition and the bind, in the order of the declaration.
    components: Vec<Component>,
}

impl ContextAttributes {
    /// Reads `meta` when its key is `path`, `partition`, or `bind`. Reads
    /// nothing for any other key. `item` is the struct that the attribute
    /// is on: a stored struct or a stored record.
    pub(crate) fn read(&mut self, meta: &ParseNestedMeta, item: PathItem) -> Result<Item> {
        if meta.path.is_ident("path") {
            if self.path.segment.is_some() {
                let one_segment = item.one_segment();
                return Err(meta.error(format!("`path` is given twice: {one_segment}")));
            }
            self.path.segment = Some(Self::parse_path(meta, item)?);
            return Ok(Item::Read);
        }
        let Some(role) = Role::ALL
            .into_iter()
            .find(|role| meta.path.is_ident(role.key()))
        else {
            return Ok(Item::OtherKey);
        };
        if self.component(role).is_some() {
            let key = role.key();
            return Err(meta.error(format!(
                "`{key}` is given twice: a declaration has one {key}. Keep one"
            )));
        }
        let content;
        syn::parenthesized!(content in meta.input);
        self.components
            .push(Component::parse(role, meta.path.span(), &content, item)?);
        self.components.sort_by_key(|component| component.role);
        Ok(Item::Read)
    }

    /// The segment of `path = "notes"` on `item`: a struct, or a field of
    /// a stored record.
    ///
    /// The derive does not check the text. The declaration makes the
    /// segment with `segment!`, at the span of the string, so `segment!`
    /// refuses text that breaks the rule of a path segment.
    pub(crate) fn parse_path(meta: &ParseNestedMeta, item: PathItem) -> Result<LitStr> {
        let expr = ungrouped(meta.value()?.parse()?);
        match &expr {
            Expr::Lit(ExprLit {
                lit: Lit::Str(text),
                ..
            }) => Ok(text.clone()),
            Expr::Array(_) => Err(syn::Error::new_spanned(
                &expr,
                format!("`path` takes one string: {}", item.one_segment()),
            )),
            other => Err(syn::Error::new_spanned(
                other,
                "`path` is a string, such as `path = \"notes\"`",
            )),
        }
    }

    /// The component of `role`, when the struct states one.
    fn component(&self, role: Role) -> Option<&Component> {
        self.components
            .iter()
            .find(|component| component.role == role)
    }

    /// These attributes with a value that the caller gives in place of
    /// each value read from a field: `bind(UniqueId<u64>)` for
    /// `bind(UniqueId<u64> = field(id))`.
    ///
    /// A field of a stored record, alone, has no other field to read a
    /// value from. So the caller gives that value, as for a record whose
    /// declaration states no field.
    pub(crate) fn with_fields_read_given(&self) -> ContextAttributes {
        let mut given = self.clone();
        for component in &mut given.components {
            if let Value::Field(_) = component.value {
                component.value = Value::Given;
            }
        }
        given
    }

    /// Each partition and bind that reads its value from a field, as in
    /// `bind(UniqueId<u64> = field(id))`.
    pub(crate) fn fields_read(&self) -> impl Iterator<Item = FieldRead<'_>> {
        self.components
            .iter()
            .filter_map(|component| match &component.value {
                Value::Field(field) => Some(FieldRead { component, field }),
                Value::Given | Value::Fixed(_) => None,
            })
    }

    /// The first refusal of these attributes: a partition or a bind with
    /// no path. A declaration names its data before its partition and its
    /// bind.
    pub(crate) fn check(&self) -> Result<()> {
        if self.is_declared() {
            return Ok(());
        }
        match self.components.first() {
            None => Ok(()),
            Some(component) => {
                let key = component.role.key();
                Err(syn::Error::new(
                    component.span,
                    format!(
                        "`{key}(..)` needs `path` on the struct: a declaration names its data \
                         before its {key}. Add `#[stash(path = \"..\")]`, such as `#[stash(path \
                         = \"notes\")]`"
                    ),
                ))
            }
        }
    }

    /// The refusal of two label fields in the other order than the labels:
    /// the label of the partition, then the label of the bind.
    ///
    /// `fields` is the name and the type of each field that stores an
    /// encrypted component, in the order of the struct. A field stores the
    /// label of a partition or a bind when its type, as written, is the kind
    /// of that partition or bind. A kind under another name, such as a type
    /// alias, does not match. The check beside the `Declared` impl then
    /// refuses the struct.
    pub(crate) fn check_label_order<'a>(
        &self,
        fields: impl IntoIterator<Item = (&'a Ident, &'a Type)>,
    ) -> Result<()> {
        let labelled_kind = |role| {
            self.component(role)
                .filter(|component| component.labelled)
                .map(|component| component.kind.to_token_stream().to_string())
        };
        let (Some(partition), Some(bind)) =
            (labelled_kind(Role::Partition), labelled_kind(Role::Bind))
        else {
            return Ok(());
        };
        if partition == bind {
            return Ok(());
        }
        let fields: Vec<(&Ident, String)> = fields
            .into_iter()
            .map(|(ident, ty)| (ident, ty.to_token_stream().to_string()))
            .collect();
        let position = |kind: &str| fields.iter().position(|(_, ty)| ty == kind);
        let (Some(partition_at), Some(bind_at)) = (position(&partition), position(&bind)) else {
            return Ok(());
        };
        if partition_at < bind_at {
            return Ok(());
        }
        let (partition_field, bind_field) = (fields[partition_at].0, fields[bind_at].0);
        Err(syn::Error::new_spanned(
            partition_field,
            format!(
                "the field `{partition_field}` stores the label of the partition, and the field \
                 `{bind_field}` above it stores the label of the bind. The label fields are in the \
                 order of the labels: the label of the partition, then the label of the \
                 bind. Move the field `{partition_field}` above the field `{bind_field}`"
            ),
        ))
    }

    /// The segment of `path = ".."`, when the struct states one.
    pub(crate) fn segment(&self) -> Option<&LitStr> {
        self.path.segment.as_ref()
    }

    /// True when the struct states a partition or a bind.
    pub(crate) fn has_partition_or_bind(&self) -> bool {
        !self.components.is_empty()
    }

    /// True when the struct states a path, and so gets the `Declared`
    /// impls.
    pub(crate) fn is_declared(&self) -> bool {
        self.path.segment.is_some()
    }

    /// The call of `segment!` with the segment of `path = ".."`, when the
    /// struct states one. The whole call has the span of the string, so
    /// its refusal of the text points there.
    pub(crate) fn segment_call(&self, declared: &TokenStream) -> Option<TokenStream> {
        self.path.segment.as_ref().map(|text| {
            let declared: TokenStream = declared
                .clone()
                .into_iter()
                .map(|mut token| {
                    token.set_span(token.span().located_at(text.span()));
                    token
                })
                .collect();
            quote_spanned!(text.span()=> #declared::segment!(#text))
        })
    }

    /// Each adapter after the indexes, in `form`: the segment of the path,
    /// then the partition, then the bind.
    ///
    /// `segment` is what the fields make of a segment. In the type form, it
    /// is the type of a segment. In the value form, it is the function that
    /// makes a segment from a `PathSegment`: the `PathSegment` of
    /// `path_segment`, or of `segment!` when `path_segment` is `None`.
    fn adapters(
        &self,
        form: Form,
        declared: &TokenStream,
        segment: &TokenStream,
        path_segment: Option<&TokenStream>,
    ) -> Vec<Adapter> {
        let segments = self.path.segment.iter().map(|text| {
            let argument = match form {
                Form::Type => segment.clone(),
                Form::Value => {
                    let path_segment = path_segment
                        .cloned()
                        .or_else(|| self.segment_call(declared))
                        .unwrap_or_default();
                    quote_spanned!(text.span()=> #segment(#path_segment))
                }
            };
            Adapter {
                ty: "Path",
                method: "path",
                argument,
            }
        });
        let components = self.components.iter().map(|component| Adapter {
            ty: component.role.adapter(),
            method: component.role.key(),
            argument: component.declared(form, declared),
        });
        segments.chain(components).collect()
    }

    /// The type of the declaration, around `indexed`: the type of the
    /// ciphertext with its indexes. `segment` is the type of one segment of
    /// the path.
    pub(crate) fn declaration_type(
        &self,
        declared: &TokenStream,
        indexed: TokenStream,
        segment: &TokenStream,
    ) -> TokenStream {
        self.adapters(Form::Type, declared, segment, None)
            .into_iter()
            .fold(indexed, |inner, adapter| {
                let ty = Ident::new(adapter.ty, Span::call_site());
                let argument = adapter.argument;
                quote!(#declared::#ty<#inner, #argument>)
            })
    }

    /// The value of the declaration, around `indexed`: the ciphertext with
    /// its indexes. The path, the partition, and the bind are added in
    /// that order. `segment` is the function that makes one segment of the
    /// path.
    ///
    /// Each method of `Declaration` is called by its path. A method call
    /// would be ambiguous beside a trait of the program with a method of
    /// the same name.
    pub(crate) fn declaration_value(
        &self,
        declared: &TokenStream,
        indexed: TokenStream,
        segment: &TokenStream,
    ) -> TokenStream {
        self.declaration_value_of(declared, indexed, segment, None)
    }

    /// [`declaration_value`](Self::declaration_value), with the
    /// `PathSegment` of `path_segment` in place of a call of `segment!`.
    /// The derive of a stored record writes the segment once, in a `const`
    /// item. So the refusal of a segment that breaks the rule is one error.
    pub(crate) fn declaration_value_of(
        &self,
        declared: &TokenStream,
        indexed: TokenStream,
        segment: &TokenStream,
        path_segment: Option<&TokenStream>,
    ) -> TokenStream {
        self.adapters(Form::Value, declared, segment, path_segment)
            .into_iter()
            .fold(indexed, |inner, adapter| {
                let method = Ident::new(adapter.method, Span::call_site());
                let argument = adapter.argument;
                quote!(#declared::Declaration::#method(#inner, #argument))
            })
    }
}

/// A partition or a bind of a stored record that reads its value from a
/// passthrough field, as in `bind(UniqueId<u64> = field(id))`.
pub(crate) struct FieldRead<'a> {
    /// The partition or the bind.
    component: &'a Component,
    /// The name of the field, as written in `field(..)`.
    pub(crate) field: &'a Ident,
}

impl FieldRead<'_> {
    /// The key of the component: `partition` or `bind`.
    pub(crate) fn key(&self) -> &'static str {
        self.component.role.key()
    }

    /// The kind of the component, such as `UniqueId<u64>`.
    pub(crate) fn kind(&self) -> &TypePath {
        &self.component.kind
    }
}

/// `expr` without the groups around it that have no delimiter.
///
/// A `macro_rules!` macro wraps each `$value:expr` fragment that it passes
/// on in such a group. So `path = $segment` in a macro reaches the derive
/// as a group around the string.
fn ungrouped(mut expr: Expr) -> Expr {
    while let Expr::Group(group) = expr {
        expr = *group.expr;
    }
    expr
}

/// `ty` without the groups around it that have no delimiter, as
/// [`ungrouped`] does for an expression. A `$kind:ty` fragment reaches the
/// derive in such a group.
fn ungrouped_type(mut ty: Type) -> Type {
    while let Type::Group(group) = ty {
        ty = *group.elem;
    }
    ty
}

#[cfg(test)]
mod tests {
    use syn::parse_quote;
    use syn::DeriveInput;

    use super::*;

    /// The attributes that `input` declares, or the first refusal as text.
    fn read(input: DeriveInput) -> std::result::Result<ContextAttributes, String> {
        let mut attributes = ContextAttributes::default();
        for attr in &input.attrs {
            attr.parse_nested_meta(|meta| {
                match attributes.read(&meta, PathItem::StoredStruct)? {
                    Item::Read => Ok(()),
                    Item::OtherKey => Err(meta.error("not a key of these tests")),
                }
            })
            .map_err(|error| error.to_string())?;
        }
        attributes.check().map_err(|error| error.to_string())?;
        Ok(attributes)
    }

    /// The attributes that the stored record `input` declares.
    fn read_record(input: DeriveInput) -> ContextAttributes {
        let mut attributes = ContextAttributes::default();
        for attr in &input.attrs {
            attr.parse_nested_meta(|meta| {
                match attributes.read(&meta, PathItem::StoredRecord)? {
                    Item::Read => Ok(()),
                    Item::OtherKey => Err(meta.error("not a key of these tests")),
                }
            })
            .expect("the attributes of the record should be read");
        }
        attributes
            .check()
            .expect("the attributes of the record should be read");
        attributes
    }

    /// The refusal of `input`.
    fn refusal(input: DeriveInput) -> String {
        match read(input) {
            Ok(attributes) => panic!("the attributes should be refused: {attributes:?}"),
            Err(error) => error,
        }
    }

    /// `tokens` as text with no spaces.
    fn squeezed(tokens: TokenStream) -> String {
        tokens.to_string().replace(' ', "")
    }

    /// The path that the code names, as `::stack_encrypt::__private::declared`.
    fn declared() -> TokenStream {
        quote!(D)
    }

    /// What the fields make of a segment, as `SegmentOf<Note, String>` or
    /// the function `segment` of `DeclaredComponents`.
    fn segment() -> TokenStream {
        quote!(S)
    }

    mod given_a_path {
        use super::*;

        #[test]
        fn reads_one_segment() {
            let attributes = read(parse_quote! {
                #[stash(path = "notes")]
                struct Note;
            })
            .expect("one segment should be read");

            assert_eq!(
                squeezed(attributes.declaration_value(&declared(), quote!(I), &segment())),
                "D::Declaration::path(I,S(D::segment!(\"notes\")))",
                "the path should be one segment, as the fields make it"
            );
            assert_eq!(
                squeezed(attributes.declaration_type(&declared(), quote!(I), &segment())),
                "D::Path<I,S>",
                "the type should have one path"
            );
        }

        #[test]
        fn refuses_a_list() {
            for input in [
                parse_quote! {
                    #[stash(path = ["users", "email"])]
                    struct Email;
                },
                parse_quote! {
                    #[stash(path = [])]
                    struct Email;
                },
            ] {
                let refused = refusal(input);

                assert!(
                    refused.contains("a path has one segment for each node")
                        && refused.contains("A value under a parent is a field of a stored record"),
                    "a list should be refused, with the record for a value under a parent: \
                     {refused}"
                );
            }
        }

        #[test]
        fn refuses_a_path_that_is_not_text() {
            let refused = refusal(parse_quote! {
                #[stash(path = users)]
                struct Email;
            });

            assert!(
                refused.contains("`path` is a string"),
                "a path that is not a string should be refused: {refused}"
            );
        }

        #[test]
        fn refuses_a_second_path() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", path = "email")]
                struct Email;
            });

            assert!(
                refused.contains("`path` is given twice"),
                "a second path should be refused: {refused}"
            );
        }
    }

    mod given_a_partition_and_a_bind {
        use super::*;

        fn note() -> ContextAttributes {
            read(parse_quote! {
                #[stash(path = "notes")]
                #[stash(partition(label, TenantId<u64>), bind(UniqueId<u64>))]
                struct Note;
            })
            .expect("the attributes of a note should be read")
        }

        #[test]
        fn a_component_with_no_value_is_given() {
            let attributes = note();

            assert_eq!(
                squeezed(attributes.declaration_value(&declared(), quote!(I), &segment())),
                "D::Declaration::bind(D::Declaration::partition(D::Declaration::path(I,S(D::\
                 segment!(\"notes\"))),D::label(D::given::<TenantId<u64>>())),D::given::<\
                 UniqueId<u64>>())",
                "each component with no value should be given by the caller"
            );
        }

        #[test]
        fn names_the_type_of_each_component() {
            let attributes = note();

            assert_eq!(
                squeezed(attributes.declaration_type(&declared(), quote!(I), &segment())),
                "D::Bind<D::Partition<D::Path<I,S>,D::Labelled<D::Given<TenantId<\
                 u64>>>>,D::Given<UniqueId<u64>>>",
                "the type should name the path, the partition, and the bind"
            );
        }

        #[test]
        fn a_component_with_a_literal_is_fixed() {
            let attributes = read(parse_quote! {
                #[stash(path = "settings", partition(TenantId<u64> = 7), bind(label, UniqueId<i64> = -1))]
                struct Setting;
            })
            .expect("fixed components should be read");

            assert_eq!(
                squeezed(attributes.declaration_value(&declared(), quote!(I), &segment())),
                "D::Declaration::bind(D::Declaration::partition(D::Declaration::path(I,S(D::\
                 segment!(\"settings\"))),TenantId::<u64>{0:7}),D::label(UniqueId::<i64>{0:-1}))",
                "a literal should be the value of the kind"
            );
            assert_eq!(
                squeezed(attributes.declaration_type(&declared(), quote!(I), &segment())),
                "D::Bind<D::Partition<D::Path<I,S>,TenantId<u64>>,D::Labelled<\
                 UniqueId<i64>>>",
                "a fixed component should have the type of its kind"
            );
        }

        #[test]
        fn takes_a_kind_of_any_path() {
            let attributes = read(parse_quote! {
                #[stash(path = "notes", partition(::stack_encrypt::context::TenantId<u64> = 7))]
                struct Note;
            })
            .expect("a kind of a longer path should be read");

            assert_eq!(
                squeezed(attributes.declaration_value(&declared(), quote!(I), &segment())),
                "D::Declaration::partition(D::Declaration::path(I,S(D::segment!(\"notes\"))),::\
                 stack_encrypt::context::TenantId::<u64>{0:7})",
                "the kind should be built by its path"
            );
        }

        #[test]
        fn refuses_a_fixed_value_that_is_not_an_integer() {
            for value in [
                quote!("acme"),
                quote!(1.5),
                quote!(-1.5),
                quote!(true),
                quote!(b'a'),
            ] {
                let input: DeriveInput = parse_quote! {
                    #[stash(path = "users", partition(TenantId<u64> = #value))]
                    struct User;
                };

                let refused = refusal(input);

                assert!(
                    refused.contains("a fixed value is an integer literal, such as `7`"),
                    "the value `{value}` should be refused: {refused}"
                );
            }
        }

        #[test]
        fn refuses_the_grammar_of_the_older_derive() {
            for (component, why) in [
                (
                    quote!(bind(field = "id")),
                    "`field = \"..\"` is the grammar of the older derive",
                ),
                (
                    quote!(partition(field = "tenant")),
                    "`field = \"..\"` is the grammar of the older derive",
                ),
                (
                    quote!(bind(row: u128)),
                    "`name: Type` is the grammar of the older derive",
                ),
            ] {
                let input: DeriveInput = parse_quote! {
                    #[stash(path = "users", #component)]
                    struct User;
                };

                let refused = refusal(input);

                assert!(
                    refused.contains(why),
                    "`{component}` should be refused with `{why}`: {refused}"
                );
            }
        }

        #[test]
        fn refuses_a_value_read_from_a_field() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", bind(UniqueId<u64> = field(id)))]
                struct User;
            });

            assert!(
                refused.contains(
                    "`field(id)` reads a field of the plaintext, and only a stored record"
                ),
                "a value read from a field should be refused on a stored struct: {refused}"
            );
        }

        #[test]
        fn refuses_a_value_read_from_a_field_before_the_name_of_the_field() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", bind(UniqueId<u64> = field("id")))]
                struct User;
            });

            assert!(
                refused.contains(
                    "`field(\"id\")` reads a field of the plaintext, and only a stored record"
                ),
                "a stored struct should refuse `field(..)` before it reads the name: {refused}"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_literal() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", partition(TenantId<u64> = TENANT))]
                struct User;
            });

            assert!(
                refused.contains("a fixed value is an integer literal"),
                "a constant should be refused: {refused}"
            );
        }

        #[test]
        fn refuses_a_component_with_no_kind() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", partition(label))]
                struct User;
            });

            assert!(
                refused.contains("needs a kind"),
                "`label` alone should be refused: {refused}"
            );
        }

        #[test]
        fn refuses_tokens_after_the_value() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", partition(TenantId<u64> = 7, label))]
                struct User;
            });

            assert!(
                refused.contains("unexpected tokens"),
                "tokens after the value should be refused: {refused}"
            );
        }

        #[test]
        fn refuses_a_kind_that_is_not_a_type_path() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", partition(&'static str))]
                struct User;
            });

            assert!(
                refused.contains("is a type path"),
                "a reference should be refused as a kind: {refused}"
            );
        }

        #[test]
        fn refuses_a_second_partition() {
            let refused = refusal(parse_quote! {
                #[stash(path = "users", partition(TenantId<u64>), partition(TenantId<u32>))]
                struct User;
            });

            assert!(
                refused.contains("`partition` is given twice"),
                "a second partition should be refused: {refused}"
            );
        }

        #[test]
        fn refuses_a_bind_with_no_path() {
            let refused = refusal(parse_quote! {
                #[stash(bind(UniqueId<u64>))]
                struct User;
            });

            assert!(
                refused.contains("`bind(..)` needs `path` on the struct"),
                "a bind with no path should be refused: {refused}"
            );
        }
    }

    mod given_a_value_read_from_a_field {
        use super::*;

        /// An account of a tenant read from the field `tenant`, bound to
        /// its own `id`, with a labelled bind.
        fn account() -> ContextAttributes {
            read_record(parse_quote! {
                #[stash(path = "accounts", partition(TenantId<u64> = field(tenant)))]
                #[stash(bind(label, UniqueId<u64> = field(id)))]
                struct Account;
            })
        }

        #[test]
        fn the_record_reads_each_value_from_its_field() {
            let attributes = account();

            assert_eq!(
                squeezed(attributes.declaration_type(&declared(), quote!(I), &segment())),
                "D::Bind<D::Partition<D::Path<I,S>,D::FromField<TenantId<u64>>>,D::Labelled<\
                 D::FromField<UniqueId<u64>>>>",
                "each value should be read from its field"
            );
        }

        #[test]
        fn a_field_alone_takes_each_value_from_the_caller() {
            let given = account().with_fields_read_given();

            assert_eq!(
                squeezed(given.declaration_value(&declared(), quote!(I), &segment())),
                "D::Declaration::bind(D::Declaration::partition(D::Declaration::path(I,S(D::\
                 segment!(\"accounts\"))),D::given::<TenantId<u64>>()),D::label(D::given::<\
                 UniqueId<u64>>()))",
                "each value read from a field should be given by the caller, with its label"
            );
            assert_eq!(
                squeezed(given.declaration_type(&declared(), quote!(I), &segment())),
                "D::Bind<D::Partition<D::Path<I,S>,D::Given<TenantId<u64>>>,D::Labelled<\
                 D::Given<UniqueId<u64>>>>",
                "the type should name each value as given"
            );
            assert_eq!(
                given.fields_read().count(),
                0,
                "a field alone should read no field"
            );
        }
    }

    mod given_two_label_fields {
        use super::*;

        /// The attributes of a note with a labelled partition and a
        /// labelled bind.
        fn note() -> ContextAttributes {
            read(parse_quote! {
                #[stash(path = "notes")]
                #[stash(partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
                struct Note;
            })
            .expect("the attributes of a note should be read")
        }

        /// The result of the check of the label order of fields with these
        /// names and types, in this order.
        fn checked(attributes: &ContextAttributes, fields: &[(Ident, Type)]) -> Result<()> {
            attributes.check_label_order(fields.iter().map(|(ident, ty)| (ident, ty)))
        }

        #[test]
        fn takes_the_fields_in_the_order_of_the_labels() {
            let fields = [
                (parse_quote!(tenant), parse_quote!(TenantId<u64>)),
                (parse_quote!(row), parse_quote!(UniqueId<u64>)),
            ];

            let checked = checked(&note(), &fields);

            assert!(
                checked.is_ok(),
                "the label of the partition, then the label of the bind, should be taken: \
                 {checked:?}"
            );
        }

        #[test]
        fn refuses_the_fields_in_the_other_order() {
            let fields = [
                (parse_quote!(row), parse_quote!(UniqueId<u64>)),
                (parse_quote!(tenant), parse_quote!(TenantId<u64>)),
            ];

            let refused = checked(&note(), &fields)
                .expect_err("the label of the bind first should be refused")
                .to_string();

            assert!(
                refused.contains(
                    "the label of the partition, then the label of the bind. Move the field \
                     `tenant` above the field `row`"
                ),
                "the refusal should state the order: {refused}"
            );
        }

        #[test]
        fn leaves_a_type_under_another_name_to_the_check_of_the_impl() {
            let fields = [
                (parse_quote!(row), parse_quote!(RowId)),
                (parse_quote!(tenant), parse_quote!(TenantId<u64>)),
            ];

            let checked = checked(&note(), &fields);

            assert!(
                checked.is_ok(),
                "a type alias should not match a kind as written: {checked:?}"
            );
        }

        #[test]
        fn takes_any_order_when_the_bind_is_not_a_label() {
            let attributes = read(parse_quote! {
                #[stash(path = "notes")]
                #[stash(partition(label, TenantId<u64>), bind(UniqueId<u64>))]
                struct Note;
            })
            .expect("the attributes should be read");
            let fields = [
                (parse_quote!(row), parse_quote!(UniqueId<u64>)),
                (parse_quote!(tenant), parse_quote!(TenantId<u64>)),
            ];

            let checked = checked(&attributes, &fields);

            assert!(
                checked.is_ok(),
                "with one label, the order should not be checked here: {checked:?}"
            );
        }
    }
}
