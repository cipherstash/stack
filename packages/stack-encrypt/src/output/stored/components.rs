//! The hidden items that the code of a stored struct names.
//!
//! `#[derive(EncryptTarget)]` reads no type by its name. It reads the
//! encrypted component of each field from the type of the field, through
//! [`EncryptedFrom::Component`]. The items of this module do the rest. A
//! developer implements none of them. Each one is sealed, but
//! [`StoredStruct`]: the derive implements it in the crate of the struct.
//!
//! The example at the end is the code that the derive writes for one small
//! struct. The sections before it say what each item does, and where the
//! example uses it.
//!
//! # Three words
//!
//! - An *encrypted component* is one of the things an output has: the
//!   sealed value, the path, one term, or one label. [`EncryptedComponent`]
//!   is the trait of its engine type.
//! - A *kind* is a type that says how a field takes its component.
//!   [`EncryptedComponent::Kind`] names the kind of each component, such as
//!   [`TermKind`] for a term. Each kind implements [`TakesComponent`].
//! - A *slot* is a field of the visitor. It stores the component of one
//!   field of the struct, as an `Option`, until the visitor has read every
//!   component.
//!
//! # The way in: each component is offered to each field
//!
//! The reader gives the visitor each encrypted component of the output, one
//! at a time. The visitor offers the component to each slot, in the order
//! of the fields. [`TakesComponent`] is how the kind of a field takes a
//! component: a method of it, such as `offer_term`, returns the result.
//!
//! The result is an [`Offer`]: what the slot did with the component.
//! `Taken` has the slot with the component in it. `Declined` has the slot
//! and the component. The component goes on to the next slot.
//!
//! A kind takes a component of its own kind only, and only into an empty
//! slot. So a second term of one kind goes to the next field of that kind,
//! and a label the same way. The visitor refuses a component that no slot
//! takes, through [`VisitorError`]. For a term or a label, either no field
//! stores its kind, or each field of its kind already has one.
//!
//! After the last component, `into_component` takes the component out of
//! each slot. An empty slot gives the refusal of its kind, such as a
//! missing term.
//!
//! # The way back: the types of the fields make the shape of the output
//!
//! [`ComponentsSoFar`] holds the encrypted components of the fields so far:
//! the sealed value, the path, the list of the terms, and the labels.
//! [`NoComponents`] is the start. In it the sealed value and the path are
//! [`Missing`]. Its lists are empty.
//!
//! [`AddComponent`] adds the component of one field, by the kind of the
//! field:
//!
//! - the sealed value and the path take the place of a `Missing`;
//! - a term goes at the end of the list of the terms;
//! - a label goes at the end of a [`Listed`] list of labels;
//! - a field of every label makes the labels [`Collected`].
//!
//! A component with no place has no `AddComponent` impl. A second sealed
//! value is one. Then the struct does not compile.
//!
//! [`OutputComponents`] reads the result as the components of an output. It
//! needs a sealed value. It gives the empty path when no field stores a
//! path.
//!
//! The type of the result is the shape of the output too. [`TermsOf`] and
//! [`LabelsOf`] read it. So `transcode` takes only an output with the terms
//! of the fields, in their order. [`SameLabels`] checks the labels of the
//! output. [`LabelsFromStored`] builds the labels of the output on the way
//! back.
//!
//! # One impl for each plaintext
//!
//! [`StoredStruct`] has one impl for each plaintext of the struct. It is the
//! one place that names the encrypted components of the struct for a
//! plaintext. The derive writes one more impl for each plaintext of a
//! struct with a path, [`Declared`], and that impl reads the components
//! through [`StoredStruct`]. Every other impl of the derive is generic over
//! the plaintext, and bounded by it. So a field that does not fit is
//! reported once, at the impl of [`StoredStruct`].
//!
//! # The declaration of a struct with a path
//!
//! A struct with `#[stash(path = ..)]` gets a [`Declared`] impl for each
//! plaintext too. The derive cannot see which field is a term, or which
//! field stores the path. So the declaration reads the same fold:
//! [`DeclaredComponents`] reads the components of every field.
//!
//! - Each term adds its index, in the order of the fields, through
//!   [`TermIndexes`] and [`TermIndex`]. [`IndexedOf`] names the result.
//! - A field that stores the path makes the segment of the path a label.
//!   [`SegmentOf`] names one segment.
//! - The attributes on the struct give the segment, the partition, and the
//!   bind.
//!
//! The labels of the fields must match the labelled partition and bind of
//! the attributes. [`check_declared`] checks it, through [`SameLabels`]. The
//! other kinds add nothing to the declaration.
//!
//! # The items, and where the example uses them
//!
//! | Item | What it does | Where in the example |
//! |---|---|---|
//! | [`EncryptedFrom`], [`ComponentOf`] | The encrypted component that a field type stores. | Each slot, `into_stored`, and `try_into_components`. |
//! | [`EncryptedComponent`], [`KindOf`] | The kind of a component. | Each offer, and each `with_component`. |
//! | [`TakesComponent`] | Offers a component to a slot, and takes the component out at the end. | The four methods of `OutputVisitor`, and `into_stored`. |
//! | [`Offer`] | The answer to an offer: taken, or declined. | Each `match` in the four methods. |
//! | [`NoComponents`], [`ComponentsSoFar`], [`Missing`] | The components of the fields so far. | `try_into_components`, and the `Components` type. |
//! | [`AddComponent`] | Adds the component of one field. | The `Components` type, and each `with_component`. |
//! | [`Listed`], [`Collected`] | The labels: a list of label fields, or one field of every label. | `Listed`, in the comment on the `Components` type. |
//! | [`OutputComponents`] | The components of the fields, as the components of an output. | `into_output`. |
//! | [`StoredStruct`] | The one impl for a plaintext. | `impl StoredStruct<String> for Email`. |
//! | [`TermsOf`], [`LabelsOf`] | The terms and the labels of the output. | The `Transcode` and `IntoOutput` impls. |
//! | [`SameLabels`] | Checks the labels of the output. | The `Transcode` and `IntoOutput` impls. |
//! | [`LabelsFromStored`] | The labels of the output, on the way back. | `into_output`. |
//! | [`Nothing`] | The component of a field that stores none, in an EQL type. | Not used: `version` has a default. |
//! | [`DeclaredComponents`], [`IndexedOf`], [`SegmentOf`] | What the components of the fields add to the declaration. | `impl Declared<String> for Email`. |
//! | [`TermIndexes`], [`TermIndex`] | The index of each term, in the order of the fields. | Behind `IndexedOf`: `equality()`, for `hm`. |
//! | [`check_declared`] | Checks that the struct is built from the typed output of its declaration. | The `const` item after the `Declared` impl. |
//!
//! # Example
//!
//! The struct `Email` stores each kind of encrypted component once, and a
//! version. It has a path, so it has a declaration. The code after the
//! struct is all the code that the derive writes for it, by hand.
//!
//! It is the same code, with three changes. Names that start with `__`,
//! such as `__slot_0`, are shortened. The derive names each item by its path through
//! `stack_encrypt::__private`, and the example imports it. The doc comment
//! of the visitor is left out.
//!
//! ```
//! use core::marker::PhantomData;
//!
//! use stack_encrypt::context::{given, label, Given, Labelled, TenantId};
//! use stack_encrypt::decrypt::DecryptionDeclaration as _;
//! use stack_encrypt::encrypt::{
//!     self, ciphertext, equality, Declaration, EncryptionDeclaration as _, Partition,
//! };
//! use stack_encrypt::index::EqualityTerm;
//! use stack_encrypt::output::stored::{
//!     check_declared, AddComponent, ComponentOf, ComponentsSoFar, Declared, DeclaredComponents,
//!     EncryptedFrom, IndexedOf, KindOf, LabelsFromStored, LabelsOf, Listed, NoComponents, Offer,
//!     OutputComponents, SameLabels, SegmentOf, StoredStruct, TakesComponent, TermsOf, TranscodeError,
//!     VisitorError,
//! };
//! use stack_encrypt::output::{
//!     AsValueKind, Ciphertext, Encrypted, HList, IntoOutput, Label, OutputVisitor, OutputsReader,
//!     Path, Reader as _, Term, Transcode, UnsupportedShape, Visitor,
//! };
//! use stack_encrypt::{segment, SealedValue, StackCipher};
//!
//! // The struct, as a program writes it. The derive writes the code after it.
//! // #[derive(EncryptTarget)]
//! // #[stash(plaintext = String, error = TranscodeError)]
//! // #[stash(path = "emails", partition(label, TenantId<u64>))]
//! pub struct Email {
//!     // #[stash(default = Self::VERSION)]
//!     version: u8,
//!     path: Path,
//!     sealed: SealedValue,
//!     hm: EqualityTerm,
//!     tenant: TenantId<u64>,
//! }
//!
//! impl Email {
//!     /// The version of each stored email.
//!     const VERSION: u8 = 1;
//! }
//!
//! // 1. The visitor: one slot for each field that stores an encrypted
//! //    component. `version` stores none, so it has no slot.
//! pub struct EmailVisitor<T>
//! where
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//! {
//!     path: Option<ComponentOf<Path, T>>,
//!     sealed: Option<ComponentOf<SealedValue, T>>,
//!     hm: Option<ComponentOf<EqualityTerm, T>>,
//!     tenant: Option<ComponentOf<TenantId<u64>, T>>,
//!     plaintext: PhantomData<fn() -> T>,
//! }
//!
//! // Each impl of the visitor has this `where` clause. Each field type stores
//! // a component of `T`. The error builds each refusal, and converts the error
//! // of each field type and of each kind.
//! //
//! //     Path: EncryptedFrom<T>,
//! //     SealedValue: EncryptedFrom<T>,
//! //     EqualityTerm: EncryptedFrom<T>,
//! //     TenantId<u64>: EncryptedFrom<T>,
//! //     TranscodeError: VisitorError
//! //         + From<<Path as EncryptedFrom<T>>::Error>
//! //         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//! //         + ... the same two for `SealedValue`, `EqualityTerm` and `TenantId<u64>`
//!
//! // 2. `new`, and `into_stored`: the struct from the slots, once every
//! //    component has been offered.
//! impl<T> EmailVisitor<T>
//! where
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//!     TranscodeError: VisitorError
//!         + From<<Path as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//!         + From<<SealedValue as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::Error>
//!         + From<<EqualityTerm as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::Error>
//!         + From<<TenantId<u64> as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::Error>,
//! {
//!     /// A visitor that has read no component of an output.
//!     pub fn new() -> Self {
//!         Self { path: None, sealed: None, hm: None, tenant: None, plaintext: PhantomData }
//!     }
//!
//!     /// The struct of each component that the visitor read.
//!     fn into_stored(self) -> Result<Email, TranscodeError> {
//!         Ok(Email {
//!             version: Email::VERSION,
//!             path: <Path as EncryptedFrom<T>>::from_component(
//!                 <KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::into_component::<TranscodeError>(self.path, "path")?,
//!             )?,
//!             sealed: <SealedValue as EncryptedFrom<T>>::from_component(
//!                 <KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::into_component::<TranscodeError>(self.sealed, "sealed")?,
//!             )?,
//!             hm: <EqualityTerm as EncryptedFrom<T>>::from_component(
//!                 <KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::into_component::<TranscodeError>(self.hm, "hm")?,
//!             )?,
//!             tenant: <TenantId<u64> as EncryptedFrom<T>>::from_component(
//!                 <KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::into_component::<TranscodeError>(self.tenant, "tenant")?,
//!             )?,
//!         })
//!     }
//! }
//!
//! impl<T> Default for EmailVisitor<T>
//! where
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//!     TranscodeError: VisitorError
//!         + From<<Path as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//!         + From<<SealedValue as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::Error>
//!         + From<<EqualityTerm as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::Error>
//!         + From<<TenantId<u64> as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::Error>,
//! {
//!     fn default() -> Self {
//!         Self::new()
//!     }
//! }
//!
//! // 3. The four methods of `OutputVisitor`. Each one offers its component to
//! //    each slot, in the order of the fields. The first slot that takes it
//! //    ends the method. When no slot takes it, the method refuses it.
//! impl<T> OutputVisitor<SealedValue> for EmailVisitor<T>
//! where
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//!     TranscodeError: VisitorError
//!         + From<<Path as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//!         + From<<SealedValue as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::Error>
//!         + From<<EqualityTerm as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::Error>
//!         + From<<TenantId<u64> as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::Error>,
//! {
//!     type Error = TranscodeError;
//!
//!     fn ciphertext(self, leaf: SealedValue) -> Result<Self, TranscodeError> {
//!         let Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: _ } = self;
//!         let (slot_0, leaf) = match <KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::offer_ciphertext(slot_0, leaf) {
//!             Offer::Taken(slot_0) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_0, leaf) => (slot_0, leaf),
//!         };
//!         // `sealed` is the field that takes it: its kind is `CiphertextKind`.
//!         let (slot_1, leaf) = match <KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::offer_ciphertext(slot_1, leaf) {
//!             Offer::Taken(slot_1) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_1, leaf) => (slot_1, leaf),
//!         };
//!         let (slot_2, leaf) = match <KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::offer_ciphertext(slot_2, leaf) {
//!             Offer::Taken(slot_2) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_2, leaf) => (slot_2, leaf),
//!         };
//!         let (slot_3, leaf) = match <KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::offer_ciphertext(slot_3, leaf) {
//!             Offer::Taken(slot_3) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_3, leaf) => (slot_3, leaf),
//!         };
//!         let _ = (slot_0, slot_1, slot_2, slot_3, leaf);
//!         Err(<TranscodeError as From<UnsupportedShape>>::from(UnsupportedShape))
//!     }
//!
//!     fn path(self, path1: Path) -> Result<Self, TranscodeError> {
//!         let Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: _ } = self;
//!         // `path` is the field that takes it: its kind is `PathKind`.
//!         let (slot_0, path1) = match <KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::offer_path(slot_0, path1) {
//!             Offer::Taken(slot_0) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_0, path1) => (slot_0, path1),
//!         };
//!         let (slot_1, path1) = match <KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::offer_path(slot_1, path1) {
//!             Offer::Taken(slot_1) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_1, path1) => (slot_1, path1),
//!         };
//!         let (slot_2, path1) = match <KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::offer_path(slot_2, path1) {
//!             Offer::Taken(slot_2) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_2, path1) => (slot_2, path1),
//!         };
//!         let (slot_3, path1) = match <KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::offer_path(slot_3, path1) {
//!             Offer::Taken(slot_3) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_3, path1) => (slot_3, path1),
//!         };
//!         let _ = (slot_0, slot_1, slot_2, slot_3, path1);
//!         Err(<TranscodeError as VisitorError>::path_not_stored())
//!     }
//!
//!     fn label<LABEL>(self, label: &LABEL) -> Result<Self, TranscodeError>
//!     where
//!         LABEL: Label,
//!     {
//!         let Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: _ } = self;
//!         let (slot_0, label) = match <KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::offer_label(slot_0, label)? {
//!             Offer::Taken(slot_0) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_0, label) => (slot_0, label),
//!         };
//!         let (slot_1, label) = match <KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::offer_label(slot_1, label)? {
//!             Offer::Taken(slot_1) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_1, label) => (slot_1, label),
//!         };
//!         let (slot_2, label) = match <KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::offer_label(slot_2, label)? {
//!             Offer::Taken(slot_2) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_2, label) => (slot_2, label),
//!         };
//!         // `tenant` is the field that takes a label whose key is `tenant_id`:
//!         // its kind is `LabelKind`.
//!         let (slot_3, label) = match <KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::offer_label(slot_3, label)? {
//!             Offer::Taken(slot_3) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_3, label) => (slot_3, label),
//!         };
//!         let _ = (slot_0, slot_1, slot_2, slot_3, label);
//!         Err(<TranscodeError as VisitorError>::label_not_stored(<LABEL as Label>::KEY))
//!     }
//!
//!     fn term<TERM>(self, term: TERM) -> Result<Self, TranscodeError>
//!     where
//!         TERM: Term,
//!     {
//!         let Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: _ } = self;
//!         let (slot_0, term) = match <KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::offer_term(slot_0, term) {
//!             Offer::Taken(slot_0) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_0, term) => (slot_0, term),
//!         };
//!         let (slot_1, term) = match <KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::offer_term(slot_1, term) {
//!             Offer::Taken(slot_1) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_1, term) => (slot_1, term),
//!         };
//!         // `hm` is the field that takes an equality term: its kind is
//!         // `TermKind`.
//!         let (slot_2, term) = match <KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::offer_term(slot_2, term) {
//!             Offer::Taken(slot_2) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_2, term) => (slot_2, term),
//!         };
//!         let (slot_3, term) = match <KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::offer_term(slot_3, term) {
//!             Offer::Taken(slot_3) => return Ok(Self { path: slot_0, sealed: slot_1, hm: slot_2, tenant: slot_3, plaintext: PhantomData }),
//!             Offer::Declined(slot_3, term) => (slot_3, term),
//!         };
//!         let _ = (slot_0, slot_1, slot_2, slot_3, term);
//!         Err(<TranscodeError as VisitorError>::term_not_stored(std::any::type_name::<TERM>()))
//!     }
//! }
//!
//! // 4. `Visitor`: the reader offers each component of one value, then the
//! //    visitor builds the struct. A sequence or a record is refused by the
//! //    default methods of `Visitor`.
//! impl<T> Visitor<SealedValue> for EmailVisitor<T>
//! where
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//!     TranscodeError: VisitorError
//!         + From<<Path as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//!         + From<<SealedValue as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::Error>
//!         + From<<EqualityTerm as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::Error>
//!         + From<<TenantId<u64> as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::Error>,
//! {
//!     type Value = Email;
//!     type Error = TranscodeError;
//!
//!     fn encrypted<READER>(self, reader: READER) -> Result<Email, TranscodeError>
//!     where
//!         READER: OutputsReader<SealedValue>,
//!     {
//!         OutputsReader::read_outputs(reader, self)?.into_stored()
//!     }
//! }
//!
//! // 5. `StoredStruct<String>`: the one impl for the plaintext `String`.
//! //    `AddComponent` adds the component of each field to the components
//! //    before it, starting from `NoComponents`. A field that does not fit has
//! //    no `AddComponent` impl, so this impl is where the compiler reports it.
//! impl StoredStruct<String> for Email {
//!     // This type is
//!     // `ComponentsSoFar<SealedValue, Path, HList![EqualityTerm], Listed<HList![TenantId<u64>]>>`.
//!     type Components = <KindOf<TenantId<u64>, String> as AddComponent<
//!         ComponentOf<TenantId<u64>, String>,
//!         <KindOf<EqualityTerm, String> as AddComponent<
//!             ComponentOf<EqualityTerm, String>,
//!             <KindOf<SealedValue, String> as AddComponent<
//!                 ComponentOf<SealedValue, String>,
//!                 <KindOf<Path, String> as AddComponent<ComponentOf<Path, String>, NoComponents>>::Components,
//!             >>::Components,
//!         >>::Components,
//!     >>::Components;
//!     type Error = TranscodeError;
//!     // The segment of `path = "emails"`.
//!     const SEGMENT: Option<&'static str> = Some("emails");
//!     // The struct states a partition: `partition(label, TenantId<u64>)`.
//!     const HAS_PARTITION_OR_BIND: bool = true;
//!
//!     fn try_into_components(self) -> Result<Self::Components, TranscodeError> {
//!         let components = <NoComponents>::none();
//!         let components = components.with_component::<KindOf<Path, String>, ComponentOf<Path, String>>(
//!             <Path as EncryptedFrom<String>>::try_into_component(self.path)?,
//!         );
//!         let components = components.with_component::<KindOf<SealedValue, String>, ComponentOf<SealedValue, String>>(
//!             <SealedValue as EncryptedFrom<String>>::try_into_component(self.sealed)?,
//!         );
//!         let components = components.with_component::<KindOf<EqualityTerm, String>, ComponentOf<EqualityTerm, String>>(
//!             <EqualityTerm as EncryptedFrom<String>>::try_into_component(self.hm)?,
//!         );
//!         let components = components.with_component::<KindOf<TenantId<u64>, String>, ComponentOf<TenantId<u64>, String>>(
//!             <TenantId<u64> as EncryptedFrom<String>>::try_into_component(self.tenant)?,
//!         );
//!         Ok(components)
//!     }
//! }
//!
//! // 6. `Transcode`: `output.transcode::<Email>()` for an output whose terms
//! //    are the terms of the fields, in their order, and whose labels match.
//! impl<T, LABELS> Transcode<SealedValue, Encrypted<T, TermsOf<Email, T>, LABELS>> for Email
//! where
//!     Email: StoredStruct<T>,
//!     LABELS: SameLabels<LabelsOf<Email, T>>,
//!     Path: EncryptedFrom<T>,
//!     SealedValue: EncryptedFrom<T>,
//!     EqualityTerm: EncryptedFrom<T>,
//!     TenantId<u64>: EncryptedFrom<T>,
//!     TranscodeError: VisitorError
//!         + From<<Path as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<Path, T> as TakesComponent<ComponentOf<Path, T>>>::Error>
//!         + From<<SealedValue as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<SealedValue, T> as TakesComponent<ComponentOf<SealedValue, T>>>::Error>
//!         + From<<EqualityTerm as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<EqualityTerm, T> as TakesComponent<ComponentOf<EqualityTerm, T>>>::Error>
//!         + From<<TenantId<u64> as EncryptedFrom<T>>::Error>
//!         + From<<KindOf<TenantId<u64>, T> as TakesComponent<ComponentOf<TenantId<u64>, T>>>::Error>,
//! {
//!     type Visitor = EmailVisitor<T>;
//!
//!     fn visitor() -> EmailVisitor<T> {
//!         EmailVisitor::new()
//!     }
//! }
//!
//! // 7. `IntoOutput`: the way back. `OutputComponents` gives the components of
//! //    the fields as the components of an output, and `LabelsFromStored` gives
//! //    its labels.
//! impl<T, LABELS> IntoOutput<Encrypted<T, TermsOf<Email, T>, LABELS>> for Email
//! where
//!     Email: StoredStruct<T, Error = TranscodeError>,
//!     T: AsValueKind,
//!     LABELS: SameLabels<LabelsOf<Email, T>> + LabelsFromStored<LabelsOf<Email, T>>,
//!     TranscodeError: VisitorError + From<<LABELS as LabelsFromStored<LabelsOf<Email, T>>>::Error>,
//! {
//!     type Error = TranscodeError;
//!
//!     fn into_output(self) -> Result<Encrypted<T, TermsOf<Email, T>, LABELS>, TranscodeError> {
//!         let (leaf, path1, terms, labels) = OutputComponents::into_components(StoredStruct::<T>::try_into_components(self)?);
//!         let ciphertext = Ciphertext::<T, SealedValue>::try_from_leaf(leaf)?;
//!         let labels = <LABELS as LabelsFromStored<LabelsOf<Email, T>>>::from_stored(labels)?;
//!         Ok(<Encrypted<T, TermsOf<Email, T>, LABELS>>::from_parts(ciphertext, path1, terms, labels))
//!     }
//! }
//!
//! // 8. `Declared<String>`: the declaration of the plaintext `String`. The
//! //    struct has a path, so the derive writes it. `IndexedOf` is the
//! //    ciphertext with the index of each term field: `equality()`, for `hm`.
//! //    `SegmentOf` is a labelled segment, because `path` stores the path.
//! //    `path` and `partition(..)` on the struct give the rest.
//! impl Declared<String> for Email {
//!     type Declaration = Partition<
//!         encrypt::Path<IndexedOf<Email, String>, SegmentOf<Email, String>>,
//!         Labelled<Given<TenantId<u64>>>,
//!     >;
//!
//!     fn declaration() -> Self::Declaration {
//!         Declaration::partition(
//!             Declaration::path(
//!                 <<Email as StoredStruct<String>>::Components as DeclaredComponents<String>>::indexed_ciphertext(),
//!                 <<Email as StoredStruct<String>>::Components as DeclaredComponents<String>>::segment(segment!("emails")),
//!             ),
//!             label(given::<TenantId<u64>>()),
//!         )
//!     }
//! }
//!
//! // The struct is built from the typed output of its declaration.
//! const _: fn() = check_declared::<Email, String>;
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // The `Components` type of `StoredStruct<String>` is the type in the
//! // comment on it.
//! let _: PhantomData<<Email as StoredStruct<String>>::Components> =
//!     PhantomData::<ComponentsSoFar<SealedValue, Path, HList![EqualityTerm], Listed<HList![TenantId<u64>]>>>;
//!
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//!
//! // The declaration of an email is the declaration written by hand.
//! let _: <Email as Declared<String>>::Declaration = ciphertext()
//!     .of::<String>()
//!     .index(equality())
//!     .path(label(segment!("emails")))
//!     .partition(label(given::<TenantId<u64>>()));
//!
//! // The output of an email: its path, its equality term, and its tenant.
//! type EmailOutput = Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]>;
//! let output: EmailOutput = <Email as Declared<String>>::declaration()
//!     .encrypt("ada@example.com", &keyset)
//!     .typed()
//!     .with_partition(TenantId(42u64))
//!     .await?;
//! let term = output.term::<EqualityTerm, _>().clone();
//!
//! // The way in: the reader offers each component to the hand-written visitor.
//! let email = output.read(EmailVisitor::<String>::new())?;
//! assert_eq!(email.version, Email::VERSION, "the version should be the constant");
//! assert_eq!(email.path, Path::from_texts(["emails"])?, "the path should be stored");
//! assert_eq!(email.hm, term, "the term should be stored");
//! assert_eq!(email.tenant, TenantId(42), "the tenant should be stored");
//!
//! // The way back: the components of the fields become an output again.
//! let back: EmailOutput = email.into_output()?;
//! let (ciphertext, path, terms, labels) = back.into_parts();
//! assert_eq!(path, Path::from_texts(["emails"])?, "the path should come back");
//! assert_eq!(terms.0, term, "the term should come back");
//! assert_eq!(labels.0, TenantId(42), "the tenant should come back");
//!
//! // The declaration opens the output.
//! let back = EmailOutput::from_parts(ciphertext, path, terms, labels);
//! let text: String = <Email as Declared<String>>::declaration()
//!     .decrypt_typed(back, &cipher)
//!     .expect(TenantId(42u64))
//!     .await?;
//! assert_eq!(text, "ada@example.com", "the email should open");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

use core::convert::Infallible;

use super::{Declared, DeclaredOutputOf, EncryptedFrom, StoredLabels, VisitorError};
use crate::__private::PrivateTrait;
use crate::context::{label, Labelled, PathSegment, TenantId, UniqueId};
use crate::decrypt::Decrypts;
use crate::encrypt::adapters::OneIndexForEachOperator;
use crate::encrypt::{
    ciphertext, equality, matching, ope, ore, ore_block, Ciphertext, Declaration,
    DecryptOutputFold, EncryptionDeclaration, Encrypts, IndexDeclaration, IndexPlaintext, Indexed,
    MatchIndexUnder, OrderIndex, OrderValue, TakesAnIndex,
};
use crate::index::{EqualityTerm, MatchConfig, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use crate::output::{
    AsValueKind, DeserializeLabel, HCons, HNil, Label, LabelList, Path, Push, Term, Transcode,
};
use crate::target::{Ope, Ore, OreBlock};
use crate::{Equality, Orderable, SealedValue};

use super::LabelValueError;

/// The parameter of `PrivateTrait` for the items of this module. With a
/// parameter of its own, the impls here give a type nothing that another
/// trait of this crate accepts.
pub struct FromStored;

/// The encrypted component of a field that stores none of the output.
///
/// A struct with both halves of the derives needs `#[stash(default)]` on
/// the `v` and the `l` of an EQL type, for the older half. So the typed
/// half of such a struct reads no `default`. Its version field stores this
/// component instead: the visitor makes the field with
/// `from_component(Nothing)`, and the way back drops it. The type leaves
/// with the older interface. A new stored struct marks its version field
/// `#[stash(default = Self::VERSION)]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Nothing;

/// The engine type of an encrypted component, and the kind that takes it
/// from the visitor.
///
/// [`EncryptedFrom::Component`] names one. The kind is a type, not a value,
/// so the derive reads the component of a field from the type of the field
/// alone.
/// This crate implements it for each engine type of a component.
pub trait EncryptedComponent: PrivateTrait<FromStored> + Sized {
    /// The kind of this component, such as [`TermKind`].
    type Kind: TakesComponent<Self>;
}

/// The kind of the sealed value: [`SealedValue`].
pub struct CiphertextKind;

/// The kind of the labelled path: [`Path`].
pub struct PathKind;

/// The kind of one term, such as an [`EqualityTerm`].
pub struct TermKind;

/// The kind of one label, such as a `TenantId<u64>`.
pub struct LabelKind;

/// The kind of every label: a type that implements [`StoredLabels`].
pub struct LabelsKind;

/// The kind of no encrypted component: [`Nothing`].
pub struct NothingKind;

macro_rules! sealed {
    ($($kind:ty),*) => {$(
        impl PrivateTrait<FromStored> for $kind {}
    )*};
}

sealed!(
    CiphertextKind,
    PathKind,
    TermKind,
    LabelKind,
    LabelsKind,
    NothingKind
);

/// What a field did with an encrypted component that the visitor offered
/// to it.
///
/// The visitor offers each component to each field, in the order of the
/// fields. A field that takes the component keeps it. A field that does
/// not gives it back, for the next field. The field's slot moves through the
/// offer, so no field is borrowed.
pub enum Offer<SLOT, VALUE> {
    /// The field took the component. `SLOT` is the field's slot with it.
    Taken(SLOT),
    /// The field did not take the component, and gives it back as `VALUE`.
    Declined(SLOT, VALUE),
}

/// How the kind of an encrypted component takes that component from the
/// visitor.
///
/// The slot of a field is an `Option` of its component. The visitor offers
/// each component to each slot. A kind takes only the component of its own
/// kind, and only into an empty slot. A second component of one kind goes
/// on to the next field, and the visitor refuses it when no field takes it.
pub trait TakesComponent<COMPONENT>: PrivateTrait<FromStored> {
    /// Why the slot cannot take a label. For a field of one label, the
    /// value is not a value of the field. For a field of every label, it is
    /// that field's error.
    type Error;

    /// Offers the sealed value of the output.
    fn offer_ciphertext(
        slot: Option<COMPONENT>,
        leaf: SealedValue,
    ) -> Offer<Option<COMPONENT>, SealedValue> {
        Offer::Declined(slot, leaf)
    }

    /// Offers the labelled path of the output.
    fn offer_path(slot: Option<COMPONENT>, path: Path) -> Offer<Option<COMPONENT>, Path> {
        Offer::Declined(slot, path)
    }

    /// Offers one label of the output.
    ///
    /// # Errors
    ///
    /// [`TakesComponent::Error`] when the slot takes the label and cannot
    /// store it.
    fn offer_label<LABEL>(
        slot: Option<COMPONENT>,
        label: &LABEL,
    ) -> Result<Offer<Option<COMPONENT>, &LABEL>, Self::Error>
    where
        LABEL: Label,
    {
        Ok(Offer::Declined(slot, label))
    }

    /// Offers one term of the output.
    fn offer_term<TERM>(slot: Option<COMPONENT>, term: TERM) -> Offer<Option<COMPONENT>, TERM>
    where
        TERM: Term,
    {
        Offer::Declined(slot, term)
    }

    /// The component in `slot`, after the visitor has offered every
    /// component.
    ///
    /// # Errors
    ///
    /// The refusal of `ERROR` for a missing component. `field` names the field,
    /// for a missing term.
    fn into_component<ERROR>(
        slot: Option<COMPONENT>,
        field: &'static str,
    ) -> Result<COMPONENT, ERROR>
    where
        ERROR: VisitorError;
}

impl TakesComponent<SealedValue> for CiphertextKind {
    type Error = Infallible;

    fn offer_ciphertext(
        slot: Option<SealedValue>,
        leaf: SealedValue,
    ) -> Offer<Option<SealedValue>, SealedValue> {
        match slot {
            None => Offer::Taken(Some(leaf)),
            Some(_) => Offer::Declined(slot, leaf),
        }
    }

    fn into_component<ERROR>(
        slot: Option<SealedValue>,
        _: &'static str,
    ) -> Result<SealedValue, ERROR>
    where
        ERROR: VisitorError,
    {
        slot.ok_or_else(ERROR::ciphertext_missing)
    }
}

impl TakesComponent<Path> for PathKind {
    type Error = Infallible;

    fn offer_path(slot: Option<Path>, path: Path) -> Offer<Option<Path>, Path> {
        match slot {
            None => Offer::Taken(Some(path)),
            Some(_) => Offer::Declined(slot, path),
        }
    }

    fn into_component<ERROR>(slot: Option<Path>, _: &'static str) -> Result<Path, ERROR>
    where
        ERROR: VisitorError,
    {
        slot.ok_or_else(ERROR::path_missing)
    }
}

/// A term field takes a term of its own type only.
impl<STORED> TakesComponent<STORED> for TermKind
where
    STORED: Term,
{
    type Error = Infallible;

    fn offer_term<TERM>(slot: Option<STORED>, term: TERM) -> Offer<Option<STORED>, TERM>
    where
        TERM: Term,
    {
        if slot.is_some() {
            return Offer::Declined(slot, term);
        }
        match term.downcast::<STORED>() {
            Ok(stored) => Offer::Taken(Some(stored)),
            Err(term) => Offer::Declined(slot, term),
        }
    }

    fn into_component<ERROR>(slot: Option<STORED>, field: &'static str) -> Result<STORED, ERROR>
    where
        ERROR: VisitorError,
    {
        slot.ok_or_else(|| ERROR::term_missing(field))
    }
}

/// A field of one label takes the label of its key.
///
/// The label is read through the JSON of its value, not through its type.
/// So a label of a dynamic declaration, whose value is a `DynamicValue`,
/// is read as a `TenantId<u64>` too.
impl<STORED> TakesComponent<STORED> for LabelKind
where
    STORED: DeserializeLabel,
{
    type Error = LabelValueError;

    fn offer_label<LABEL>(
        slot: Option<STORED>,
        label: &LABEL,
    ) -> Result<Offer<Option<STORED>, &LABEL>, LabelValueError>
    where
        LABEL: Label,
    {
        if slot.is_some() || LABEL::KEY != STORED::KEY {
            return Ok(Offer::Declined(slot, label));
        }
        let read = serde_json::to_string(label.value()).ok().and_then(|text| {
            let mut form = serde_json::Deserializer::from_str(&text);
            let read = STORED::deserialize_label(&mut form).ok()?;
            form.end().ok().map(|()| read)
        });
        read.map(|stored| Offer::Taken(Some(stored)))
            .ok_or_else(|| LabelValueError::new(LABEL::KEY))
    }

    fn into_component<ERROR>(slot: Option<STORED>, _: &'static str) -> Result<STORED, ERROR>
    where
        ERROR: VisitorError,
    {
        slot.ok_or_else(|| ERROR::label_missing(STORED::KEY))
    }
}

/// A field of every label takes each label. With no label, it is
/// `Default::default()`.
impl<STORED> TakesComponent<STORED> for LabelsKind
where
    STORED: StoredLabels,
{
    type Error = STORED::Error;

    fn offer_label<LABEL>(
        slot: Option<STORED>,
        label: &LABEL,
    ) -> Result<Offer<Option<STORED>, &LABEL>, STORED::Error>
    where
        LABEL: Label,
    {
        slot.unwrap_or_default()
            .with_label(label)
            .map(|stored| Offer::Taken(Some(stored)))
    }

    fn into_component<ERROR>(slot: Option<STORED>, _: &'static str) -> Result<STORED, ERROR>
    where
        ERROR: VisitorError,
    {
        Ok(slot.unwrap_or_default())
    }
}

/// A field of no encrypted component takes none. Its component is never
/// missing.
impl TakesComponent<Nothing> for NothingKind {
    type Error = Infallible;

    fn into_component<ERROR>(_: Option<Nothing>, _: &'static str) -> Result<Nothing, ERROR>
    where
        ERROR: VisitorError,
    {
        Ok(Nothing)
    }
}

macro_rules! components_of_one_kind {
    ($($component:ty => $kind:ty),*) => {$(
        impl PrivateTrait<FromStored> for $component {}

        impl EncryptedComponent for $component {
            type Kind = $kind;
        }
    )*};
}

components_of_one_kind!(
    SealedValue => CiphertextKind,
    Path => PathKind,
    EqualityTerm => TermKind,
    Nothing => NothingKind
);

macro_rules! order_terms {
    ($($term:ident),*) => {$(
        impl<T> PrivateTrait<FromStored> for $term<T> where T: Orderable {}

        impl<T> EncryptedComponent for $term<T>
        where
            T: Orderable + 'static,
        {
            type Kind = TermKind;
        }
    )*};
}

order_terms!(OreTerm, OpeTerm, OreBlockTerm);

impl<C> PrivateTrait<FromStored> for MatchTerms<C> where C: MatchConfig {}

/// The match terms under the options of `C`.
impl<C> EncryptedComponent for MatchTerms<C>
where
    C: MatchConfig,
{
    type Kind = TermKind;
}

macro_rules! labels {
    ($($label:ident),*) => {$(
        impl<VALUE> PrivateTrait<FromStored> for $label<VALUE> {}

        impl<VALUE> EncryptedComponent for $label<VALUE>
        where
            $label<VALUE>: DeserializeLabel,
        {
            type Kind = LabelKind;
        }
    )*};
}

labels!(TenantId, UniqueId);

impl<STORED> PrivateTrait<FromStored> for STORED where STORED: StoredLabels {}

/// A type of every label is its own encrypted component.
impl<STORED> EncryptedComponent for STORED
where
    STORED: StoredLabels,
{
    type Kind = LabelsKind;
}

macro_rules! stores_itself {
    ($($component:ty),*) => {$(
        /// The encrypted component is stored as it is, for every plaintext.
        impl<PLAINTEXT> EncryptedFrom<PLAINTEXT> for $component {
            type Component = $component;
            type Error = Infallible;

            fn from_component(component: $component) -> Result<Self, Infallible> {
                Ok(component)
            }

            fn try_into_component(self) -> Result<$component, Infallible> {
                Ok(self)
            }
        }
    )*};
}

stores_itself!(SealedValue, Path, EqualityTerm, Nothing);

macro_rules! order_terms_store_themselves {
    ($($term:ident),*) => {$(
        /// An order term is stored as it is, for its own plaintext only. An
        /// `Option` of a plaintext is never `Orderable`.
        impl<T> EncryptedFrom<T> for $term<T>
        where
            T: Orderable + 'static,
        {
            type Component = Self;
            type Error = Infallible;

            fn from_component(term: Self) -> Result<Self, Infallible> {
                Ok(term)
            }

            fn try_into_component(self) -> Result<Self, Infallible> {
                Ok(self)
            }
        }
    )*};
}

order_terms_store_themselves!(OreTerm, OpeTerm, OreBlockTerm);

/// Match terms are stored as they are, for a plaintext of `String` only.
/// The match index derives no terms for a null.
impl<C> EncryptedFrom<String> for MatchTerms<C>
where
    C: MatchConfig,
{
    type Component = Self;
    type Error = Infallible;

    fn from_component(terms: Self) -> Result<Self, Infallible> {
        Ok(terms)
    }

    fn try_into_component(self) -> Result<Self, Infallible> {
        Ok(self)
    }
}

macro_rules! labels_store_themselves {
    ($($label:ident),*) => {$(
        /// A label is stored as it is, for every plaintext.
        impl<PLAINTEXT, VALUE> EncryptedFrom<PLAINTEXT> for $label<VALUE>
        where
            $label<VALUE>: DeserializeLabel,
        {
            type Component = Self;
            type Error = Infallible;

            fn from_component(label: Self) -> Result<Self, Infallible> {
                Ok(label)
            }

            fn try_into_component(self) -> Result<Self, Infallible> {
                Ok(self)
            }
        }
    )*};
}

labels_store_themselves!(TenantId, UniqueId);

/// The encrypted component that `FIELD` stores for the plaintext
/// `PLAINTEXT`.
pub type ComponentOf<FIELD, PLAINTEXT> = <FIELD as EncryptedFrom<PLAINTEXT>>::Component;

/// The kind of the encrypted component that `FIELD` stores for the
/// plaintext `PLAINTEXT`.
pub type KindOf<FIELD, PLAINTEXT> = <ComponentOf<FIELD, PLAINTEXT> as EncryptedComponent>::Kind;

/// An encrypted component that no field before has stored: the sealed
/// value or the path.
pub struct Missing;

/// The labels of a struct with a field for each label, in the order of
/// the fields. `LIST` is a list type, such as `HList![TenantId<u64>]`.
pub struct Listed<LIST>(pub LIST);

/// The labels of a struct with a field of every label: that field's
/// encrypted component.
pub struct Collected<STORED>(pub STORED);

/// The encrypted components of a struct, after the fields so far: the
/// sealed value, the path, the list of the terms, and the labels.
///
/// Each component starts [`Missing`], or empty. [`AddComponent`] adds the
/// component of each field.
pub struct ComponentsSoFar<CIPHERTEXT, PATH, TERMS, LABELS> {
    ciphertext: CIPHERTEXT,
    path: PATH,
    terms: TERMS,
    labels: LABELS,
}

impl<CIPHERTEXT, PATH, TERMS, LABELS> PrivateTrait<FromStored>
    for ComponentsSoFar<CIPHERTEXT, PATH, TERMS, LABELS>
{
}

/// The encrypted components before the first field: none.
pub type NoComponents = ComponentsSoFar<Missing, Missing, HNil, Listed<HNil>>;

impl NoComponents {
    /// The components before the first field: none.
    pub fn none() -> Self {
        Self {
            ciphertext: Missing,
            path: Missing,
            terms: HNil,
            labels: Listed(HNil),
        }
    }
}

impl<CIPHERTEXT, PATH, TERMS, LABELS> ComponentsSoFar<CIPHERTEXT, PATH, TERMS, LABELS> {
    /// These components with `component` added, by its kind `KIND`.
    ///
    /// The derive calls it for each field, in their order. It names these
    /// components as `Self`. So [`AddComponent`] reports a component that
    /// does not fit, not a mismatch of types.
    pub fn with_component<KIND, COMPONENT>(
        self,
        component: COMPONENT,
    ) -> <KIND as AddComponent<COMPONENT, Self>>::Components
    where
        KIND: AddComponent<COMPONENT, Self>,
    {
        KIND::add(component, self)
    }
}

/// Adds the encrypted component of one field: the components after a field
/// of the kind `Self` adds `COMPONENT` to `COMPONENTS`.
///
/// A component that does not fit has no impl, so the struct does not compile.
/// A second sealed value or path does not fit. Nor does a field of every
/// label beside a field of one label.
#[diagnostic::on_unimplemented(
    message = "a field stores `{COMPONENT}`, and the fields before it leave no place for it",
    label = "this field does not fit beside the fields before it",
    note = "a struct has at most one field for the path. A stored struct has one field for the sealed value, and either one field for every label or one field for each label. A query struct has no field for the sealed value and no field for a label"
)]
pub trait AddComponent<COMPONENT, COMPONENTS>: PrivateTrait<FromStored> {
    /// The components with `COMPONENT` added.
    type Components;

    /// `components` with `component` added. The way back calls it for each
    /// field.
    fn add(component: COMPONENT, components: COMPONENTS) -> Self::Components;
}

impl<PATH, TERMS, LABELS> AddComponent<SealedValue, ComponentsSoFar<Missing, PATH, TERMS, LABELS>>
    for CiphertextKind
{
    type Components = ComponentsSoFar<SealedValue, PATH, TERMS, LABELS>;

    fn add(
        leaf: SealedValue,
        components: ComponentsSoFar<Missing, PATH, TERMS, LABELS>,
    ) -> Self::Components {
        ComponentsSoFar {
            ciphertext: leaf,
            path: components.path,
            terms: components.terms,
            labels: components.labels,
        }
    }
}

impl<CIPHERTEXT, TERMS, LABELS>
    AddComponent<Path, ComponentsSoFar<CIPHERTEXT, Missing, TERMS, LABELS>> for PathKind
{
    type Components = ComponentsSoFar<CIPHERTEXT, Path, TERMS, LABELS>;

    fn add(
        path: Path,
        components: ComponentsSoFar<CIPHERTEXT, Missing, TERMS, LABELS>,
    ) -> Self::Components {
        ComponentsSoFar {
            ciphertext: components.ciphertext,
            path,
            terms: components.terms,
            labels: components.labels,
        }
    }
}

/// A term goes at the end of the list of the terms.
impl<TERM, CIPHERTEXT, PATH, TERMS, LABELS>
    AddComponent<TERM, ComponentsSoFar<CIPHERTEXT, PATH, TERMS, LABELS>> for TermKind
where
    TERMS: Push<TERM>,
{
    type Components = ComponentsSoFar<CIPHERTEXT, PATH, TERMS::Output, LABELS>;

    fn add(
        term: TERM,
        components: ComponentsSoFar<CIPHERTEXT, PATH, TERMS, LABELS>,
    ) -> Self::Components {
        ComponentsSoFar {
            ciphertext: components.ciphertext,
            path: components.path,
            terms: components.terms.push(term),
            labels: components.labels,
        }
    }
}

/// A label goes at the end of the list of the labels.
impl<LABEL, CIPHERTEXT, PATH, TERMS, LIST>
    AddComponent<LABEL, ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Listed<LIST>>> for LabelKind
where
    LIST: Push<LABEL>,
{
    type Components = ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Listed<LIST::Output>>;

    fn add(
        label: LABEL,
        components: ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Listed<LIST>>,
    ) -> Self::Components {
        ComponentsSoFar {
            ciphertext: components.ciphertext,
            path: components.path,
            terms: components.terms,
            labels: Listed(components.labels.0.push(label)),
        }
    }
}

/// A field of every label comes only where no field of a label came
/// before it.
impl<STORED, CIPHERTEXT, PATH, TERMS>
    AddComponent<STORED, ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Listed<HNil>>> for LabelsKind
{
    type Components = ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Collected<STORED>>;

    fn add(
        labels: STORED,
        components: ComponentsSoFar<CIPHERTEXT, PATH, TERMS, Listed<HNil>>,
    ) -> Self::Components {
        ComponentsSoFar {
            ciphertext: components.ciphertext,
            path: components.path,
            terms: components.terms,
            labels: Collected(labels),
        }
    }
}

impl<COMPONENTS> AddComponent<Nothing, COMPONENTS> for NothingKind {
    type Components = COMPONENTS;

    fn add(_: Nothing, components: COMPONENTS) -> COMPONENTS {
        components
    }
}

/// The encrypted components of every field, read as the components of an
/// output. With a sealed value, they are the shape of the output that the
/// struct is built from.
#[diagnostic::on_unimplemented(
    message = "a stored struct needs one field that stores the sealed value",
    label = "no field of this struct stores the sealed value",
    note = "the type of the field that stores the sealed value has `SealedValue` as its component, as `SealedValue` itself does"
)]
pub trait OutputComponents: PrivateTrait<FromStored> {
    /// The list of the terms, in the order of the fields.
    type Terms;

    /// The labels: [`Listed`] or [`Collected`].
    type Labels;

    /// The sealed value, the path, the terms, and the labels. A struct
    /// with no field for the path gives the empty path.
    fn into_components(self) -> (SealedValue, Path, Self::Terms, Self::Labels);
}

impl<TERMS, LABELS> OutputComponents for ComponentsSoFar<SealedValue, Missing, TERMS, LABELS> {
    type Terms = TERMS;
    type Labels = LABELS;

    fn into_components(self) -> (SealedValue, Path, TERMS, LABELS) {
        (self.ciphertext, Path::empty(), self.terms, self.labels)
    }
}

impl<TERMS, LABELS> OutputComponents for ComponentsSoFar<SealedValue, Path, TERMS, LABELS> {
    type Terms = TERMS;
    type Labels = LABELS;

    fn into_components(self) -> (SealedValue, Path, TERMS, LABELS) {
        (self.ciphertext, self.path, self.terms, self.labels)
    }
}

/// The labels of an output that a struct is built from. `Self` is the
/// output's list of labels. `SLOT` is the labels of the struct.
///
/// A struct with a field for each label is built from its own list only.
/// A struct with a field of every label is built from any list.
#[diagnostic::on_unimplemented(
    message = "the output has the labels `{Self}`, and the fields of the struct store the labels `{SLOT}`",
    label = "the labels of the output do not match the fields",
    note = "a struct with a field for each label is built from an output with those labels, in the order of the fields"
)]
pub trait SameLabels<SLOT>: PrivateTrait<FromStored> {}

impl PrivateTrait<FromStored> for HNil {}

impl<LABEL, REST> PrivateTrait<FromStored> for HCons<LABEL, REST> {}

impl<LIST> SameLabels<Listed<LIST>> for LIST where LIST: PrivateTrait<FromStored> {}

impl<LIST, STORED> SameLabels<Collected<STORED>> for LIST where
    LIST: LabelList + PrivateTrait<FromStored>
{
}

/// The list of labels that the way back gives, from the labels of the
/// struct: `Self` is the list, such as `HList![TenantId<u64>]`.
///
/// From [`Listed`], the list is the list of the label fields. From
/// [`Collected`], each label of the list is read from the field of every
/// label, in the order of the list. A reference to that field is the third
/// form: the read goes through it, one label at a time.
pub trait LabelsFromStored<FROM>: PrivateTrait<FromStored> + Sized {
    /// Why a label of the list is not read.
    type Error;

    /// The labels of this list, from `from`.
    ///
    /// # Errors
    ///
    /// The error of the field of every label, for the first label that it
    /// does not give back.
    fn from_stored(from: FROM) -> Result<Self, Self::Error>;
}

impl<LIST> LabelsFromStored<Listed<LIST>> for LIST
where
    LIST: PrivateTrait<FromStored>,
{
    type Error = Infallible;

    fn from_stored(from: Listed<LIST>) -> Result<LIST, Infallible> {
        Ok(from.0)
    }
}

impl<LIST, STORED> LabelsFromStored<Collected<STORED>> for LIST
where
    STORED: StoredLabels,
    LIST: for<'a> LabelsFromStored<&'a STORED, Error = STORED::Error>,
{
    type Error = STORED::Error;

    fn from_stored(from: Collected<STORED>) -> Result<LIST, STORED::Error> {
        LIST::from_stored(&from.0)
    }
}

/// No label is read.
impl<'a, STORED> LabelsFromStored<&'a STORED> for HNil
where
    STORED: StoredLabels,
{
    type Error = STORED::Error;

    fn from_stored(_: &'a STORED) -> Result<HNil, STORED::Error> {
        Ok(HNil)
    }
}

/// The first label, then the rest of the list.
impl<'a, STORED, LABEL, REST> LabelsFromStored<&'a STORED> for HCons<LABEL, REST>
where
    STORED: StoredLabels,
    LABEL: DeserializeLabel,
    REST: LabelsFromStored<&'a STORED, Error = STORED::Error>,
{
    type Error = STORED::Error;

    fn from_stored(stored: &'a STORED) -> Result<Self, STORED::Error> {
        Ok(HCons(stored.label::<LABEL>()?, REST::from_stored(stored)?))
    }
}

/// A stored struct, for one of its plaintexts. The derive writes one impl
/// for each plaintext of the struct.
///
/// The impl is the one place where the code of the derive names the
/// encrypted components of the struct for a plaintext. The visitor, the
/// `Transcode` impl, and the `IntoOutput` impl are generic over the
/// plaintext, and bounded by this trait. So a field that stores no
/// component, or a component that does not fit, is reported once, at this
/// impl.
///
/// The derive implements it in the crate of the struct, so it is not
/// sealed. A developer does not implement it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a stored struct of the plaintext `{PLAINTEXT}`",
    label = "this type is not a stored struct that lists `{PLAINTEXT}`",
    note = "a stored struct derives `EncryptTarget` and lists each plaintext that it stores: `#[stash(plaintext = {PLAINTEXT})]`"
)]
pub trait StoredStruct<PLAINTEXT>: Sized {
    /// The components of each field, in the order of the fields.
    type Components: OutputComponents;

    /// The error of the struct, from `#[stash(error = E)]`.
    type Error;

    /// The segment of `#[stash(path = "..")]` on the struct, or `None` for
    /// a struct with no `path`.
    ///
    /// The derive of a stored record reads it for a field with no `path`
    /// attribute. The segment of such a field is its name. A field type
    /// with a segment of another text does not compile there.
    #[doc(hidden)]
    const SEGMENT: Option<&'static str>;

    /// True when the struct states `partition(..)` or `bind(..)`.
    ///
    /// The derive of a stored record reads it for each encrypted field. A
    /// field type with a partition or a bind of its own does not compile
    /// there. A field takes the partition and the bind of its record.
    #[doc(hidden)]
    const HAS_PARTITION_OR_BIND: bool;

    /// The component of each field.
    ///
    /// # Errors
    ///
    /// The error of the first field that does not give back its component.
    fn try_into_components(self) -> Result<Self::Components, Self::Error>;
}

/// The list of the terms of an output that `STORED` is built from, for
/// the plaintext `PLAINTEXT`.
pub type TermsOf<STORED, PLAINTEXT> =
    <<STORED as StoredStruct<PLAINTEXT>>::Components as OutputComponents>::Terms;

/// The labels of `STORED`, for the plaintext `PLAINTEXT`: [`Listed`] or
/// [`Collected`].
pub type LabelsOf<STORED, PLAINTEXT> =
    <<STORED as StoredStruct<PLAINTEXT>>::Components as OutputComponents>::Labels;

/// A term, and the index that derives it.
///
/// A field whose encrypted component is a term adds this index to the
/// declaration of its struct. So a field of the type `EqualityTerm` adds
/// `equality()`, and so does a field type of another crate whose component
/// is an `EqualityTerm`. A field of the type `MatchTerms<C>` adds
/// `matching().under::<C>()`.
pub trait TermIndex: Term + PrivateTrait<FromStored> {
    /// The index that derives this term.
    type Index: IndexDeclaration<Term = Self>;

    /// The index that derives this term.
    fn index() -> Self::Index;
}

/// The equality index derives the equality term.
impl TermIndex for EqualityTerm {
    type Index = Equality;

    fn index() -> Equality {
        equality()
    }
}

/// The order index of each scheme derives the term of that scheme.
macro_rules! order_term_index {
    ($($term:ident: $scheme:ident by $index:ident),*) => {$(
        impl<VALUE> TermIndex for $term<VALUE>
        where
            VALUE: OrderValue<Declared = VALUE>,
        {
            type Index = OrderIndex<$scheme, VALUE>;

            fn index() -> OrderIndex<$scheme, VALUE> {
                $index::<VALUE>()
            }
        }
    )*};
}

order_term_index!(OreTerm: Ore by ore, OpeTerm: Ope by ope, OreBlockTerm: OreBlock by ore_block);

/// The match index under the options of `C` derives the match terms of
/// `C`.
impl<C> TermIndex for MatchTerms<C>
where
    C: MatchConfig,
{
    type Index = MatchIndexUnder<C>;

    fn index() -> MatchIndexUnder<C> {
        matching().under::<C>()
    }
}

/// The indexes of a list of terms. `Self` is the list. `Indexed` is
/// `DECLARATION` with the index of each term, in the order of the list.
///
/// Each index is added with [`Declaration::index`], so the rules of a
/// declaration written by hand apply. A declaration refuses two indexes
/// that answer one operator. So a list with two terms of one kind does not
/// compile, although the visitor of the struct takes both terms.
#[diagnostic::on_unimplemented(
    message = "the terms `{Self}` do not add an index each to the declaration `{DECLARATION}`",
    label = "the term fields of this struct do not give a declaration",
    note = "each term field adds its index, in the order of the fields: `EqualityTerm` adds `equality()`, and `OreBlockTerm<String>` adds `ore_block::<String>()`",
    note = "a declaration refuses two indexes that answer one operator, so a struct with a `path` has at most one field for each kind of term"
)]
pub trait TermIndexes<DECLARATION>: PrivateTrait<FromStored> {
    /// `DECLARATION` with the index of each term.
    type Indexed;

    /// `declaration` with the index of each term.
    fn with_indexes(declaration: DECLARATION) -> Self::Indexed;
}

/// No term adds no index.
impl<DECLARATION> TermIndexes<DECLARATION> for HNil {
    type Indexed = DECLARATION;

    fn with_indexes(declaration: DECLARATION) -> DECLARATION {
        declaration
    }
}

/// The index of the first term, then the indexes of the rest.
impl<DECLARATION, TERM, REST> TermIndexes<DECLARATION> for HCons<TERM, REST>
where
    DECLARATION: TakesAnIndex<With<TERM::Index> = Indexed<DECLARATION, TERM::Index>>,
    TERM: TermIndex,
    TERM::Index: IndexPlaintext<DECLARATION::Plaintext>,
    Indexed<DECLARATION, TERM::Index>: OneIndexForEachOperator,
    REST: TermIndexes<Indexed<DECLARATION, TERM::Index>>,
{
    type Indexed = REST::Indexed;

    fn with_indexes(declaration: DECLARATION) -> REST::Indexed {
        REST::with_indexes(Declaration::index(declaration, TERM::index()))
    }
}

/// What the encrypted components of the fields add to the declaration of
/// the struct, for the plaintext `PLAINTEXT`. `Self` is the components of
/// every field: a [`ComponentsSoFar`] with a sealed value.
///
/// The derive reads no type, so it cannot see which field is a term and
/// which stores the path. [`AddComponent`] has folded the fields by their
/// kinds already. This trait reads the result:
///
/// - the terms add their indexes to `ciphertext().of::<PLAINTEXT>()`, in
///   the order of the fields, through [`TermIndexes`];
/// - a field that stores the path makes each segment of the path a label.
///   With no such field, the path is in the key context only.
///
/// The labels are checked by [`check_declared`]. The other kinds add
/// nothing to the declaration.
#[diagnostic::on_unimplemented(
    message = "the encrypted components `{Self}` give no declaration of an encrypted `{PLAINTEXT}`",
    label = "the fields of this struct do not give its declaration",
    note = "a stored struct with a `path` has one field for the sealed value, and at most one field for each kind of term"
)]
pub trait DeclaredComponents<PLAINTEXT>: PrivateTrait<FromStored> {
    /// The ciphertext of `PLAINTEXT` with the index of each term.
    type Indexed;

    /// One segment of the path: [`Labelled`] when a field stores the path,
    /// and [`PathSegment`] when none does.
    type Segment;

    /// `ciphertext().of::<PLAINTEXT>()` with the index of each term.
    fn indexed_ciphertext() -> Self::Indexed;

    /// `segment` as a segment of the declaration: a label when a field
    /// stores the path.
    fn segment(segment: PathSegment) -> Self::Segment;
}

/// No field stores the path, so a segment is in the key context only.
impl<PLAINTEXT, TERMS, LABELS> DeclaredComponents<PLAINTEXT>
    for ComponentsSoFar<SealedValue, Missing, TERMS, LABELS>
where
    PLAINTEXT: AsValueKind,
    TERMS: TermIndexes<Ciphertext<PLAINTEXT>>,
{
    type Indexed = TERMS::Indexed;
    type Segment = PathSegment;

    fn indexed_ciphertext() -> TERMS::Indexed {
        TERMS::with_indexes(ciphertext().of::<PLAINTEXT>())
    }

    fn segment(segment: PathSegment) -> PathSegment {
        segment
    }
}

/// A field stores the path, so each segment is a label.
impl<PLAINTEXT, TERMS, LABELS> DeclaredComponents<PLAINTEXT>
    for ComponentsSoFar<SealedValue, Path, TERMS, LABELS>
where
    PLAINTEXT: AsValueKind,
    TERMS: TermIndexes<Ciphertext<PLAINTEXT>>,
{
    type Indexed = TERMS::Indexed;
    type Segment = Labelled<PathSegment>;

    fn indexed_ciphertext() -> TERMS::Indexed {
        TERMS::with_indexes(ciphertext().of::<PLAINTEXT>())
    }

    fn segment(segment: PathSegment) -> Labelled<PathSegment> {
        label(segment)
    }
}

/// The ciphertext of `PLAINTEXT` with the index of each term of `STORED`:
/// the start of the declaration of `STORED`.
pub type IndexedOf<STORED, PLAINTEXT> =
    <<STORED as StoredStruct<PLAINTEXT>>::Components as DeclaredComponents<PLAINTEXT>>::Indexed;

/// One segment of the path of the declaration of `STORED`: a label when a
/// field of `STORED` stores the path.
pub type SegmentOf<STORED, PLAINTEXT> =
    <<STORED as StoredStruct<PLAINTEXT>>::Components as DeclaredComponents<PLAINTEXT>>::Segment;

/// Compiles only when `STORED` is built from the typed output of its
/// declaration for `PLAINTEXT`. The declaration must encrypt a
/// `PLAINTEXT`, and decrypt one too.
///
/// The derive names this function once for each [`Declared`] impl, in a
/// `const` item. Nothing calls it.
///
/// The terms of the declaration are the terms of the fields, because the
/// fields gave the indexes. So the check that can fail is the check of the
/// labels, through [`SameLabels`]. It fails for a labelled partition or
/// bind with no field for its label. It fails for a label field with no
/// labelled partition or bind, and for the label fields in another order.
///
/// The derive writes the `Transcode` impl and the `IntoOutput` impl of a
/// struct from the same fields. So the function checks `Transcode` only,
/// and a mistake gives one error, not two.
pub fn check_declared<STORED, PLAINTEXT>()
where
    STORED: Declared<PLAINTEXT> + Transcode<SealedValue, DeclaredOutputOf<STORED, PLAINTEXT>>,
    STORED::Declaration: EncryptionDeclaration
        + Encrypts<PLAINTEXT>
        + Decrypts<PLAINTEXT>
        + DecryptOutputFold<HNil, HNil>,
{
}

/// Compiles when `PLAINTEXT` is a scalar type, or an `Option` of one. The
/// derive names it for each plaintext of a stored struct.
pub fn check_stored_plaintext<PLAINTEXT>()
where
    PLAINTEXT: AsValueKind,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{nonempty, NonEmpty};

    /// Why a test struct is not built.
    #[derive(Debug, PartialEq)]
    enum Refused {
        Missing(&'static str),
        Other,
    }

    impl From<crate::output::UnsupportedShape> for Refused {
        fn from(_: crate::output::UnsupportedShape) -> Self {
            Self::Other
        }
    }

    impl From<Infallible> for Refused {
        fn from(never: Infallible) -> Self {
            match never {}
        }
    }

    impl From<LabelValueError> for Refused {
        fn from(_: LabelValueError) -> Self {
            Self::Other
        }
    }

    impl From<crate::SealedValueError> for Refused {
        fn from(_: crate::SealedValueError) -> Self {
            Self::Other
        }
    }

    impl VisitorError for Refused {
        fn path_missing() -> Self {
            Self::Missing("path")
        }
        fn path_not_stored() -> Self {
            Self::Other
        }
        fn ciphertext_missing() -> Self {
            Self::Missing("ciphertext")
        }
        fn term_missing(field: &'static str) -> Self {
            Self::Missing(field)
        }
        fn term_not_stored(_: &'static str) -> Self {
            Self::Other
        }
        fn label_missing(key: &'static str) -> Self {
            Self::Missing(key)
        }
        fn label_not_stored(_: &'static str) -> Self {
            Self::Other
        }
    }

    /// The label that a field of one label reads from `label`, or `None`
    /// when the field declines it.
    fn read<STORED, LABEL>(label: &LABEL) -> Option<Result<STORED, LabelValueError>>
    where
        STORED: DeserializeLabel,
        LABEL: Label,
    {
        match LabelKind::offer_label::<LABEL>(None, label) {
            Ok(Offer::Taken(stored)) => stored.map(Ok),
            Ok(Offer::Declined(..)) => None,
            Err(error) => Some(Err(error)),
        }
    }

    mod given_a_label_of_the_kind_of_a_field {
        use super::*;

        #[test]
        fn reads_a_tenant_of_another_width() {
            assert_eq!(
                read::<TenantId<u64>, _>(&TenantId(42u32)),
                Some(Ok(TenantId(42u64))),
                "a tenant of a u32 should read as a tenant of a u64"
            );
        }

        #[test]
        fn declines_a_label_of_another_key() {
            assert_eq!(
                read::<TenantId<u64>, _>(&UniqueId(7u64)),
                None,
                "a unique ID is another kind of label"
            );
        }

        #[test]
        fn reads_a_u128_wider_than_a_u64() {
            assert_eq!(
                read::<UniqueId<u128>, _>(&UniqueId(u128::MAX)),
                Some(Ok(UniqueId(u128::MAX))),
                "a u128 above u64::MAX should read back whole"
            );
        }

        #[test]
        fn reads_text_as_owned_text() {
            let read = read::<TenantId<NonEmpty<String>>, _>(&TenantId(nonempty!("acme")));

            assert_eq!(
                read.and_then(Result::ok)
                    .map(|tenant| tenant.0.get().clone()),
                Some("acme".to_owned()),
                "borrowed text should read back as owned text"
            );
        }

        #[test]
        fn refuses_a_value_that_is_not_a_value_of_the_field() {
            assert_eq!(
                read::<TenantId<u64>, _>(&TenantId(-1i64)),
                Some(Err(LabelValueError::new("tenant_id"))),
                "-1 should not read as a tenant of a u64"
            );
        }

        #[test]
        fn declines_a_second_label_of_its_key() {
            let offered = LabelKind::offer_label(Some(TenantId(42u64)), &TenantId(7u64))
                .map(|offered| matches!(offered, Offer::Declined(Some(TenantId(42)), TenantId(7))));

            assert_eq!(
                offered,
                Ok(true),
                "a field with a tenant should decline a second one, and keep the first"
            );
        }
    }

    mod given_a_slot_that_is_empty_at_the_end {
        use super::*;

        #[test]
        fn each_kind_gives_its_own_refusal() {
            assert_eq!(
                CiphertextKind::into_component::<Refused>(None, "c").err(),
                Some(Refused::Missing("ciphertext")),
                "a missing sealed value should be refused as one"
            );
            assert_eq!(
                PathKind::into_component::<Refused>(None, "i"),
                Err(Refused::Missing("path")),
                "a missing path should be refused as one"
            );
            assert_eq!(
                <TermKind as TakesComponent<EqualityTerm>>::into_component::<Refused>(None, "hm"),
                Err(Refused::Missing("hm")),
                "a missing term should name its field"
            );
            assert_eq!(
                <LabelKind as TakesComponent<TenantId<u64>>>::into_component::<Refused>(
                    None, "tenant"
                ),
                Err(Refused::Missing("tenant_id")),
                "a missing label should name its key"
            );
        }

        #[test]
        fn a_field_of_no_component_is_never_missing() {
            assert_eq!(
                NothingKind::into_component::<Refused>(None, "v"),
                Ok(Nothing),
                "a field of no component should be built with no component"
            );
        }
    }

    mod given_a_term {
        use super::*;

        #[test]
        fn a_term_field_takes_a_term_of_its_type_into_an_empty_slot_only() {
            let term = EqualityTerm::from_bytes([7; 32]);

            let first = TermKind::offer_term(None::<EqualityTerm>, term.clone());
            let Offer::Taken(slot) = first else {
                panic!("an empty slot should take a term of its type");
            };
            let second = TermKind::offer_term(slot, term);

            assert!(
                matches!(second, Offer::Declined(Some(_), _)),
                "a slot with a term should decline a second one"
            );
        }

        #[test]
        fn a_term_field_declines_a_term_of_another_kind() {
            let equality = EqualityTerm::from_bytes([7; 32]);

            assert!(
                matches!(
                    <TermKind as TakesComponent<OreBlockTerm<i32>>>::offer_term(None, equality),
                    Offer::Declined(None, _)
                ),
                "an order field should decline an equality term"
            );
        }
    }
}
