//! `#[derive(Encrypt)]` and the sink-based `#[derive(Decrypt)]`, end to
//! end: the calls a derived struct makes, and what a derived target accepts
//! and refuses. Sealing goes through a cipher that keeps the plaintext in
//! the clear and authenticates the AAD, so the tests need no AES.

use recipher_aead::plaintext::{
    AnySink, Discard, TakesMap, TakesNull, TakesPassthrough, TakesScalar, TakesSeq,
};
use std::collections::BTreeMap;

use recipher_aead::{
    decrypt, encrypt, Bytes, Context, DecodeError, Decrypt, DecryptError, Encrypt, EncryptNull,
    EncryptRef, FixedType, Int, Logical, MapSink, Physical, Raw, SeqSink, Sink, SourceError,
};
use vitaminc_protected::{Controlled, Protected};
use zeroize::ZeroizeOnDrop;

// A sink that records every call, so a derived `Encrypt` can be compared
// with a hand-written one.

#[derive(Debug, Clone, PartialEq)]
enum Event {
    Scalar(Option<Logical>, String),
    TypedNull(FixedType),
    Seq(Option<usize>),
    Element,
    EndSeq,
    Map(Option<usize>),
    Entry(String),
    EndMap,
    Passthrough,
}

#[derive(Debug)]
struct RecordError;

impl recipher_aead::plaintext::Error for RecordError {
    fn source(_: SourceError) -> Self {
        Self
    }
}

struct Record<'l>(&'l mut Vec<Event>);

impl Sink for Record<'_> {
    type Ok = ();
    type Error = RecordError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl TakesScalar for Record<'_> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<(), RecordError> {
        let shown = match value {
            Physical::Null => "null".to_owned(),
            Physical::Bool(b) => b.to_string(),
            Physical::Int(i) => format!("{:?}", i.to_i128()),
            Physical::Float(_) => "float".to_owned(),
            Physical::Text(s) => s.to_owned(),
            Physical::Bytes(b) => format!("{b:?}"),
        };
        self.0.push(Event::Scalar(ty, shown));
        Ok(())
    }
}

impl TakesNull for Record<'_> {
    fn null(self) -> Result<(), RecordError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), RecordError> {
        self.null()
    }

    fn typed_null(self, ty: FixedType) -> Result<(), RecordError> {
        self.0.push(Event::TypedNull(ty));
        Ok(())
    }
}

impl TakesSeq for Record<'_> {
    type Seq = Self;

    fn seq(self, len: Option<usize>) -> Result<Self, RecordError> {
        self.0.push(Event::Seq(len));
        Ok(self)
    }
}

impl TakesMap for Record<'_> {
    type Map = Self;

    fn map(self, len: Option<usize>) -> Result<Self, RecordError> {
        self.0.push(Event::Map(len));
        Ok(self)
    }
}

impl TakesPassthrough for Record<'_> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, RecordError> {
        self.0.push(Event::Passthrough);
        Ok(self)
    }
}

impl SeqSink for Record<'_> {
    type Ok = ();
    type Error = RecordError;
    type Element<'s>
        = Record<'s>
    where
        Self: 's;

    fn element(&mut self) -> Result<Record<'_>, RecordError> {
        self.0.push(Event::Element);
        Ok(Record(self.0))
    }

    fn end(self) -> Result<(), RecordError> {
        self.0.push(Event::EndSeq);
        Ok(())
    }
}

impl MapSink for Record<'_> {
    type Ok = ();
    type Error = RecordError;
    type Entry<'s>
        = Record<'s>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<Record<'_>, RecordError> {
        self.0.push(Event::Entry(key.to_owned()));
        Ok(Record(self.0))
    }

    fn end(self) -> Result<(), RecordError> {
        self.0.push(Event::EndMap);
        Ok(())
    }
}

fn record<P: Encrypt>(p: P) -> Vec<Event> {
    let mut log = Vec::new();
    p.visit(Record(&mut log)).expect("records");
    log
}

// A cipher that keeps the plaintext in the clear and authenticates the AAD.

#[derive(Debug, Clone, PartialEq, Eq)]
struct Leaf {
    aad: Vec<u8>,
    plaintext: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refused;

struct Mock;

impl recipher_aead::seal::Cipher for Mock {
    type Leaf = Leaf;
    type Error = Refused;

    fn seal(&self, plaintext: Protected<Vec<u8>>, aad: &Context<'_>) -> Result<Leaf, Refused> {
        Ok(Leaf {
            aad: aad.as_bytes().to_vec(),
            plaintext: plaintext.risky_unwrap(),
        })
    }

    fn open(&self, leaf: Leaf, aad: &Context<'_>) -> Result<Protected<Vec<u8>>, Refused> {
        if leaf.aad != aad.as_bytes() {
            return Err(Refused);
        }
        Ok(Protected::new(leaf.plaintext))
    }
}

fn round_trip<T: Decrypt>(p: impl Encrypt) -> Result<T, DecryptError<DecodeError, Refused>> {
    decrypt(&Mock, encrypt(p, &Mock, "ctx").expect("encrypts"), "ctx")
}

fn refusal<T>(r: Result<T, DecryptError<DecodeError, Refused>>) -> DecodeError {
    match r {
        Err(DecryptError::Sink(e)) => e,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("decoded"),
    }
}

// The ADR's section 1 example, derived and by hand.

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone, zeroize::Zeroize)]
struct User {
    email: String,
    age: u32,
    signed_up: i32,
}

struct HandWritten(User);

impl Encrypt for HandWritten {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        let mut map = sink.map(Some(3))?;
        self.0.email.visit(map.entry("email")?)?;
        self.0.age.visit(map.entry("age")?)?;
        self.0.signed_up.visit(map.entry("signed_up")?)?;
        map.end()
    }
}

impl EncryptNull for HandWritten {}

fn ada() -> User {
    User {
        email: "ada@example.com".into(),
        age: 36,
        signed_up: 19_000,
    }
}

#[test]
fn a_derived_struct_makes_the_same_calls_as_the_hand_written_one() {
    assert_eq!(record(ada()), record(HandWritten(ada())));
    assert_eq!(
        record(ada()),
        [
            Event::Map(Some(3)),
            Event::Entry("email".into()),
            Event::Scalar(None, "ada@example.com".into()),
            Event::Entry("age".into()),
            Event::Scalar(None, "Some(36)".into()),
            Event::Entry("signed_up".into()),
            Event::Scalar(None, "Some(19000)".into()),
            Event::EndMap,
        ]
    );
}

#[test]
fn a_derived_struct_round_trips() {
    assert_eq!(round_trip::<User>(ada()).expect("decodes"), ada());
    // Its ciphertext is the equivalent map's: a map target reads a derived
    // struct, and a map of the same entries reads as the struct.
    struct AsMap;
    impl Encrypt for AsMap {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(3))?;
            36u32.visit(map.entry("age")?)?;
            "ada@example.com".visit(map.entry("email")?)?;
            19_000i32.visit(map.entry("signed_up")?)?;
            map.end()
        }
    }

    impl EncryptNull for AsMap {}
    assert_eq!(round_trip::<User>(AsMap).expect("decodes"), ada());
    assert!(matches!(
        refusal(round_trip::<BTreeMap<String, String>>(ada())),
        DecodeError::Expected("string")
    ));
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Account {
    owner: User,
    aliases: Vec<String>,
    nickname: Option<String>,
    scores: Vec<Option<u32>>,
    nested: Vec<Vec<u8>>,
}

#[test]
fn nested_structs_options_and_vecs_round_trip() {
    let account = Account {
        owner: ada(),
        aliases: vec!["ada".into(), "countess".into()],
        nickname: None,
        scores: vec![Some(1), None, Some(3)],
        nested: vec![vec![1, 2], vec![]],
    };
    assert_eq!(
        round_trip::<Account>(account.clone()).expect("decodes"),
        account
    );
    let with_nickname = Account {
        nickname: Some("Ada".into()),
        ..account
    };
    assert_eq!(
        round_trip::<Account>(with_nickname.clone()).expect("decodes"),
        with_nickname
    );
}

#[test]
fn an_unknown_key_and_a_missing_field_are_refused_by_name() {
    struct Extra;
    impl Encrypt for Extra {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(4))?;
            "ada@example.com".visit(map.entry("email")?)?;
            36u32.visit(map.entry("age")?)?;
            0i32.visit(map.entry("signed_up")?)?;
            "admiral".visit(map.entry("rank")?)?;
            map.end()
        }
    }

    impl EncryptNull for Extra {}
    assert!(matches!(
        refusal(round_trip::<User>(Extra)),
        DecodeError::UnknownKey(key) if key == "rank"
    ));

    let mut missing = BTreeMap::new();
    missing.insert("email", "ada@example.com");
    assert!(matches!(
        refusal(round_trip::<User>(missing)),
        DecodeError::MissingField("age")
    ));
}

/// A missing field of an `Option` type is `None`. Which entries a stored
/// map has is not authenticated, so a missing entry is a matter of shape.
/// A database query can select some of the columns of a row.
#[test]
fn a_missing_option_field_is_none() {
    struct NoNickname;
    impl Encrypt for NoNickname {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(4))?;
            ada().visit(map.entry("owner")?)?;
            vec!["ada"].visit(map.entry("aliases")?)?;
            vec![Some(1u32)].visit(map.entry("scores")?)?;
            vec![vec![1u8]].visit(map.entry("nested")?)?;
            map.end()
        }
    }

    impl EncryptNull for NoNickname {}
    let account: Account =
        round_trip(NoNickname).expect("a map with no `nickname` should decode into `Account`");
    assert_eq!(
        account,
        Account {
            owner: ada(),
            aliases: vec!["ada".into()],
            nickname: None,
            scores: vec![Some(1)],
            nested: vec![vec![1]],
        },
        "the missing `nickname` should be `None`, and the other fields their values"
    );
}

/// The alias of `Option` that a field names.
type Nickname = Option<String>;

#[derive(Decrypt, Debug, PartialEq)]
struct Spelled<T> {
    email: String,
    alias: Nickname,
    path: ::core::option::Option<u32>,
    generic: T,
}

/// The type decides, not the spelling. An alias of `Option`, a full path of
/// it, and a type parameter that is an `Option` each give `None`.
#[test]
fn a_missing_field_whose_type_is_an_option_by_any_spelling_is_none() {
    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");

    let spelled: Spelled<Option<u64>> = round_trip(only_email)
        .expect("a map with `email` alone should decode when every other field is an `Option`");

    assert_eq!(
        spelled,
        Spelled {
            email: "ada@example.com".into(),
            alias: None,
            path: None,
            generic: None,
        },
        "each missing field of an `Option` type should be `None`"
    );
}

/// A missing field of any other type is refused by its name, a passthrough
/// field included, and a type parameter that is not an `Option`.
#[test]
fn a_missing_field_of_another_type_is_refused() {
    struct NoTenant;
    impl Encrypt for NoTenant {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(3))?;
            vec![1u32].visit_ref(map.entry("tags")?.passthrough()?)?;
            "123".visit(map.entry("ssn")?)?;
            "hi".visit(map.entry("n")?)?;
            map.end()
        }
    }

    impl EncryptNull for NoTenant {}
    assert!(
        matches!(
            refusal(round_trip::<Row>(NoTenant)),
            DecodeError::MissingField("tenant")
        ),
        "a missing passthrough `String` should be refused by its name"
    );

    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");
    assert!(
        matches!(
            refusal(round_trip::<Spelled<u64>>(only_email)),
            DecodeError::MissingField("generic")
        ),
        "a missing field of the type parameter `u64` should be refused by its name"
    );
}

/// A nickname that may be absent: a newtype over an `Option`.
#[derive(Decrypt, Debug, PartialEq)]
struct MaybeNickname(Option<String>);

/// A newtype over a newtype over an `Option`.
#[derive(Decrypt, Debug, PartialEq)]
struct DisplayName(MaybeNickname);

/// A handle that is always present: a newtype over a `String`.
#[derive(Decrypt, Debug, PartialEq)]
struct Handle(String);

#[derive(Decrypt, Debug, PartialEq)]
struct Member {
    email: String,
    nickname: MaybeNickname,
    display: DisplayName,
}

#[derive(Decrypt, Debug, PartialEq)]
struct Login {
    email: String,
    handle: Handle,
}

/// A newtype has the shape of its inner type, a missing field included. A
/// missing field of a newtype over an `Option` is `None`, as a missing
/// field of the `Option` is. So is a newtype over that newtype.
#[test]
fn a_missing_field_of_a_newtype_over_an_option_is_none() {
    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");

    let member: Member = round_trip(only_email)
        .expect("a map with `email` alone should decode when every other field wraps an `Option`");

    assert_eq!(
        member,
        Member {
            email: "ada@example.com".into(),
            nickname: MaybeNickname(None),
            display: DisplayName(MaybeNickname(None)),
        },
        "each missing field of a newtype over an `Option` should be the newtype of `None`"
    );
}

/// A missing field of a newtype over any other type is refused by its
/// name, as a missing field of the inner type is.
#[test]
fn a_missing_field_of_a_newtype_over_another_type_is_refused() {
    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");

    assert!(
        matches!(
            refusal(round_trip::<Login>(only_email)),
            DecodeError::MissingField("handle")
        ),
        "a missing field of a newtype over a `String` should be refused by its name"
    );
}

#[derive(Decrypt)]
struct ProtectedContact {
    email: String,
    phone: Protected<Option<String>>,
}

#[derive(Decrypt)]
#[expect(
    dead_code,
    reason = "the tests read only the refusal of a missing field"
)]
struct ProtectedLogin {
    email: String,
    handle: Protected<String>,
}

/// A missing field of a `Protected` type is what the type in it gives. A
/// `Protected` of an `Option` is a `Protected` of `None`.
#[test]
fn a_missing_field_of_a_protected_option_is_a_protected_none() {
    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");

    let contact: Result<ProtectedContact, _> = round_trip(only_email);

    assert!(
        matches!(
            &contact,
            Ok(contact) if contact.email == "ada@example.com" && contact.phone.risky_ref().is_none()
        ),
        "a missing field of a `Protected<Option<String>>` should be a protected `None`"
    );
}

/// A missing field of a `Protected` of any other type is refused by its
/// name, as a missing field of the type in it is.
#[test]
fn a_missing_field_of_a_protected_value_of_another_type_is_refused() {
    let mut only_email = BTreeMap::new();
    only_email.insert("email", "ada@example.com");

    assert!(
        matches!(
            refusal(round_trip::<ProtectedLogin>(only_email)),
            DecodeError::MissingField("handle")
        ),
        "a missing field of a `Protected<String>` should be refused by its name"
    );
}

#[test]
fn a_field_of_the_wrong_kind_is_refused_by_the_fields_name() {
    let mut wrong = BTreeMap::new();
    wrong.insert("email", "ada@example.com");
    wrong.insert("age", "thirty-six");
    wrong.insert("signed_up", "0");
    assert!(matches!(
        refusal(round_trip::<User>(wrong)),
        DecodeError::Expected("u32")
    ));
}

#[test]
fn a_struct_target_refuses_a_scalar_a_sequence_and_a_passthrough() {
    assert!(matches!(
        refusal(round_trip::<User>(34u32)),
        DecodeError::Expected("User")
    ));
    assert!(matches!(
        refusal(round_trip::<User>(vec![34u32])),
        DecodeError::Expected("User")
    ));
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            ada().visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for Clear {}
    assert!(matches!(
        refusal(round_trip::<User>(Clear)),
        DecodeError::Expected("User")
    ));
}

/// A source that repeats a key, which the walk would have refused: the
/// derived sink refuses it too rather than let last-wins overwrite a
/// decoded field.
#[test]
fn a_repeated_key_is_refused_by_the_sink_itself() {
    struct Repeats;
    impl Encrypt for Repeats {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(None)?;
            "a@b".visit(map.entry("email")?)?;
            "c@d".visit(map.entry("email")?)?;
            map.end()
        }
    }

    impl EncryptNull for Repeats {}
    assert!(matches!(
        Repeats.visit(User::sink().checked()),
        Err(DecodeError::DuplicateKey(key)) if key == "email"
    ));
}

// Passthrough, skip and take.

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Row {
    #[aead(passthrough)]
    tenant: String,
    #[aead(passthrough)]
    tags: Vec<u32>,
    ssn: String,
    #[aead(skip)]
    cached: Option<u64>,
    #[aead(rename = "n")]
    note: String,
}

#[test]
fn passthrough_fields_travel_in_the_clear_and_come_back() {
    let row = Row {
        tenant: "acme".into(),
        tags: vec![1, 2],
        ssn: "123".into(),
        cached: Some(9),
        note: "hi".into(),
    };
    let events = record(row.clone());
    assert_eq!(events[0], Event::Map(Some(4)));
    assert_eq!(events[1], Event::Entry("tenant".into()));
    assert_eq!(events[2], Event::Passthrough);
    assert!(!events.contains(&Event::Entry("cached".into())));
    assert!(events.contains(&Event::Entry("n".into())));

    // Only the sealed fields are leaves; the passthrough ones are frames.
    let sealed = encrypt(row.clone(), &Mock, "ctx").expect("encrypts");
    assert_eq!(sealed.leaf_count(), 2);

    let sealed = encrypt(row.clone(), &Mock, "ctx").expect("encrypts");
    let back: Row = decrypt(&Mock, sealed, "ctx").expect("decodes");
    assert_eq!(
        back,
        Row {
            cached: None,
            ..row
        }
    );
}

#[test]
fn a_passthrough_field_refuses_a_sealed_value_and_a_sealed_field_refuses_a_passthrough() {
    struct Swapped;
    impl Encrypt for Swapped {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(4))?;
            "acme".visit(map.entry("tenant")?)?;
            vec![1u32].visit_ref(map.entry("tags")?.passthrough()?)?;
            "123".visit_ref(map.entry("ssn")?.passthrough()?)?;
            "hi".visit(map.entry("n")?)?;
            map.end()
        }
    }

    impl EncryptNull for Swapped {}
    assert!(matches!(
        refusal(round_trip::<Row>(Swapped)),
        DecodeError::Expected("passthrough")
    ));
    struct SealedPassthrough;
    impl Encrypt for SealedPassthrough {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(4))?;
            "acme".visit_ref(map.entry("tenant")?.passthrough()?)?;
            vec![1u32].visit_ref(map.entry("tags")?.passthrough()?)?;
            "123".visit_ref(map.entry("ssn")?.passthrough()?)?;
            "hi".visit(map.entry("n")?)?;
            map.end()
        }
    }

    impl EncryptNull for SealedPassthrough {}
    assert!(matches!(
        refusal(round_trip::<Row>(SealedPassthrough)),
        DecodeError::Expected("string")
    ));
}

/// A skipped field is never looked for, so an entry under its key is
/// refused as unknown: turning a sealed field into a skipped one is a wire
/// change, not a silent drop of what was sealed before.
#[test]
fn an_entry_under_a_skipped_key_is_refused() {
    struct WithCached;
    impl Encrypt for WithCached {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(5))?;
            "acme".visit_ref(map.entry("tenant")?.passthrough()?)?;
            vec![1u32].visit_ref(map.entry("tags")?.passthrough()?)?;
            "123".visit(map.entry("ssn")?)?;
            9u64.visit(map.entry("cached")?)?;
            "hi".visit(map.entry("n")?)?;
            map.end()
        }
    }

    impl EncryptNull for WithCached {}
    assert!(matches!(
        refusal(round_trip::<Row>(WithCached)),
        DecodeError::UnknownKey(key) if key == "cached"
    ));
}

/// A `ZeroizeOnDrop` type has a `Drop` impl, so its fields cannot be moved
/// out; `take` swaps each for its default instead, and the empty value is
/// wiped harmlessly when `self` drops.
#[derive(Encrypt, Decrypt, ZeroizeOnDrop, Debug, PartialEq)]
struct Secret {
    #[aead(take)]
    token: String,
    #[aead(take)]
    salt: Vec<u8>,
}

#[derive(Encrypt, Decrypt, ZeroizeOnDrop, Debug, PartialEq)]
struct Token(#[aead(take)] String);

#[test]
fn take_lets_a_drop_type_derive() {
    let secret = Secret {
        token: "t0k3n".into(),
        salt: vec![1, 2, 3],
    };
    let back: Secret = round_trip(secret).expect("decodes");
    assert_eq!(back.token, "t0k3n");
    assert_eq!(back.salt, [1, 2, 3]);
    let back: Token = round_trip(Token("t0k3n".into())).expect("decodes");
    assert_eq!(back.0, "t0k3n");
}

/// A passthrough field is lent to the sink in place, so a `Drop` type needs
/// no `take` on it, and its type needs no `Default`.
#[derive(Encrypt, Decrypt, ZeroizeOnDrop, Debug, PartialEq)]
struct TenantSecret {
    #[aead(passthrough)]
    tenant: NoDefault,
    #[aead(take)]
    token: String,
}

/// A passthrough column type with no `Default`, which `take` would need.
#[derive(Encrypt, Decrypt, Debug, PartialEq, zeroize::Zeroize)]
struct NoDefault(u32);

#[test]
fn a_drop_type_lends_a_passthrough_field_without_take() {
    let secret = TenantSecret {
        tenant: NoDefault(7),
        token: "t0k3n".into(),
    };
    let back: TenantSecret = round_trip(secret).expect("decodes");
    assert_eq!(
        back.tenant,
        NoDefault(7),
        "the passthrough field reads back"
    );
    assert_eq!(back.token, "t0k3n", "the taken field reads back");
}

// Newtypes, tuple structs, empty structs and enums.

#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Wrapper(Vec<u16>);

#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Pair(String, u32);

#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Marker;

#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Braced {}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone, Copy)]
enum Status {
    Active,
    Suspended = 7,
    Closed,
}

#[test]
fn a_newtype_is_transparent() {
    assert_eq!(record(Wrapper(vec![1, 2])), record(vec![1u16, 2]));
    assert_eq!(
        round_trip::<Wrapper>(vec![1u16, 2]).expect("decodes"),
        Wrapper(vec![1, 2])
    );
    assert_eq!(
        round_trip::<Vec<u16>>(Wrapper(vec![3])).expect("decodes"),
        [3]
    );
}

#[test]
fn a_tuple_struct_is_keyed_by_index() {
    let events = record(Pair("a".into(), 1));
    assert_eq!(events[1], Event::Entry("0".into()));
    assert_eq!(events[3], Event::Entry("1".into()));
    assert_eq!(
        round_trip::<Pair>(Pair("a".into(), 1)).expect("decodes"),
        Pair("a".into(), 1)
    );
}

#[test]
fn an_empty_struct_is_an_empty_map_and_refuses_any_entry() {
    assert_eq!(record(Marker), [Event::Map(Some(0)), Event::EndMap]);
    assert_eq!(round_trip::<Marker>(Marker).expect("decodes"), Marker);
    assert_eq!(round_trip::<Braced>(Braced {}).expect("decodes"), Braced {});
    let mut map = BTreeMap::new();
    map.insert("x", 1u32);
    assert!(matches!(
        refusal(round_trip::<Marker>(map)),
        DecodeError::UnknownKey(key) if key == "x"
    ));
}

#[test]
fn a_fieldless_enum_is_a_fixed_width_leaf_holding_its_discriminant() {
    assert_eq!(
        record(Status::Suspended),
        [Event::Scalar(None, "Some(7)".into())]
    );
    for status in [Status::Active, Status::Suspended, Status::Closed] {
        assert_eq!(round_trip::<Status>(status).expect("decodes"), status);
    }
    // Any width reads back, as for any int target; a value that is no
    // variant's, or a different kind, is refused by the enum's name.
    assert_eq!(round_trip::<Status>(8u16).expect("decodes"), Status::Closed);
    assert_eq!(round_trip::<Status>(0i64).expect("decodes"), Status::Active);
    assert!(matches!(
        refusal(round_trip::<Status>(1u32)),
        DecodeError::Expected("Status")
    ));
    assert!(matches!(
        refusal(round_trip::<Status>(-1i8)),
        DecodeError::Expected("Status")
    ));
    assert!(matches!(
        refusal(round_trip::<Status>("Active")),
        DecodeError::Expected("Status")
    ));
    // An int with a logical type is not a plain int, and a wide value whose
    // low 32 bits are a variant's is not that variant.
    assert!(matches!(
        refusal(round_trip::<Status>(Raw(
            Some(Logical::Date),
            Physical::Int(Int::I32(7))
        ))),
        DecodeError::Expected("Status")
    ));
    assert!(matches!(
        refusal(round_trip::<Status>((1u64 << 32) | 7)),
        DecodeError::Expected("Status")
    ));
    assert_eq!(
        round_trip::<Vec<Status>>(vec![Status::Active, Status::Suspended]).expect("decodes"),
        [Status::Active, Status::Suspended]
    );
}

/// Every variant seals to a leaf of the same length, so the ciphertext's
/// size does not give the variant away.
#[test]
fn every_variant_seals_to_the_same_length() {
    let lengths: Vec<usize> = [Status::Active, Status::Suspended, Status::Closed]
        .into_iter()
        .map(|status| {
            let sealed = encrypt(status, &Mock, "ctx").expect("seals");
            match sealed {
                recipher_aead::CipherText::Single(leaf) => leaf.plaintext.len(),
                _ => panic!("not a single leaf"),
            }
        })
        .collect();
    assert!(lengths.iter().all(|&l| l == lengths[0]), "{lengths:?}");
    // The tag and four bytes of discriminant.
    assert_eq!(lengths[0], 5);
}

// Later fields reach their sinks through the right-hand side of the
// `Either` chain, for every kind of child.

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Mixed {
    first: u32,
    second: BTreeMap<String, u32>,
    third: Option<Vec<u32>>,
    #[aead(passthrough)]
    fourth: Vec<String>,
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Named(BTreeMap<String, Vec<u32>>);

#[test]
fn later_fields_reach_their_sinks_through_the_chain() {
    let mut second = BTreeMap::new();
    second.insert(String::from("a"), 1);
    let mixed = Mixed {
        first: 0,
        second,
        third: Some(vec![2, 3]),
        fourth: vec!["x".into()],
    };
    assert_eq!(round_trip::<Mixed>(mixed.clone()).expect("decodes"), mixed);
}

#[test]
fn a_newtype_over_a_container_is_transparent_and_refuses_a_passthrough() {
    let mut inner = BTreeMap::new();
    inner.insert(String::from("a"), vec![1]);
    assert_eq!(
        round_trip::<Named>(Named(inner.clone())).expect("decodes"),
        Named(inner)
    );
    struct Clear;
    impl Encrypt for Clear {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            vec![1u16].visit_ref(sink.passthrough()?)
        }
    }

    impl EncryptNull for Clear {}
    assert!(matches!(
        refusal(round_trip::<Wrapper>(Clear)),
        DecodeError::Expected("sequence")
    ));
    assert!(matches!(
        refusal(round_trip::<Named>(vec![1u16])),
        DecodeError::Expected("map")
    ));
}

// Generics and the crate attribute.

#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Holder<T, const N: usize> {
    value: T,
    bytes: [u8; N],
}

#[test]
fn generic_structs_derive() {
    let holder = Holder {
        value: vec![String::from("x")],
        bytes: [7u8; 4],
    };
    assert_eq!(
        round_trip::<Holder<Vec<String>, 4>>(Holder {
            value: vec![String::from("x")],
            bytes: [7u8; 4],
        })
        .expect("decodes"),
        holder
    );
}

mod umbrella {
    pub mod aead {
        pub use recipher_aead::*;
    }
}

#[derive(umbrella::aead::Encrypt, umbrella::aead::Decrypt, Debug, PartialEq)]
#[aead(crate = "crate::umbrella::aead")]
struct Renamed {
    value: u32,
}

#[test]
fn the_crate_attribute_reaches_every_path() {
    assert_eq!(
        round_trip::<Renamed>(Renamed { value: 1 }).expect("decodes"),
        Renamed { value: 1 }
    );
}

/// `Protected<Name>` walks through the by-reference impl, so it must make
/// the same calls as the by-value impl for every shape the derive accepts.
#[test]
fn the_by_reference_walk_makes_the_same_calls_as_the_by_value_walk() {
    let row = Row {
        tenant: "acme".into(),
        tags: vec![1, 2],
        ssn: "123".into(),
        cached: Some(9),
        note: "hi".into(),
    };
    assert_eq!(record(&row), record(row.clone()));
    let wrapper = Wrapper(vec![1, 2]);
    assert_eq!(record(&wrapper), record(wrapper));
    let pair = Pair("a".into(), 1);
    assert_eq!(record(&pair), record(pair));
    assert_eq!(record(&Marker), record(Marker));
    assert_eq!(record(&Braced {}), record(Braced {}));
    // `Status` is `Copy`, so name the reference to walk the by-reference
    // impl rather than the by-value one.
    let status: &Status = &Status::Suspended;
    assert_eq!(record(status), record(Status::Suspended));
}

/// A struct that borrows what it encrypts, such as request data, derives
/// too, and walks the same by reference as by value: a borrowed field is
/// then visited as `&&'a str`, `&Option<&'a str>` and so on.
#[derive(Encrypt, Clone)]
struct NewUser<'a> {
    email: &'a str,
    nickname: Option<&'a str>,
    aliases: Vec<&'a str>,
    avatar: &'a [u8],
    #[aead(passthrough)]
    tenant: &'a str,
    joined: Raw<'a>,
    salt: Bytes<'a>,
}

#[test]
fn a_struct_with_borrowed_fields_walks_the_same_by_reference() {
    let avatar = [1u8, 2, 3];
    let user = NewUser {
        email: "ada@example.com",
        nickname: Some("ada"),
        aliases: vec!["a", "l"],
        avatar: &avatar,
        tenant: "acme",
        joined: Raw(Some(Logical::Date), Physical::Int(Int::I32(19_000))),
        salt: Bytes(&avatar),
    };
    let by_value = record(user.clone());
    assert_eq!(by_value[0], Event::Map(Some(7)));
    assert_eq!(record(&user), by_value);
    let sealed = encrypt(&user, &Mock, "ctx").expect("encrypts");
    // Every scalar but the passthrough tenant is a leaf.
    assert_eq!(sealed.leaf_count(), 7);
}

// Custody: a walk that fails part way wipes the fields it did not reach,
// and a struct inside a `Protected` stays wrapped for the whole walk.

/// A leaf that counts how often it is wiped. Visiting it by value wraps it,
/// as every owned leaf does, so a completed or discarded walk wipes it once;
/// a bare drop does not.
#[derive(Clone)]
struct Counted(std::rc::Rc<std::cell::Cell<usize>>);

impl zeroize::Zeroize for Counted {
    fn zeroize(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

impl Encrypt for Counted {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        Protected::new(self).visit(sink)
    }
}

impl EncryptNull for Counted {}

impl Encrypt for &Counted {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(None, Physical::Null)
    }
}

#[derive(Encrypt, zeroize::Zeroize)]
struct Three {
    a: Counted,
    b: Counted,
    c: Counted,
}

/// A sink that refuses the entry under `stop_at` and accepts everything
/// else.
struct StopAt(&'static str);

impl Sink for StopAt {
    type Ok = ();
    type Error = RecordError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl TakesScalar for StopAt {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<(), RecordError> {
        Ok(())
    }
}

impl TakesNull for StopAt {
    fn null(self) -> Result<(), RecordError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), RecordError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), RecordError> {
        Ok(())
    }
}

impl TakesSeq for StopAt {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, RecordError> {
        Ok(self)
    }
}

impl TakesMap for StopAt {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, RecordError> {
        Ok(self)
    }
}

impl TakesPassthrough for StopAt {
    type Passthrough = Discard<RecordError>;

    fn passthrough(self) -> Result<Self::Passthrough, RecordError> {
        Ok(Discard::new())
    }
}

impl SeqSink for StopAt {
    type Ok = ();
    type Error = RecordError;
    type Element<'s>
        = StopAt
    where
        Self: 's;

    fn element(&mut self) -> Result<StopAt, RecordError> {
        Ok(StopAt(self.0))
    }

    fn end(self) -> Result<(), RecordError> {
        Ok(())
    }
}

impl MapSink for StopAt {
    type Ok = ();
    type Error = RecordError;
    type Entry<'s>
        = StopAt
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<StopAt, RecordError> {
        if key == self.0 {
            return Err(RecordError);
        }
        Ok(StopAt(self.0))
    }

    fn end(self) -> Result<(), RecordError> {
        Ok(())
    }
}

fn three() -> (Three, std::rc::Rc<std::cell::Cell<usize>>) {
    let wipes = std::rc::Rc::new(std::cell::Cell::new(0));
    let three = Three {
        a: Counted(wipes.clone()),
        b: Counted(wipes.clone()),
        c: Counted(wipes.clone()),
    };
    (three, wipes)
}

#[test]
fn a_failed_walk_wipes_the_fields_it_did_not_reach() {
    // `a` is visited (and wiped by its own walk); the sink refuses `b`'s
    // entry; `b` and `c` are discarded through their own walks, not dropped
    // bare. Three wipes, not one.
    let (value, wipes) = three();
    assert!(value.visit(StopAt("b")).is_err());
    assert_eq!(wipes.get(), 3);
    // A completed walk wipes each field once, through its own walk.
    let (value, wipes) = three();
    value.visit(StopAt("none")).expect("walks");
    assert_eq!(wipes.get(), 3);
}

#[test]
fn a_walk_refused_at_the_map_or_at_a_value_wipes_every_field() {
    // The sink refuses the map: all three fields are discarded.
    let (value, wipes) = three();
    assert!(value.visit(u32::sink().checked()).is_err());
    assert_eq!(wipes.get(), 3);
    // `a`'s value is refused: `a` wipes itself; `b` and `c` are discarded.
    let (value, wipes) = three();
    assert!(value
        .visit(BTreeMap::<String, u32>::sink().checked())
        .is_err());
    assert_eq!(wipes.get(), 3);
}

#[test]
fn a_struct_inside_protected_stays_wrapped_and_is_wiped_whole() {
    // Walked by reference from inside the wrapper, so nothing leaves it
    // during the walk; the wrapper wipes all three when it drops, whether
    // the walk completed or not.
    let (value, wipes) = three();
    assert!(Protected::new(value).visit(StopAt("b")).is_err());
    assert_eq!(wipes.get(), 3);
    let (value, wipes) = three();
    Protected::new(value).visit(StopAt("none")).expect("walks");
    assert_eq!(wipes.get(), 3);
    // And the walk from inside the wrapper is the same walk.
    let mut by_value = Vec::new();
    ada().visit(Record(&mut by_value)).expect("records");
    let mut wrapped = Vec::new();
    Protected::new(ada())
        .visit(Record(&mut wrapped))
        .expect("records");
    assert_eq!(by_value, wrapped);
    let back: User = round_trip(Protected::new(ada())).expect("decodes");
    assert_eq!(back, ada());
}

// Custody: a `Protected` field stays wrapped on the way in and is read
// straight back into `Protected` on the way out.

#[derive(Encrypt, Decrypt)]
struct Keyed {
    key: Protected<[u8; 4]>,
    label: String,
}

#[test]
fn protected_fields_stay_wrapped() {
    let keyed = || Keyed {
        key: Protected::new([1, 2, 3, 4]),
        label: "k".into(),
    };
    let events = record(keyed());
    assert_eq!(events[2], Event::Scalar(None, "[1, 2, 3, 4]".into()));
    let back: Keyed = round_trip(keyed()).expect("decodes");
    assert_eq!(back.key.risky_ref(), &[1, 2, 3, 4]);
    assert_eq!(back.label, "k");
}

// A const generic of any type, not only `usize`, passes through the derive
// unchanged: the generated sink repeats the struct's generics as written.

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Window<const N: u32> {
    start: i64,
}

#[test]
fn a_const_generic_of_a_non_usize_type_round_trips() {
    let window = Window::<7> { start: -3 };
    assert_eq!(
        round_trip::<Window<7>>(window.clone()).expect("decodes"),
        window
    );
}

// A `Timestamp` field is wiped when dropped and always encrypts, and it is
// stored as the same leaf a `jiff::Timestamp` field is.

#[cfg(feature = "jiff")]
#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Stamped {
    at: recipher_aead::Timestamp,
}

#[cfg(feature = "jiff")]
#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct EventAsJiff {
    at: jiff::Timestamp,
}

#[cfg(feature = "jiff")]
#[test]
fn a_timestamp_field_round_trips_and_reads_as_a_jiff_timestamp() {
    let instant = jiff::Timestamp::new(1_700_000_000, 123_456_789).expect("ok");
    let event = || Stamped {
        at: recipher_aead::Timestamp::new(instant).expect("in range"),
    };
    assert_eq!(round_trip::<Stamped>(event()).expect("decodes"), event());
    assert_eq!(
        round_trip::<EventAsJiff>(event()).expect("decodes"),
        EventAsJiff { at: instant }
    );
}

// A struct of the wipeable scalars round-trips, and reads back as the
// struct of the types they wrap: each field is the same leaf.

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Wiped {
    day: recipher_aead::Date,
    price: recipher_aead::Decimal,
    id: recipher_aead::Uuid,
    maybe: Option<recipher_aead::Date>,
}

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct Foreign {
    day: jiff::civil::Date,
    price: rust_decimal::Decimal,
    id: uuid::Uuid,
    maybe: Option<jiff::civil::Date>,
}

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[test]
fn wipeable_scalar_fields_round_trip_and_read_as_their_foreign_types() {
    let day = jiff::civil::date(2026, 11, 14);
    let price = rust_decimal::Decimal::new(150, 2);
    let id = uuid::Uuid::from_u128(7);
    let wiped = || Wiped {
        day: recipher_aead::Date::new(day),
        price: recipher_aead::Decimal::new(price),
        id: recipher_aead::Uuid::new(id),
        maybe: None,
    };
    assert_eq!(round_trip::<Wiped>(wiped()).expect("decodes"), wiped());
    let foreign = round_trip::<Foreign>(wiped()).expect("decodes");
    assert_eq!(
        foreign,
        Foreign {
            day,
            price,
            id,
            maybe: None
        }
    );
    assert_eq!(foreign.price.scale(), 2, "the scale is kept");
    assert_eq!(round_trip::<Wiped>(foreign).expect("decodes"), wiped());
}

// A present value of each wipeable scalar in an `Option` field reads back,
// as the wrapper and as the type it wraps.

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct MaybeWiped {
    day: Option<recipher_aead::Date>,
    price: Option<recipher_aead::Decimal>,
    id: Option<recipher_aead::Uuid>,
}

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[derive(Encrypt, Decrypt, Debug, PartialEq)]
struct MaybeForeign {
    day: Option<jiff::civil::Date>,
    price: Option<rust_decimal::Decimal>,
    id: Option<uuid::Uuid>,
}

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[test]
fn a_present_wipeable_scalar_in_an_option_field_round_trips() {
    let day = jiff::civil::date(2026, 11, 14);
    let price = rust_decimal::Decimal::new(150, 2);
    let id = uuid::Uuid::from_u128(7);
    let wiped = || MaybeWiped {
        day: Some(recipher_aead::Date::new(day)),
        price: Some(recipher_aead::Decimal::new(price)),
        id: Some(recipher_aead::Uuid::new(id)),
    };
    assert_eq!(round_trip::<MaybeWiped>(wiped()).expect("decodes"), wiped());
    assert_eq!(
        round_trip::<MaybeForeign>(wiped()).expect("decodes"),
        MaybeForeign {
            day: Some(day),
            price: Some(price),
            id: Some(id),
        }
    );
}

// A leaf of another type is refused by the wrapper's own name, so a decrypt
// error says which type it wanted.

#[cfg(all(feature = "jiff", feature = "rust_decimal", feature = "uuid"))]
#[test]
fn a_wipeable_scalar_refuses_a_leaf_of_another_type_by_its_name() {
    let day = jiff::civil::date(2026, 11, 14);
    let price = rust_decimal::Decimal::new(150, 2);
    assert!(
        matches!(
            refusal(round_trip::<recipher_aead::Decimal>(day)),
            DecodeError::Expected("decimal")
        ),
        "a date is not a decimal"
    );
    assert!(
        matches!(
            refusal(round_trip::<recipher_aead::Date>(price)),
            DecodeError::Expected("date")
        ),
        "a decimal is not a date"
    );
    assert!(
        matches!(
            refusal(round_trip::<recipher_aead::Uuid>(day)),
            DecodeError::Expected("uuid")
        ),
        "a date is not a uuid"
    );
}
