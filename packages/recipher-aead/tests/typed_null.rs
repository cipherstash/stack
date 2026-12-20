//! Typed nulls end to end: a sealed `None` of a fixed-width type is as long
//! as a sealed `Some`, so ciphertext length does not show which values are
//! absent, and it reads back only as an `Option` of the same type. Sealing
//! goes through a cipher that keeps the plaintext in the clear, so a
//! leaf's length is its plaintext's; AES-GCM adds the same nonce and tag
//! to every leaf.

use recipher_aead::plaintext::AnySink;
use recipher_aead::{
    decrypt, decrypt_into, encrypt, tags, to_frame, CipherText, Context, DecodeError, Decrypt,
    DecryptError, Encrypt, EncryptNull, FixedType, Frame, FrameWriter, IntoAad, Node, SealedNull,
    Width,
};
use vitaminc_protected::{Controlled, Protected};

#[derive(Debug)]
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

/// The plaintext of the one leaf `value` seals as.
fn sealed<P: Encrypt>(value: P) -> Vec<u8> {
    match encrypt(value, &Mock, "ctx").expect("encrypts") {
        CipherText::Single(leaf) => leaf.plaintext,
        other => panic!("not one leaf: {other:?}"),
    }
}

/// `None` and `Some(value)` seal to leaves of the same length, the `None`
/// as a typed null, and the `None` reads back as `None`.
fn hides_absence<T>(value: T)
where
    T: Encrypt + Decrypt + PartialEq + core::fmt::Debug,
{
    let none = sealed(None::<T>);
    let some = sealed(Some(value));
    assert_eq!(none.first(), Some(&tags::TYPED_NULL), "{none:?}");
    assert_eq!(none.len(), some.len(), "{none:?} vs {some:?}");
    let read: Option<T> = decrypt(
        &Mock,
        encrypt(None::<T>, &Mock, "ctx").expect("encrypts"),
        "ctx",
    )
    .expect("decrypts");
    assert_eq!(read, None);
}

#[test]
fn every_fixed_width_primitive_hides_absence() {
    hides_absence(-1i8);
    hides_absence(-1i16);
    hides_absence(-1i32);
    hides_absence(-1i64);
    hides_absence(-1i128);
    hides_absence(1u16);
    hides_absence(1u32);
    hides_absence(1u64);
    hides_absence(1u128);
    hides_absence(1.5f32);
    hides_absence(1.5f64);
}

/// A bool's leaf is the tag alone, as short as the plain null, so its
/// `None` stays the plain null and hides nothing it does not already.
#[test]
fn a_bool_none_is_the_plain_null_and_as_long_as_a_bool() {
    assert_eq!(sealed(None::<bool>), [tags::NULL]);
    assert_eq!(sealed(Some(true)).len(), 1);
}

/// Text and bytes have no fixed width. Their `None` is the plain null.
#[test]
fn a_variable_width_none_is_the_plain_null() {
    assert_eq!(sealed(None::<String>), [tags::NULL]);
    assert_eq!(sealed(None::<Vec<u8>>), [tags::NULL]);
}

/// A text or bytes leaf has no length prefix: it is the tag, then the
/// payload. So a sealed `None` of text is as long as a sealed empty text,
/// and a sealed `None` of bytes is as long as sealed empty bytes. The
/// length of a sealed null shows only that the value is a null or empty.
#[test]
fn a_variable_width_none_is_as_long_as_an_empty_value() {
    assert_eq!(
        sealed(None::<String>).len(),
        sealed(String::new()).len(),
        "a None of text should be as long as an empty text"
    );
    assert_eq!(
        sealed(Some(String::new())).len(),
        1,
        "an empty text should be its tag alone"
    );
    assert_eq!(
        sealed(None::<Vec<u8>>).len(),
        sealed(Vec::<u8>::new()).len(),
        "a None of bytes should be as long as empty bytes"
    );
    assert_eq!(
        sealed(Some(Vec::<u8>::new())).len(),
        1,
        "empty bytes should be their tag alone"
    );
}

/// An empty array or object is not one leaf of a value: it is a marker
/// with an empty plaintext, which is one byte shorter than the plain null.
/// A non-empty container is a leaf for each scalar in it. So the null of a
/// container does not have the length of a container.
#[test]
fn a_container_none_is_one_byte_longer_than_an_empty_containers_marker() {
    fn marker<P: Encrypt>(value: P) -> Vec<u8> {
        match encrypt(value, &Mock, "ctx").expect("encrypts") {
            CipherText::EmptySequence(leaf) | CipherText::EmptyMap(leaf) => leaf.plaintext,
            other => panic!("not an empty marker: {other:?}"),
        }
    }
    let null = sealed(None::<Vec<i32>>);
    assert_eq!(null, [tags::NULL], "a None of an array is the plain null");
    assert_eq!(marker(Vec::<i32>::new()).len(), 0);
    let map: std::collections::BTreeMap<String, i32> = std::collections::BTreeMap::new();
    assert_eq!(
        sealed(None::<std::collections::BTreeMap<String, i32>>),
        [tags::NULL],
        "a None of an object is the plain null"
    );
    assert_eq!(marker(map).len(), 0);
}

#[cfg(feature = "jiff")]
#[test]
fn jiff_types_and_timestamp_hide_absence() {
    use jiff::{civil::Date, Timestamp};
    hides_absence(Date::constant(1999, 12, 31));
    hides_absence(Timestamp::new(1_700_000_000, 5).expect("instant"));
    hides_absence(
        recipher_aead::Timestamp::new(Timestamp::new(7, 0).expect("instant")).expect("in range"),
    );
    // A `recipher_aead::Timestamp` and a `jiff::Timestamp` are the one
    // leaf, absent or not.
    assert_eq!(
        sealed(None::<recipher_aead::Timestamp>),
        sealed(None::<Timestamp>)
    );
}

#[cfg(feature = "rust_decimal")]
#[test]
fn a_decimal_hides_absence_whatever_its_scale() {
    use rust_decimal::Decimal;
    for s in ["0", "-1234.5678", "79228162514264337593543950335"] {
        hides_absence(s.parse::<Decimal>().expect("decimal"));
    }
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone, Copy)]
enum Status {
    Active,
    Suspended = 7,
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone, Copy)]
struct Age(u32);

#[test]
fn a_derived_enum_and_newtype_hide_absence() {
    hides_absence(Status::Suspended);
    hides_absence(Age(42));
    let u32 = FixedType::plain(Width::U32);
    let sealed_u32 = SealedNull::Typed(u32.expect("fixed"));
    assert_eq!(
        <Age as EncryptNull>::SEALED_NULL,
        sealed_u32,
        "a newtype has its inner type's null"
    );
    assert_eq!(
        <&Age as EncryptNull>::SEALED_NULL,
        sealed_u32,
        "by reference too"
    );
    assert_eq!(
        <Status as EncryptNull>::SEALED_NULL,
        sealed_u32,
        "an enum is a u32"
    );
    assert!(<Age as Decrypt>::reads_null(u32.expect("fixed")));
    assert!(<Status as Decrypt>::reads_null(u32.expect("fixed")));
    // An absent enum is not one of its variants.
    let read: Result<Status, _> = decrypt(
        &Mock,
        encrypt(None::<Status>, &Mock, "ctx").expect("encrypts"),
        "ctx",
    );
    assert!(matches!(
        read,
        Err(DecryptError::Sink(DecodeError::Expected("Status")))
    ));
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Profile {
    name: String,
    born: Option<i32>,
    score: Option<f64>,
    status: Option<Status>,
}

/// The lengths of a sealed record's leaves, entry by entry.
fn leaf_lengths(node: Node<Leaf>) -> Vec<(String, usize)> {
    match node {
        CipherText::Map(entries) => entries
            .into_iter()
            .map(|(key, value)| match value {
                CipherText::Single(leaf) => (key, leaf.plaintext.len()),
                other => panic!("{key}: not one leaf: {other:?}"),
            })
            .collect(),
        other => panic!("not a map: {other:?}"),
    }
}

#[test]
fn a_struct_with_optional_fields_seals_the_same_lengths_either_way() {
    let present = Profile {
        name: "Ada".into(),
        born: Some(1815),
        score: Some(9.5),
        status: Some(Status::Active),
    };
    let absent = Profile {
        name: "Ada".into(),
        born: None,
        score: None,
        status: None,
    };
    let lengths = |p: &Profile| leaf_lengths(encrypt(p.clone(), &Mock, "ctx").expect("encrypts"));
    assert_eq!(lengths(&present), lengths(&absent));
    for p in [present, absent] {
        let read: Profile = decrypt(
            &Mock,
            encrypt(p.clone(), &Mock, "ctx").expect("encrypts"),
            "ctx",
        )
        .expect("decrypts");
        assert_eq!(read, p);
    }
}

/// A frame a host sends may carry a typed null, which is sealed padded. A
/// frame written here is plaintext for a host, so it carries the plain
/// null every host decoder reads: padding hides nothing unsealed.
#[test]
fn a_frame_reads_a_typed_null_and_writes_the_plain_null() {
    let from_host = [tags::TYPED_NULL, tags::UINT32, 0, 0, 0];
    let parsed = Frame::parse(&from_host).expect("parses");
    assert_eq!(sealed(parsed), from_host);

    assert_eq!(
        to_frame(None::<u32>)
            .expect("frames")
            .risky_ref()
            .as_slice(),
        &[tags::NULL]
    );
    let node = encrypt(None::<u32>, &Mock, "ctx").expect("encrypts");
    let mut back = vitaminc_protected::Buffer::new();
    decrypt_into(&Mock, node, "ctx", FrameWriter::new(&mut back)).expect("decrypts");
    assert_eq!(back.risky_ref().as_slice(), &[tags::NULL]);
}

#[derive(Encrypt, Decrypt, Debug, PartialEq, Clone)]
struct Row {
    #[aead(passthrough)]
    rank: Option<u32>,
    secret: Option<u32>,
}

/// A passthrough field is stored in the clear for other readers, so its
/// absence is the plain null, unchanged; only the sealed field pads.
#[test]
fn a_passthrough_none_stays_the_plain_null() {
    let row = Row {
        rank: None,
        secret: None,
    };
    let CipherText::Map(entries) = encrypt(row.clone(), &Mock, "ctx").expect("encrypts") else {
        panic!("not a map");
    };
    for (key, value) in entries {
        match (key.as_str(), value) {
            ("rank", CipherText::Passthrough(frame)) => assert_eq!(frame.0, [tags::NULL]),
            ("secret", CipherText::Single(leaf)) => {
                assert_eq!(leaf.plaintext, [tags::TYPED_NULL, tags::UINT32, 0, 0, 0])
            }
            (key, other) => panic!("{key}: {other:?}"),
        }
    }
    let read: Row = decrypt(
        &Mock,
        encrypt(row.clone(), &Mock, "ctx").expect("encrypts"),
        "ctx",
    )
    .expect("decrypts");
    assert_eq!(read, row);
}

#[cfg(feature = "uuid")]
#[test]
fn a_uuid_hides_absence() {
    hides_absence(uuid::Uuid::from_bytes([0xAB; 16]));
}

/// A field widened after data was written reads its old `None`s as it
/// reads its old values.
#[test]
fn a_widened_field_reads_its_old_nones() {
    let node = encrypt(None::<u32>, &Mock, "ctx").expect("encrypts");
    let read: Option<u64> = decrypt(&Mock, node, "ctx").expect("decrypts");
    assert_eq!(read, None);
    let node = encrypt(None::<Age>, &Mock, "ctx").expect("encrypts");
    let read: Option<u64> = decrypt(&Mock, node, "ctx").expect("decrypts");
    assert_eq!(read, None);
}

/// A typed null whose padding is not zero is not an absence: a writer with
/// the key cannot pass other plaintext off as one.
#[test]
fn a_typed_null_with_nonzero_padding_is_refused() {
    let forged = Leaf {
        aad: "ctx".into_aad().as_bytes().to_vec(),
        plaintext: vec![tags::TYPED_NULL, tags::UINT32, 0, 0, 1],
    };
    let read: Result<Option<u32>, _> = decrypt(&Mock, CipherText::Single(forged), "ctx");
    assert!(matches!(read, Err(DecryptError::Malformed)), "{read:?}");
}

/// The wipeable scalars hide absence exactly as the types they wrap: a
/// `None` of one is the same sealed leaf as a `None` of the other.
#[cfg(feature = "jiff")]
#[test]
fn a_wipeable_date_hides_absence_as_a_jiff_date() {
    let day = || jiff::civil::date(1999, 12, 31);
    hides_absence(recipher_aead::Date::new(day()));
    assert_eq!(
        sealed(None::<recipher_aead::Date>),
        sealed(None::<jiff::civil::Date>)
    );
    assert_eq!(
        sealed(Some(recipher_aead::Date::new(day()))),
        sealed(Some(day()))
    );
}

#[cfg(feature = "rust_decimal")]
#[test]
fn a_wipeable_decimal_hides_absence_as_a_decimal() {
    let price = || rust_decimal::Decimal::new(150, 2);
    hides_absence(recipher_aead::Decimal::new(price()));
    assert_eq!(
        sealed(None::<recipher_aead::Decimal>),
        sealed(None::<rust_decimal::Decimal>)
    );
    assert_eq!(
        sealed(Some(recipher_aead::Decimal::new(price()))),
        sealed(Some(price()))
    );
}

#[cfg(feature = "uuid")]
#[test]
fn a_wipeable_uuid_hides_absence_as_a_uuid() {
    let id = uuid::Uuid::from_bytes([0xAB; 16]);
    hides_absence(recipher_aead::Uuid::new(id));
    assert_eq!(
        sealed(None::<recipher_aead::Uuid>),
        sealed(None::<uuid::Uuid>)
    );
    assert_eq!(sealed(Some(recipher_aead::Uuid::new(id))), sealed(Some(id)));
}

/// A target that declares a millisecond timestamp's typed null and refuses
/// zero, so it reads a null only by its declared type.
#[derive(Debug, PartialEq)]
struct Millis(i64);

impl recipher_aead::FromScalar for Millis {
    const EXPECTED: &'static str = "a nonzero millisecond timestamp";
    const NULL_TYPE: Option<FixedType> = FixedType::new(
        Some(recipher_aead::plaintext::Logical::Timestamp(
            recipher_aead::plaintext::TimeUnit::Millis,
        )),
        Width::I64,
    );

    fn from_scalar(
        ty: Option<recipher_aead::plaintext::Logical>,
        value: recipher_aead::plaintext::Physical<'_>,
    ) -> Option<Self> {
        use recipher_aead::plaintext::{kinds::timestamp_nanos, Logical, Physical};
        let (Some(Logical::Timestamp(unit)), Physical::Int(count)) = (ty, value) else {
            return None;
        };
        let ms = i64::try_from(timestamp_nanos(unit, count)? / 1_000_000).ok()?;
        (ms != 0).then_some(Millis(ms))
    }
}

/// A source that seals the absent value of `Millis`'s declared type.
struct AbsentMillis;

impl Encrypt for AbsentMillis {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.typed_null(<Millis as recipher_aead::FromScalar>::NULL_TYPE.expect("fixed"))
    }
}

impl EncryptNull for AbsentMillis {}

/// A target that declares a millisecond timestamp's null reads its `None`
/// back from the nanosecond null it is sealed as, and from a millisecond
/// null sealed before timestamps were sealed in nanoseconds.
#[test]
fn a_millisecond_target_reads_its_none_in_either_unit() {
    let canonical = sealed(AbsentMillis);
    let mut nanos = Vec::new();
    recipher_aead::leaf::write_typed_null(
        FixedType::new(
            Some(recipher_aead::plaintext::Logical::Timestamp(
                recipher_aead::plaintext::TimeUnit::Nanos,
            )),
            Width::I128,
        )
        .expect("fixed"),
        &mut nanos,
    );
    assert_eq!(canonical, nanos, "sealed at the nanosecond width");
    let mut legacy = Vec::new();
    recipher_aead::leaf::write_typed_null(
        <Millis as recipher_aead::FromScalar>::NULL_TYPE.expect("fixed"),
        &mut legacy,
    );
    assert_ne!(legacy, canonical);
    for plaintext in [canonical, legacy] {
        let stored = CipherText::Single(Leaf {
            aad: "ctx".into_aad().as_bytes().to_vec(),
            plaintext: plaintext.clone(),
        });
        let read: Option<Millis> = decrypt(&Mock, stored, "ctx").expect("decrypts");
        assert_eq!(read, None, "{plaintext:02x?}");
    }
    // A value still reads.
    let read: Option<Millis> = decrypt(
        &Mock,
        encrypt(
            recipher_aead::plaintext::Raw(
                Some(recipher_aead::plaintext::Logical::Timestamp(
                    recipher_aead::plaintext::TimeUnit::Millis,
                )),
                recipher_aead::plaintext::Physical::Int(recipher_aead::plaintext::Int::I64(5)),
            ),
            &Mock,
            "ctx",
        )
        .expect("encrypts"),
        "ctx",
    )
    .expect("decrypts");
    assert_eq!(read, Some(Millis(5)));
}

mod given_a_hand_written_fixed_width_type {
    use super::*;
    use recipher_aead::plaintext::{depth, Physical};
    use recipher_aead::{EncryptRef, ValueKind};

    /// A temperature, sealed as an `i32`. Its author writes the null of the
    /// type once, for the type.
    struct Celsius(i32);

    impl EncryptNull for Celsius {
        const SEALED_NULL: SealedNull = ValueKind::Int32.sealed_null();
    }

    impl Encrypt for Celsius {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(None, Physical::Int(self.0.into()))
        }
    }

    impl Encrypt for &Celsius {
        const DEPTH: Option<usize> = depth::SCALAR;
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            sink.scalar(None, Physical::Int(self.0.into()))
        }
    }

    #[test]
    fn a_borrowed_none_seals_to_the_bytes_of_an_owned_none() {
        let owned = sealed(None::<Celsius>);
        assert_eq!(
            owned.len(),
            sealed(Celsius(21)).len(),
            "an owned None should be as long as a value"
        );
        assert_eq!(
            owned.first(),
            Some(&tags::TYPED_NULL),
            "an owned None should be a typed null"
        );
        assert_eq!(
            sealed(&None::<Celsius>),
            owned,
            "a borrowed None should seal to the bytes of an owned None"
        );
        assert_eq!(
            sealed(None::<&Celsius>),
            owned,
            "a None of a borrow should seal to the bytes of an owned None"
        );
        assert_eq!(
            sealed(None::<Celsius>.lend()),
            owned,
            "a lent None should seal to the bytes of an owned None"
        );
    }
}
