pub(crate) use zerokms_keyset::{
    cipher::ProxyCipher,
    key::{Iv, Key},
    keyset::ProxyKeySet as KeySet,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::ops::Deref;
use uuid::Uuid;
use vitaminc::protected::{OpaqueDebug, TimingSafeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zerokms_protocol::{DecryptionPolicy, ViturKeyMaterial};

use crate::errors::{InvalidKeyMaterialError, LoadKeysetError};

/// NOTE: Debug is safe to implement because [KeySet] is opaque.
#[derive(Debug, Deserialize, Clone, Zeroize, ZeroizeOnDrop, Serialize)]
pub struct ClientKey {
    #[zeroize(skip)]
    #[serde(rename = "client_id")]
    pub key_id: Uuid,

    #[serde(rename = "client_key")]
    pub keyset: V1KeySet,
}

impl ClientKey {
    /// Wrap a keyset that is already built.
    ///
    /// This does not check the keyset's permutations, as the parse
    /// functions do. A keyset from `ProxyKeySet::generate` is valid. A
    /// keyset from `ProxyKeySet::from_bytes` is not checked. Read bytes
    /// with [`ClientKey::from_bytes`] instead: a keyset whose permutations
    /// are not permutations can make the first key derivation loop forever.
    pub fn new_v1(key_id: Uuid, keyset: KeySet) -> Self {
        Self {
            key_id,
            keyset: V1KeySet(keyset),
        }
    }

    pub fn to_hex_v1(&self) -> serde_cbor::Result<String> {
        self.keyset.to_hex()
    }

    pub fn from_bytes(key_id: Uuid, bytes: &[u8]) -> serde_cbor::Result<Self> {
        Ok(Self {
            key_id,
            keyset: V1KeySet::from_bytes(bytes)?,
        })
    }

    pub fn from_hex_v1(key_id: Uuid, hex: &str) -> serde_cbor::Result<Self> {
        Ok(Self {
            key_id,
            keyset: V1KeySet::from_hex(hex)?,
        })
    }

    /// Build a v1 client key from encoded material in whichever form the
    /// caller happens to hold it: **lowercase or mixed-case hex** (the
    /// historical `CS_CLIENT_KEY` format, and what [`to_hex_v1`] emits) **or
    /// standard padded base64** (what `secretkey.json` serialises).
    ///
    /// [`from_hex_v1`] is the strict lowercase-hex decoder; this is the
    /// lenient one, matching [`SecretKey::from_hex`] and
    /// `EnvKeyProvider`. Front-ends that take key material from an
    /// untyped boundary — an environment variable, a config file, the WASI
    /// guest's FFI config object — should use this, so a user pasting the
    /// value out of `secretkey.json` is not rejected for the encoding.
    ///
    /// Decoding is constant-time (`base16ct` / `base64ct`); the intermediate
    /// bytes are wiped before returning either way.
    ///
    /// [`to_hex_v1`]: ClientKey::to_hex_v1
    /// [`from_hex_v1`]: ClientKey::from_hex_v1
    /// [`SecretKey::from_hex`]: crate::SecretKey::from_hex
    pub fn from_encoded_v1(key_id: Uuid, encoded: &str) -> serde_cbor::Result<Self> {
        let mut bytes = crate::secret_key::decode_client_key_material(encoded).map_err(|e| {
            <serde_cbor::Error as serde::de::Error>::custom(format!("invalid encoding: {e}"))
        })?;
        let result = Self::from_bytes(key_id, &bytes);
        bytes.zeroize();
        result
    }
}

// FIXME: This shouldn't be Clone but it is needed right now for the JSONB indexer.
// `key` is secret DEK material, so equality is constant-time: the `TimingSafeEq`
// derive provides `ts_eq` *and* `PartialEq`/`Eq` implemented on top of it, so
// `==` is safe here — never add a variable-time `derive(PartialEq)`.
#[derive(TimingSafeEq, Zeroize, ZeroizeOnDrop, Clone, OpaqueDebug)]
#[cfg_attr(test, derive(Default))]
pub struct DataKey {
    pub iv: Iv,
    pub key: Key,
}

impl DataKey {
    /// Create a DataKey for a specific [`ClientKey`] given a specific initialisation vector
    /// (IV) and key material obtained from ZeroKMS.
    ///
    /// Returns [`InvalidKeyMaterialError`] when the material is not the exact
    /// length the keyset accepts (zerokms-keyset validates up front) — the material
    /// is network-supplied, so a truncated or corrupt response must not panic.
    pub fn from_key_material(
        key: &ClientKey,
        iv: Iv,
        key_material: &ViturKeyMaterial,
    ) -> Result<Self, InvalidKeyMaterialError> {
        let cipher = ProxyCipher::new(key.keyset.keyset());
        // The data key is the hash of `rect`, the re-encrypted key material.
        // `Zeroizing` wipes this copy of `rect` when it drops.
        // zerokms-keyset wipes its own block buffer.
        //
        // sha2's `zeroize` feature wipes the hasher when it drops, and
        // `finalize` drops it. The wipe covers the hash state, the block
        // count and the buffer with the last block of `rect`.
        //
        // The feature does not wipe the local variables of the compression
        // function or of `finalize`. The first contain values computed from
        // `rect`. The second contain a copy of the data key. The feature also
        // does not wipe a copy the compiler leaves on the stack when the
        // hasher moves.
        let rect = Zeroizing::new(cipher.reencrypt::<16>(&iv, key_material)?);

        let mut hasher = Sha256::new();
        hasher.update(rect.as_slice());

        Ok(DataKey {
            iv,
            key: hasher.finalize().into(),
        })
    }

    pub fn key(&self) -> &Key {
        &self.key
    }
}

// FIXME: Making this Cloneable for now so that we can use the same key many times for the JSONB indexer.
// We should modify the indexer so each value has a separate key.
// No `PartialEq`/`Eq` on the wrapper: the `tag` is public but `key` is secret.
// If key equality is ever needed, compare `a.key == b.key` (constant-time via
// `DataKey`'s `TimingSafeEq`-derived `PartialEq`) or `a.key.ts_eq(&b.key)`.
#[derive(Clone, OpaqueDebug)]
#[cfg_attr(test, derive(Default))]
pub struct DataKeyWithTag {
    pub key: DataKey,
    pub tag: Vec<u8>,
    pub decryption_policy: Option<DecryptionPolicy>,
}

impl DataKeyWithTag {
    /// Create a DataKey for a specific [`ClientKey`] given a specific IV, key material and tag
    /// obtained from ZeroKMS. See [`DataKey::from_key_material`] for the
    /// key-material validation this inherits.
    pub fn from_key_material(
        key: &ClientKey,
        iv: Iv,
        key_material: &ViturKeyMaterial,
        tag: Vec<u8>,
        decryption_policy: Option<DecryptionPolicy>,
    ) -> Result<Self, InvalidKeyMaterialError> {
        Ok(Self {
            key: DataKey::from_key_material(key, iv, key_material)?,
            tag,
            decryption_policy,
        })
    }
}

impl Deref for DataKeyWithTag {
    type Target = DataKey;

    fn deref(&self) -> &Self::Target {
        &self.key
    }
}

/// Key used specifically for generating index terms (Searchable Encrypted
/// Metadata) with PRFs and similar constructions.
///
/// Derived from the *keyset root* key material returned by ZeroKMS's
/// `load-keyset` operation: unlike data keys, the same keyset always yields the
/// same index key, so terms generated at write time match terms generated at
/// query time.
#[derive(Zeroize, ZeroizeOnDrop, OpaqueDebug)]
pub struct IndexKey(Key);

impl IndexKey {
    /// Derive the index key for a specific [`ClientKey`] from the partial
    /// keyset-root key material obtained from ZeroKMS.
    ///
    /// Returns [`LoadKeysetError::InvalidKeyMaterial`] when the material is
    /// not the exact length the keyset accepts (33 16-byte blocks;
    /// zerokms-keyset owns the fact and validates up front) — the material is
    /// network-supplied, so a truncated or corrupt response must not panic.
    pub fn from_key_material(
        key: &ClientKey,
        key_material: &ViturKeyMaterial,
    ) -> Result<Self, LoadKeysetError> {
        // We use all zeros for the IV for the keyset index key.
        // This key is not used for encryption but for indexing using PRFs and
        // similar constructions. Even then, because all other data keys are
        // generated using random IVs, the likelihood of collision is negligible.
        let iv = Iv::default();
        let cipher = ProxyCipher::new(key.keyset.keyset());
        // `rect` is reencrypted key material — the derived index key is a hash
        // of it — so wipe the returned copy on drop; zerokms-keyset wipes its own
        // intermediate block buffer (matches `DataKey::from_key_material`).
        let rect = Zeroizing::new(
            cipher
                .reencrypt::<16>(&iv, key_material)
                .map_err(InvalidKeyMaterialError::from)?,
        );

        let mut hasher = blake3::Hasher::new();
        // Bind the `OutputReader` so it can be wiped: it holds the final
        // chaining value from which the whole XOF stream — the index key —
        // is recomputable, and blake3's `zeroize` feature implements
        // `Zeroize` for it but not wipe-on-drop.
        let mut reader = hasher
            // Fixed info string
            .update(b"ZEROKMS-INDEXKEY")
            .update(rect.as_slice())
            .finalize_xof();

        let key: Key = {
            let mut key = Key::default();
            reader.fill(&mut key);
            key
        };

        reader.zeroize();
        hasher.zeroize();

        Ok(Self(key))
    }

    pub fn key(&self) -> &Key {
        &self.0
    }
}

#[cfg(feature = "test-support")]
impl ClientKey {
    /// Generates a random client key for a test.
    ///
    /// The key is well formed, so the builders and key providers accept it.
    /// ZeroKMS has never seen the key, so a request made with it is refused.
    /// The function is only compiled with the `test-support` feature.
    ///
    /// # Panics
    ///
    /// Panics if the system random number generator fails.
    #[allow(clippy::expect_used)]
    pub fn generate_for_test() -> Self {
        use zerokms_keyset::keyset::{EncryptionKeySet, ProxyKeySet};

        let generate =
            || EncryptionKeySet::generate().expect("the system random number generator failed");
        Self::new_v1(
            Uuid::new_v4(),
            ProxyKeySet::generate(&generate(), &generate()),
        )
    }
}

/// Test-support only: mint an [`IndexKey`] from raw bytes, bypassing the
/// keyset-root derivation. Kept off the public API so production callers can
/// only obtain an index key through
/// [`from_key_material`](IndexKey::from_key_material) (or a
/// [`IndexKeySource`](crate::IndexKeySource)) — an index key that never went
/// through `load_keyset` would silently generate index terms that match
/// nothing written by other services.
#[cfg(feature = "test-support")]
impl From<Key> for IndexKey {
    fn from(key: Key) -> Self {
        Self(key)
    }
}

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct V1KeySet(pub(crate) KeySet);

impl V1KeySet {
    /// Read a v1 keyset from its CBOR bytes.
    ///
    /// A keyset whose permutations are not permutations is refused here,
    /// because re-encrypting with it can loop forever or panic. p1, p2_from
    /// and p2_to must each permute `0..16`, and p3 must permute `0..33`.
    ///
    /// Every error is a fixed message. None includes a value read from the
    /// key.
    pub fn from_bytes(bytes: &[u8]) -> serde_cbor::Result<Self> {
        check_permutations(bytes)?;
        // The bytes already parsed as a keyset's shape, so this parse is not
        // expected to fail. Its message would print a value read from the
        // key, so it is replaced as well.
        KeySet::from_bytes(bytes).map(Self).map_err(|_| {
            <serde_cbor::Error as serde::de::Error>::custom(
                "the keyset is not valid CBOR of a v1 keyset",
            )
        })
    }

    pub(crate) fn to_hex(&self) -> serde_cbor::Result<String> {
        self.0.to_bytes().map(|mut bytes| {
            let hex = base16ct::lower::encode_string(&bytes);
            bytes.zeroize();
            hex
        })
    }

    pub(crate) fn from_hex(hex: &str) -> serde_cbor::Result<Self> {
        let mut bytes = base16ct::lower::decode_vec(hex).map_err(|e| {
            <serde_cbor::Error as serde::de::Error>::custom(format!("invalid hex: {e}"))
        })?;
        let result = Self::from_bytes(&bytes);
        bytes.zeroize();
        result
    }

    pub(crate) fn keyset(&self) -> &KeySet {
        &self.0
    }
}

impl Serialize for V1KeySet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut bytes = self.0.to_bytes().map_err(serde::ser::Error::custom)?;
        // Zeroize the intermediate plaintext keyset buffer, matching `to_hex`,
        // `from_hex` and `deserialize`. Serdect encoding is constant-time.
        let result = serdect::slice::serialize_hex_lower_or_bin(&bytes, serializer);
        bytes.zeroize();
        result
    }
}

impl<'de> Deserialize<'de> for V1KeySet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // CBOR encoded keyset is 168 bytes. `Zeroizing` wipes the buffer on
        // every exit path — including the `?` early returns below, where a
        // malformed or truncated input would otherwise leave whatever was
        // decoded so far on the stack.
        let mut buffer = Zeroizing::new([0u8; 168]);
        // Discards the returned `&[u8]`: it just borrows `buffer`, which we
        // read through the `Zeroizing` guard below so it still gets wiped.
        let _ = serdect::array::deserialize_hex_or_bin(&mut *buffer, deserializer)?;
        Self::from_bytes(&*buffer).map_err(serde::de::Error::custom)
    }
}

/// The fields of a v1 keyset, read a second time only to check them. It
/// mirrors `ProxyKeySet`, whose fields are private to zerokms-keyset, so
/// it accepts the same CBOR.
#[derive(Deserialize)]
struct KeySetShape {
    p1: PermutationShape,
    p2_from: PermutationShape,
    p2_to: PermutationShape,
    p3: PermutationShape,
}

/// One permutation of [`KeySetShape`]. Its entries are key material, so a
/// fully read permutation is wiped when it is dropped. A parse that fails
/// partway is different: serde drops the vector it was building without
/// wiping it, and the old buffers a growing vector frees are not wiped
/// either. `KeySet::from_bytes` in zerokms-keyset has the same gap.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct PermutationShape {
    permutation: Vec<u8>,
}

/// The number of bytes in a block. p1, p2_from and p2_to each permute the
/// bytes of one block.
const BLOCK_LEN: usize = 16;

/// The number of blocks p3 permutes. zerokms-keyset generates every p3 with
/// 33 entries (`EncryptionKeySet::generate`), and the key material ZeroKMS
/// returns has 33 blocks. A p3 of another length cannot be used: the key
/// material's length is checked against it only after the load-keyset round
/// trip. protect-ffi's check uses the same number.
const BLOCK_COUNT: usize = 33;

/// Refuse a keyset whose permutations are not permutations.
///
/// zerokms-keyset re-encrypts by following each permutation's cycles. With
/// a repeated entry, that loop can run forever, and an entry out of range
/// panics. Both reach the cipher only when the first key is derived, which
/// is after a ZeroKMS round trip. One changed character in a hex key can
/// cause either, so the keyset is checked when it is read.
///
/// p1, p2_from and p2_to must each be a permutation of `0..16`. p3 permutes
/// the blocks, and must be a permutation of `0..33`. The check does not
/// branch on any one entry, because the entries are secret. The error is a
/// fixed message and names no value. The rules, and which SDKs apply them,
/// are in `docs/reference/client-key-validation.md`.
///
/// This check protects only code that reads a keyset through this crate:
/// the Go SDK's guest and stack-encrypt. The TypeScript SDK reads its key
/// through protect-ffi, which uses cipherstash-client and recipher from
/// crates.io. recipher has the same loop, so that SDK may hang on the same
/// key. That needs its own fix, in that path or in zerokms-keyset and
/// recipher themselves. It is tracked in issue #1911.
///
/// [`ClientKey::new_v1`] does not run this check, because it takes a
/// `ProxyKeySet` that is already built. Its caller must pass a valid one.
fn check_permutations(bytes: &[u8]) -> serde_cbor::Result<()> {
    // serde's own message for a parse error prints the value it read, such
    // as `invalid type: string "…"`. Here that value is key material, so the
    // error is replaced with a fixed message.
    let shape: KeySetShape = serde_cbor::from_slice(bytes).map_err(|_| {
        <serde_cbor::Error as serde::de::Error>::custom(
            "the keyset is not valid CBOR of a v1 keyset",
        )
    })?;
    let valid = is_permutation(&shape.p1.permutation, BLOCK_LEN)
        & is_permutation(&shape.p2_from.permutation, BLOCK_LEN)
        & is_permutation(&shape.p2_to.permutation, BLOCK_LEN)
        & is_permutation(&shape.p3.permutation, BLOCK_COUNT);
    if valid {
        Ok(())
    } else {
        Err(<serde_cbor::Error as serde::de::Error>::custom(
            "the keyset's permutations are not valid",
        ))
    }
}

/// Whether `p` is a permutation of `0..len`. `len` is at most 64, the
/// width of the bit set below. Only the result depends on the entries; no
/// branch does.
fn is_permutation(p: &[u8], len: usize) -> bool {
    debug_assert!((1..=64).contains(&len), "len is a constant from 1 to 64");
    let n = p.len();
    if n != len {
        return false;
    }
    let mut seen = 0u64;
    let mut out_of_range = false;
    for &x in p {
        out_of_range |= usize::from(x) >= n;
        seen |= 1 << (x & 0x3f);
    }
    let all = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    // Every entry is below n, and the n entries are distinct.
    !out_of_range & (seen == all)
}

#[cfg(test)]
mod tests {
    use super::{ClientKey, DataKey};
    use zerokms_keyset::keyset::{EncryptionKeySet, ProxyKeySet};

    fn random_keyset() -> ProxyKeySet {
        let ek_a = EncryptionKeySet::generate().unwrap();
        let ek_b = EncryptionKeySet::generate().unwrap();
        ProxyKeySet::generate(&ek_a, &ek_b)
    }

    mod from_hex_v1 {
        use super::*;

        #[test]
        fn round_trips_through_to_hex_v1() {
            let id = uuid::Uuid::new_v4();
            let hex = ClientKey::new_v1(id, random_keyset()).to_hex_v1().unwrap();

            let restored = ClientKey::from_hex_v1(id, &hex).unwrap();

            assert_eq!(restored.key_id, id);
            assert_eq!(restored.to_hex_v1().unwrap(), hex, "hex must round-trip");
        }

        #[test]
        fn rejects_non_hex_with_the_custom_message() {
            let err = ClientKey::from_hex_v1(uuid::Uuid::nil(), "not hex!!").unwrap_err();

            assert!(
                err.to_string().contains("invalid hex"),
                "expected the custom invalid-hex message, got: {err}"
            );
        }

        #[test]
        fn rejects_hex_that_is_not_a_keyset() {
            let err = ClientKey::from_hex_v1(uuid::Uuid::nil(), "deadbeef").unwrap_err();

            assert!(
                !err.to_string().contains("invalid hex"),
                "valid hex of the wrong shape must fail at keyset decoding, got: {err}"
            );
        }
    }

    mod from_encoded_v1 {
        use super::*;
        use base64ct::Encoding;

        /// The three encodings a user can plausibly be holding: what
        /// `to_hex_v1` emits, the same value shouted, and what
        /// `secretkey.json` serialises.
        #[test]
        fn accepts_lowercase_hex_uppercase_hex_and_base64() {
            let id = uuid::Uuid::new_v4();
            let key = ClientKey::new_v1(id, random_keyset());
            let hex = key.to_hex_v1().unwrap();
            let bytes = base16ct::lower::decode_vec(&hex).unwrap();
            let base64 = base64ct::Base64::encode_string(&bytes);

            for (label, encoded) in [
                ("lowercase hex", hex.clone()),
                ("uppercase hex", hex.to_uppercase()),
                ("base64", base64),
            ] {
                let restored = ClientKey::from_encoded_v1(id, &encoded)
                    .unwrap_or_else(|e| panic!("{label} must decode: {e}"));
                assert_eq!(restored.key_id, id, "{label}");
                assert_eq!(
                    restored.to_hex_v1().unwrap(),
                    hex,
                    "{label} must recover the same keyset"
                );
            }
        }

        #[test]
        fn rejects_material_that_is_neither_hex_nor_base64() {
            let err = ClientKey::from_encoded_v1(uuid::Uuid::nil(), "not hex or base64 !!")
                .expect_err("must reject");
            assert!(
                err.to_string().contains("invalid encoding"),
                "expected the encoding message, got: {err}"
            );
        }

        #[test]
        fn rejects_well_encoded_material_that_is_not_a_keyset() {
            let err =
                ClientKey::from_encoded_v1(uuid::Uuid::nil(), "deadbeef").expect_err("must reject");
            assert!(
                !err.to_string().contains("invalid encoding"),
                "well-encoded bytes of the wrong shape must fail at keyset decoding, got: {err}"
            );
        }
    }

    /// A keyset whose permutations are not permutations must be refused when
    /// it is read. Re-encryption follows each permutation's cycles, and with
    /// a repeated entry that loop can run forever (issue #1850: one changed
    /// character in `CS_CLIENT_KEY` hung the Go SDK at full CPU).
    mod keyset_permutations {
        use super::*;
        use serde_cbor::Value;

        /// A generated keyset as CBOR, with `edit` applied to the entries of
        /// the permutation `field`.
        fn edited(field: &str, edit: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
            let bytes = random_keyset().to_bytes().unwrap();
            let mut value: Value = serde_cbor::from_slice(&bytes).unwrap();
            let Value::Map(fields) = &mut value else {
                panic!("a keyset is a map")
            };
            let Some(Value::Map(perm)) = fields.get_mut(&Value::Text(field.into())) else {
                panic!("no {field}")
            };
            let Some(Value::Array(entries)) = perm.get_mut(&Value::Text("permutation".into()))
            else {
                panic!("no {field}.permutation")
            };
            edit(entries);
            serde_cbor::to_vec(&value).unwrap()
        }

        /// The first entry set to the value of the second: a repeated entry,
        /// with another value missing.
        fn repeat_an_entry(entries: &mut [Value]) {
            entries[0] = entries[1].clone();
        }

        fn all_refused(bytes: &[u8], label: &str) {
            let id = uuid::Uuid::nil();
            let hex = base16ct::lower::encode_string(bytes);
            assert!(
                ClientKey::from_bytes(id, bytes).is_err(),
                "{label}: from_bytes"
            );
            assert!(
                ClientKey::from_hex_v1(id, &hex).is_err(),
                "{label}: from_hex_v1"
            );
            assert!(
                ClientKey::from_encoded_v1(id, &hex).is_err(),
                "{label}: from_encoded_v1"
            );
            let json = serde_json::to_string(&hex).unwrap();
            assert!(
                serde_json::from_str::<super::super::V1KeySet>(&json).is_err(),
                "{label}: deserialize"
            );
        }

        #[test]
        fn refuses_a_repeated_entry_in_any_permutation() {
            for field in ["p1", "p2_from", "p2_to", "p3"] {
                all_refused(&edited(field, |e| repeat_an_entry(e)), field);
            }
        }

        #[test]
        fn refuses_an_entry_out_of_range() {
            all_refused(
                &edited("p3", |e| {
                    let n = e.len();
                    e[0] = Value::Integer(n as i128);
                }),
                "p3",
            );
        }

        #[test]
        fn refuses_a_block_permutation_of_the_wrong_length() {
            // p1 permutes the 16 bytes of a block, so it has 16 entries.
            all_refused(&edited("p1", |e| e.truncate(8)), "p1");
        }

        /// p3 is applied to the 33 blocks of key material ZeroKMS returns,
        /// so a valid permutation of any other length cannot be used. It is
        /// refused when it is read, with the same fixed message, and not
        /// after the load-keyset round trip.
        #[test]
        fn refuses_a_p3_that_does_not_have_33_entries() {
            for n in [1, 32, 34, 64] {
                let bytes = edited("p3", |e| *e = (0..n).map(Value::Integer).collect());
                let label = format!("p3 of length {n}");
                all_refused(&bytes, &label);
                let err = ClientKey::from_bytes(uuid::Uuid::nil(), &bytes).expect_err("refused");
                assert_eq!(
                    err.to_string(),
                    "the keyset's permutations are not valid",
                    "{label}: the refusal is a fixed message"
                );
            }
        }

        #[test]
        fn names_no_value_in_the_refusal() {
            let err =
                ClientKey::from_bytes(uuid::Uuid::nil(), &edited("p3", |e| repeat_an_entry(e)))
                    .expect_err("refused");
            assert_eq!(
                err.to_string(),
                "the keyset's permutations are not valid",
                "the refusal is a fixed message"
            );
        }

        /// A keyset whose CBOR does not have the keyset's shape is refused
        /// with a fixed message. serde's own message would print the value
        /// it read, and the value is key material.
        #[test]
        fn names_no_value_when_the_cbor_has_the_wrong_shape() {
            let bytes = random_keyset().to_bytes().unwrap();
            let mut value: Value = serde_cbor::from_slice(&bytes).unwrap();
            let Value::Map(fields) = &mut value else {
                panic!("a keyset is a map")
            };
            let Some(Value::Map(perm)) = fields.get_mut(&Value::Text("p3".into())) else {
                panic!("no p3")
            };
            perm.insert(
                Value::Text("permutation".into()),
                Value::Text("SECRET-ENTRIES".into()),
            );
            let bytes = serde_cbor::to_vec(&value).unwrap();
            let err = ClientKey::from_bytes(uuid::Uuid::nil(), &bytes).expect_err("refused");
            assert!(
                !err.to_string().contains("SECRET"),
                "the refusal prints a value read from the key: {err}"
            );
        }

        #[test]
        fn accepts_generated_keysets() {
            for _ in 0..64 {
                let bytes = random_keyset().to_bytes().unwrap();
                ClientKey::from_bytes(uuid::Uuid::nil(), &bytes).expect("a generated keyset");
            }
        }
    }

    mod v1_keyset_deserialize {
        use super::super::V1KeySet;

        #[test]
        fn rejects_a_truncated_keyset() {
            // Valid hex, but shorter than the 168-byte CBOR keyset — exercises
            // the early-return after the buffer was partially written.
            let short = serde_json::to_string(&"00".repeat(20)).unwrap();
            let err = serde_json::from_str::<V1KeySet>(&short).unwrap_err();
            assert!(!err.to_string().is_empty());
        }

        #[test]
        fn rejects_non_hex_input() {
            let err = serde_json::from_str::<V1KeySet>("\"zz\"").unwrap_err();
            assert!(!err.to_string().is_empty());
        }
    }

    mod index_key {
        use super::*;
        use crate::errors::LoadKeysetError;
        use crate::key::IndexKey;
        use zerokms_protocol::testing::index_key_kat;

        fn kat_client_key() -> ClientKey {
            ClientKey::from_hex_v1(uuid::Uuid::nil(), index_key_kat::KEYSET_HEX).unwrap()
        }

        fn kat_material() -> zerokms_protocol::ViturKeyMaterial {
            index_key_kat::key_material().into()
        }

        /// Known-answer test pinning the index-key derivation to the shared
        /// fixture in `zerokms_protocol::testing::index_key_kat`.
        ///
        /// cipherstash-client (`zerokms::vitur_client::key`) runs the same KAT
        /// against the same fixture: the `ZEROKMS-INDEXKEY` zero-IV blake3-XOF
        /// derivation is duplicated across the two crates and must stay
        /// bit-identical, or records indexed via one stack become silently
        /// unfindable when queried via the other. If this test breaks, the
        /// derivation changed — do NOT update the fixture without changing
        /// cipherstash-client in lockstep.
        #[test]
        fn from_key_material_matches_the_known_answer() {
            let index_key =
                IndexKey::from_key_material(&kat_client_key(), &kat_material()).unwrap();

            assert_eq!(
                base16ct::lower::encode_string(index_key.key()),
                index_key_kat::EXPECTED_INDEX_KEY_HEX,
            );
        }

        #[test]
        fn from_key_material_is_deterministic() {
            let a = IndexKey::from_key_material(&kat_client_key(), &kat_material()).unwrap();
            let b = IndexKey::from_key_material(&kat_client_key(), &kat_material()).unwrap();
            assert_eq!(a.key(), b.key());
        }

        #[test]
        fn from_key_material_rejects_invalid_lengths_instead_of_panicking() {
            use zerokms_keyset::Error as KeysetError;

            let ck = kat_client_key();
            let expected_len = index_key_kat::key_material().len();
            // Truncated, empty, non-block-multiple and over-long payloads: all
            // network-supplied shapes that previously panicked inside the keyset crate.
            for len in [0usize, 1, 16, 527, 529, expected_len * 2] {
                let material: zerokms_protocol::ViturKeyMaterial = vec![0u8; len].into();
                match IndexKey::from_key_material(&ck, &material) {
                    Err(LoadKeysetError::InvalidKeyMaterial(e)) => {
                        assert!(
                            matches!(
                                e.0,
                                KeysetError::InvalidInputLength { expected, received }
                                    if expected == expected_len && received == len
                            ),
                            "unexpected inner error: {e:?}"
                        );
                    }
                    other => panic!(
                        "length {len} must be rejected as InvalidKeyMaterial, got: {other:?}"
                    ),
                }
            }
        }
    }

    mod data_key {
        use super::*;
        use zerokms_protocol::testing::index_key_kat;

        fn kat_client_key() -> ClientKey {
            ClientKey::from_hex_v1(uuid::Uuid::nil(), index_key_kat::KEYSET_HEX).unwrap()
        }

        fn kat_material() -> zerokms_protocol::ViturKeyMaterial {
            index_key_kat::key_material().into()
        }

        /// Known-answer test for the data key: SHA-256 of the key material
        /// after the client key re-encrypts it under the IV. A data key that
        /// changed would leave every stored value unreadable. The Go encrypt
        /// guest pins the same three answers, in
        /// `languages/golang/encrypt/guest/tests/key_derivation.rs`.
        #[test]
        fn from_key_material_matches_the_known_answers() {
            let ascending: [u8; 16] = core::array::from_fn(|i| i as u8);
            let cases: [([u8; 16], &str); 3] = [
                (
                    [0x00; 16],
                    "04c0fdcd556654826b741f161cd05c978ab1fb31ace426c2b664c40ce2065150",
                ),
                (
                    [0xff; 16],
                    "c23564f65cf8bd26aa310fed2a09085d86403c3f0a2c6611ad6ce9c20ec1e941",
                ),
                (
                    ascending,
                    "3d43f70ecc4262db882410396e270cec0f47fb807841ba457c1f22e34e114999",
                ),
            ];

            let client_key = kat_client_key();
            let material = kat_material();
            for (iv, expected) in cases {
                let data_key = DataKey::from_key_material(&client_key, iv, &material).unwrap();
                assert_eq!(
                    base16ct::lower::encode_string(data_key.key()),
                    expected,
                    "data key for IV {iv:02x?}",
                );
            }
        }
    }

    #[test]
    fn test_opaque_debug_datakey() {
        let key = DataKey {
            iv: [7; 16],
            key: [9; 32],
        };
        let shown = format!("{key:?}");
        assert_eq!(
            shown,
            r#"stack_kms::key::DataKey { iv: "***", key: "***" }"#
        );
        assert!(!shown.contains('7') && !shown.contains('9'), "{shown}");
    }

    #[test]
    fn test_opaque_debug_datakey_with_tag() {
        let key = super::DataKeyWithTag {
            key: DataKey {
                iv: [7; 16],
                key: [9; 32],
            },
            tag: vec![5; 4],
            decryption_policy: None,
        };
        let shown = format!("{key:?}");
        assert_eq!(
            shown,
            r#"stack_kms::key::DataKeyWithTag { key: "***", tag: "***", decryption_policy: "***" }"#
        );
    }

    #[test]
    fn test_v1_keyset_serde() {
        let ek_a = EncryptionKeySet::generate().unwrap();
        let ek_b = EncryptionKeySet::generate().unwrap();
        let keyset = ProxyKeySet::generate(&ek_a, &ek_b);
        let v1_keyset = super::V1KeySet(keyset);

        let serialized = serde_json::to_string(&v1_keyset).unwrap();
        let deserialized: super::V1KeySet = serde_json::from_str(&serialized).unwrap();

        // The current key implementation doesn't implement PartialEq because it can't do it safely.
        assert_eq!(
            v1_keyset.0.to_bytes().unwrap(),
            deserialized.0.to_bytes().unwrap()
        );
    }

    #[test]
    fn test_client_key_toml() {
        let ek_a = EncryptionKeySet::generate().unwrap();
        let ek_b = EncryptionKeySet::generate().unwrap();
        let keyset = ProxyKeySet::generate(&ek_a, &ek_b);
        let key_id = uuid::Uuid::new_v4();
        let client_key = ClientKey::new_v1(key_id, keyset);

        let toml = toml::to_string(&client_key).unwrap();

        let mut table = toml::Table::new();
        table.insert(
            String::from("client_id"),
            toml::Value::String(key_id.to_string()),
        );
        table.insert(
            String::from("client_key"),
            toml::Value::String(client_key.to_hex_v1().unwrap()),
        );

        assert_eq!(toml, table.to_string());
    }
}
