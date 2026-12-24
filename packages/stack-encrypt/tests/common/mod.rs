//! Fixtures shared by the integration test binaries.
//!
//! [`CountingSource`] is the fake source with ZeroKMS *call* counters (not
//! key counters): the design's whole claim is that an assembly of any size
//! settles in one batched call per request kind, and the tests hold it to
//! that.

// Each test binary uses a subset of these.
#![allow(dead_code)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use stack_encrypt::StackCipher;
use stack_kms::{
    DataKey, DataKeySource, DataKeyWithTag, FakeDataKeySource, GenerateKeyPayload, IdentifiedBy,
    IndexKey, IndexKeySource, RetrieveKeyPayload, UnverifiedContext,
};
use uuid::Uuid;

/// Fixture regeneration is an explicit maintenance operation, never evidence
/// for a required conformance run. Check before deriving or writing any fixture.
///
/// # Panics
/// Panics if updates are requested while `STACK_CONFORMANCE_REQUIRED=1`.
pub fn fixture_updates_requested_or_panic() -> bool {
    let update = std::env::var_os("STACK_ENCRYPT_UPDATE_FIXTURES").is_some();
    assert!(
        !update || std::env::var("STACK_CONFORMANCE_REQUIRED").as_deref() != Ok("1"),
        "conformance checks must not update frozen fixtures"
    );
    update
}

/// Check the compiled libtest inventory, including ignored tests, rather than
/// trusting source declarations that may be disabled by `cfg`.
pub fn assert_fixture_tests_registered(binary: &str) {
    let index: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../conformance/stack-encrypt/v1/fixture-enrollment.json"
    ))
    .expect("fixture enrollment index");
    let profile = index["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|profile| profile["rust_binary"] == binary)
        .expect("binary is enrolled");
    let inventory = |ignored: bool| {
        let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
        command.arg("--list").arg("--format=terse");
        if ignored {
            command.arg("--ignored");
        }
        let output = command.output().expect("list compiled tests");
        assert!(output.status.success(), "listing failed: {output:?}");
        String::from_utf8(output.stdout)
            .expect("UTF-8 inventory")
            .lines()
            .filter_map(|line| line.strip_suffix(": test").map(str::to_owned))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let registered = inventory(false);
    let ignored = inventory(true);
    for requirement in profile["requirements"].as_array().expect("requirements") {
        for test in requirement["rust_tests"].as_array().expect("Rust tests") {
            let name = test.as_str().expect("test name");
            assert!(
                registered.contains(name),
                "{binary}::{name} is not compiled"
            );
            assert!(!ignored.contains(name), "{binary}::{name} is ignored");
        }
    }
}

/// A cipher over the deterministic fake source. The fake index key is
/// deterministic per keyset, so two separately built ciphers stand in for the
/// write path and a query path in another process.
pub async fn stack_cipher() -> StackCipher<FakeDataKeySource> {
    StackCipher::builder()
        .kms(FakeDataKeySource::new())
        .init()
        .await
        .expect("build cipher")
}

/// How many levels [`nested_arrays`] nests in the tests of a document
/// that no stack can recurse through. No stack holds a frame for each.
pub const FAR_PAST_ANY_STACK: usize = 200_000;

/// The stack of the thread that [`on_a_small_stack`] runs a test on.
pub const SMALL_STACK: usize = 1024 * 1024;

/// Arrays nested `levels` deep, around the number 1. It is built one level
/// at a time, so building it uses no stack for its depth. Dropping it
/// without a wipe recurses once for each level.
pub fn nested_arrays(levels: usize) -> serde_json::Value {
    (0..levels).fold(serde_json::json!(1), |inner, _| {
        serde_json::Value::Array(vec![inner])
    })
}

/// Run the future that `test` makes, to the end, on a thread of its own
/// with a stack of [`SMALL_STACK`] bytes. A test that must not use up the
/// stack runs here. So it does not depend on the size of the stack of the
/// test harness. A test that uses up this stack aborts the test binary.
///
/// # Panics
///
/// When the test panics.
pub fn on_a_small_stack<F>(test: impl FnOnce() -> F + Send + 'static)
where
    F: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a runtime")
                .block_on(test());
        })
        .expect("a thread")
        .join()
        .expect("the test should pass on a small stack");
}

/// Over the fake source by default; [`CountingSource::over`] counts the
/// calls another source answers, such as a seeded deterministic one.
pub struct CountingSource<S = FakeDataKeySource> {
    inner: S,
    generate_calls: Arc<AtomicUsize>,
    retrieve_calls: Arc<AtomicUsize>,
    load_calls: Arc<AtomicUsize>,
}

impl CountingSource {
    pub fn new() -> Self {
        Self::over(FakeDataKeySource::new())
    }
}

impl<S> CountingSource<S> {
    pub fn over(inner: S) -> Self {
        Self {
            inner,
            generate_calls: Arc::new(AtomicUsize::new(0)),
            retrieve_calls: Arc::new(AtomicUsize::new(0)),
            load_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The counter of keyset lookups (`load_index_key` calls): what loading
    /// a keyset by id or name asks ZeroKMS.
    pub fn loads(&self) -> Arc<AtomicUsize> {
        self.load_calls.clone()
    }

    pub fn counters(&self) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        (self.generate_calls.clone(), self.retrieve_calls.clone())
    }
}

impl<S> stack_kms::KeySourceKind for CountingSource<S> {
    type Kind = stack_kms::OwnIdentity;
}

impl<S: DataKeySource + Sync> DataKeySource for CountingSource<S> {
    async fn generate_keys(
        &self,
        payloads: Vec<GenerateKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<Cow<'_, UnverifiedContext>>,
    ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
        self.generate_calls.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner
            .generate_keys(payloads, keyset_id, unverified_context)
            .await
    }

    async fn retrieve_keys(
        &self,
        payloads: Vec<RetrieveKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<&UnverifiedContext>,
    ) -> Result<Vec<DataKey>, stack_kms::Error> {
        self.retrieve_calls.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner
            .retrieve_keys(payloads, keyset_id, unverified_context)
            .await
    }
}

impl<S: IndexKeySource + Sync> IndexKeySource for CountingSource<S> {
    async fn load_index_key(
        &self,
        keyset_id: Option<IdentifiedBy>,
    ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
        self.load_calls.fetch_add(1, AtomicOrdering::SeqCst);
        self.inner.load_index_key(keyset_id).await
    }
}

/// A cipher over [`CountingSource`], with its counter of keyset lookups,
/// zeroed once the cipher has loaded its default keyset.
pub async fn loads_counting_cipher() -> (StackCipher<CountingSource>, Arc<AtomicUsize>) {
    let source = CountingSource::new();
    let loads = source.loads();
    let cipher = StackCipher::builder()
        .kms(source)
        .init()
        .await
        .expect("build cipher");
    loads.store(0, AtomicOrdering::SeqCst);
    (cipher, loads)
}

/// A cipher over [`CountingSource`], with its `(generate, retrieve)` call
/// counters.
pub async fn counting_cipher() -> (
    StackCipher<CountingSource>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let source = CountingSource::new();
    let (generates, retrieves) = source.counters();
    let cipher = StackCipher::builder()
        .kms(source)
        .init()
        .await
        .expect("build cipher");
    (cipher, generates, retrieves)
}

/// Every descriptor sent to ZeroKMS, per call, in payload order — what the
/// fake ignores but the real service binds into the key tag. Tests assert
/// against this, never against the fake's (non-)enforcement.
#[derive(Debug, Clone, Default)]
pub struct SentDescriptors {
    pub generate: Vec<Vec<String>>,
    pub retrieve: Vec<Vec<String>>,
    /// How many times a keyset's index key was loaded. `init` loads the
    /// index key of the default keyset, so the count is 1 after it.
    pub index_loads: usize,
}

impl SentDescriptors {
    /// Every generate-side descriptor, all calls flattened.
    pub fn generated(&self) -> Vec<String> {
        self.generate.iter().flatten().cloned().collect()
    }

    /// Every retrieve-side descriptor, all calls flattened.
    pub fn retrieved(&self) -> Vec<String> {
        self.retrieve.iter().flatten().cloned().collect()
    }
}

/// The fake source, recording the descriptor of every payload it is sent.
pub struct RecordingSource {
    inner: FakeDataKeySource,
    sent: Arc<Mutex<SentDescriptors>>,
}

impl RecordingSource {
    pub fn new() -> Self {
        Self {
            inner: FakeDataKeySource::new(),
            sent: Arc::new(Mutex::new(SentDescriptors::default())),
        }
    }

    pub fn sent(&self) -> Arc<Mutex<SentDescriptors>> {
        self.sent.clone()
    }
}

impl stack_kms::KeySourceKind for RecordingSource {
    type Kind = stack_kms::OwnIdentity;
}

impl DataKeySource for RecordingSource {
    async fn generate_keys(
        &self,
        payloads: Vec<GenerateKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<Cow<'_, UnverifiedContext>>,
    ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
        self.sent
            .lock()
            .expect("lock")
            .generate
            .push(payloads.iter().map(|p| p.descriptor.to_owned()).collect());
        self.inner
            .generate_keys(payloads, keyset_id, unverified_context)
            .await
    }

    async fn retrieve_keys(
        &self,
        payloads: Vec<RetrieveKeyPayload<'_>>,
        keyset_id: Option<Uuid>,
        unverified_context: Option<&UnverifiedContext>,
    ) -> Result<Vec<DataKey>, stack_kms::Error> {
        self.sent
            .lock()
            .expect("lock")
            .retrieve
            .push(payloads.iter().map(|p| p.descriptor.to_owned()).collect());
        self.inner
            .retrieve_keys(payloads, keyset_id, unverified_context)
            .await
    }
}

impl IndexKeySource for RecordingSource {
    async fn load_index_key(
        &self,
        keyset_id: Option<IdentifiedBy>,
    ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
        self.sent.lock().expect("lock").index_loads += 1;
        self.inner.load_index_key(keyset_id).await
    }
}

/// A cipher over [`RecordingSource`], with the descriptors it sends.
pub async fn recording_cipher() -> (StackCipher<RecordingSource>, Arc<Mutex<SentDescriptors>>) {
    let source = RecordingSource::new();
    let sent = source.sent();
    let cipher = StackCipher::builder()
        .kms(source)
        .init()
        .await
        .expect("build cipher");
    (cipher, sent)
}

/// The deterministic source `stack-kms` ships behind `test-support`: the one
/// definition the record fixture, this suite and the Go guest's
/// `deterministic-kms` test build all read, so they cannot drift apart.
pub use stack_kms::DeterministicSource;

/// A cipher over [`DeterministicSource`] with `seed`. With the crate's
/// `test-support` feature, the JSON index's permutations (a document's
/// stored order, its member ordinals, the order a query's selectors are
/// sent in) are drawn from a
/// generator started at the same seed, so they repeat between runs too;
/// without it they are random per document, as in production.
pub async fn deterministic_cipher(seed: [u8; 32]) -> StackCipher<DeterministicSource> {
    let builder = StackCipher::builder().kms(DeterministicSource::new(seed));
    #[cfg(feature = "test-support")]
    let builder = builder.json_seed(seed);
    builder.init().await.expect("build cipher")
}

/// A passthrough payload: the frame of `value`, in the clear.
pub fn passthrough<P: stack_encrypt::Encrypt>(value: P) -> stack_encrypt::PassthroughFrame {
    use vitaminc_protected::Controlled;
    stack_encrypt::PassthroughFrame(
        recipher_aead::to_frame(value)
            .expect("a passthrough value frames")
            .risky_unwrap(),
    )
}

/// The `u32` a passthrough payload carries.
pub fn passthrough_u32(payload: &stack_encrypt::PassthroughFrame) -> u32 {
    use recipher_aead::plaintext::Sink;
    use recipher_aead::Decrypt;
    let frame = payload.parse().expect("one frame");
    recipher_aead::Encrypt::visit(frame, u32::sink().checked()).expect("a u32")
}

/// Values as a binding sends them: Rust values written as frames, and an
/// object of them in the order a test writes it.
#[cfg(feature = "dynamic")]
pub mod frames {
    use recipher_aead::plaintext::{visit_map, AnySink};
    use stack_encrypt::dynamic::frame::OwnedFrame;
    use stack_encrypt::{Encrypt, EncryptNull};
    use vitaminc_protected::Controlled;

    /// A Rust value as its frame.
    pub fn frame<T: Encrypt>(value: T) -> OwnedFrame {
        OwnedFrame::of(value).expect("a value in the model")
    }

    /// The frame in `bytes`, kept as they are, in an owned frame of its own.
    pub fn owned(bytes: &[u8]) -> OwnedFrame {
        let mut buffer = vitaminc_protected::Buffer::new();
        buffer.extend_from_slice(bytes);
        OwnedFrame::from_buffer(buffer).expect("one frame")
    }

    /// An object of `entries`, in order.
    pub fn object<K: AsRef<str>>(entries: Vec<(K, OwnedFrame)>) -> OwnedFrame {
        frame(Object(entries))
    }

    /// A value as a passthrough node's payload: its frame, in the clear.
    pub fn payload<T: Encrypt>(value: T) -> Vec<u8> {
        frame(value).into_buffer().risky_unwrap()
    }

    struct Object<K>(Vec<(K, OwnedFrame)>);

    impl<K: AsRef<str>> Encrypt for Object<K> {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let len = Some(self.0.len());
            visit_map(
                sink,
                len,
                self.0.iter().map(|(key, value)| (key.as_ref(), value)),
            )
        }
    }

    impl<K: AsRef<str>> EncryptNull for Object<K> {}
}

/// Canonical hex helpers for shared conformance artifacts.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(text: &str) -> Vec<u8> {
    assert!(
        text.is_ascii() && text.len().is_multiple_of(2),
        "invalid hex"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
        .collect()
}
#[cfg(feature = "dynamic")]
pub mod conformance;
pub mod leaves;
