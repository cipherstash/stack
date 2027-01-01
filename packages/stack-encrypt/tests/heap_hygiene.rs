//! No heap block the dynamic paths and the JSON index free still holds
//! plaintext, or (for the JSON index) the data key a document is sealed
//! under.
//!
//! The JSON index's tests ([`json_index`]) cover sealing under either root
//! option, opening a document whole, a subtree read, an extraction and the
//! containment and equality needles. A needle is derived as a binding
//! derives it, through a data plan: the needle's text and the path of an
//! equality are the input's, and both carry the marker. The engine parses
//! them into a document and a path of its own and wipes each, so the path
//! is held to the rule as the needle is.
//!
//! This binary installs its own global allocator: a spy that, while a test
//! watches its own thread, scans every block freed on that thread for a
//! marker the test's plaintext carries. A block freed with the marker still
//! in it is plaintext a later allocation can read back, and fails the test.
//! A number cannot have the marker in it. So the spy also looks for the
//! bytes of one number ([`NUMBER`]). A document under test can have that
//! number.
//! It is the guard for heap residue: the Go SDK's residency test reads the
//! guest's linear memory after the fact, where allocator metadata and reuse
//! have already overwritten most freed chunks, so it cannot see one.
//!
//! The stack is not watched, and is kept out of the picture: a future the
//! operation boxes (`Pending`'s `IntoFuture`) is built on the stack and
//! copied into its box with every byte it does not initialise, so a watch
//! first zeroes the stack below it ([`scrub_stack`]); otherwise residue from
//! earlier work (a hash's block buffer after a PRF over a marked key name)
//! would reach a heap block and be blamed on the operation that boxed it.
//! For the same reason the spy never copies what it looks for onto the
//! stack: it runs on every free, from inside the watched operation, and a
//! copy left in its dead frame would be picked up the same way by a future
//! built later at that depth (see [`holds_key`]).
//!
//! A free is what the spy sees, so a block that is never freed (a
//! `mem::forget`, a `Box::leak`) passes [`watched`]. [`watched_for_leaks`]
//! closes that for the tests that use it: it also records every block
//! allocated during the watch, and fails if one still live when the watch
//! ends holds the marker. It is opt-in because a watch that returns
//! plaintext to its caller keeps that plaintext live on purpose.
//!
//! Unix only: the spy scans a freed block with libc's `memmem`, not as a
//! Rust slice (see [`holds_mark`]).
#![cfg(all(feature = "dynamic", unix))]

mod common;

use stack_encrypt::AsProtectedRef as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::frames::{frame, object};
use recipher_aead::plaintext::{Physical, Raw};
use recipher_aead::Frame;
use stack_encrypt::dynamic::{frame::OwnedFrame, query_term, record, verify, NoTargets, Op};
use stack_encrypt::eql_simulator;
use stack_encrypt::nonempty;

/// What every plaintext under test carries.
const MARK: &[u8] = b"zq-heap-marker-7f3a9c";

/// The bytes of [`NUMBER`] in memory. A JSON value stores a number as these
/// eight bytes, so a freed block that held the number has them in it. The
/// spy looks for them as it looks for [`MARK`].
const NUMBER_MARK: &[u8; 8] = b"zq-n7f3a";

/// The number in a document under test. A number cannot have text such as
/// [`MARK`] in it.
const NUMBER: u64 = u64::from_ne_bytes(*NUMBER_MARK);

/// A marker short enough for one n-gram to contain it whole. [`MARK`] is
/// longer than the greatest n-gram. The spy looks for this marker as it
/// looks for [`MARK`].
const TOKEN_MARK: &str = "zq-tok-7f3a";

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

/// Held for the whole of a watch: the test harness runs tests on several
/// threads, and the findings below are one set.
static GATE: Mutex<()> = Mutex::new(());

/// The marked frees seen, as backtraces.
static FOUND: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The data key the JSON tests' key source last handed out, which a freed
/// block must not hold either (see [`json_index`]). Set outside any
/// allocation: a fixed array behind a lock.
static KEY: Mutex<Option<[u8; 32]>> = Mutex::new(None);

/// How many blocks [`watched_for_leaks`] can track at once. A watch that
/// outgrows it fails rather than passing on a partial record.
const LIVE_SLOTS: usize = 16 * 1024;

/// The blocks allocated on the watched thread during a
/// [`watched_for_leaks`] watch and not yet freed, as `(address, size)`. A
/// fixed array behind a lock: recording one must not allocate.
struct Live {
    blocks: [(usize, usize); LIVE_SLOTS],
    len: usize,
    overflowed: bool,
}

static LIVE: Mutex<Live> = Mutex::new(Live {
    blocks: [(0, 0); LIVE_SLOTS],
    len: 0,
    overflowed: false,
});

/// Whether [`LIVE`] is recording. Read on every allocation and free, on
/// every thread, so a block the watched thread allocated is forgotten
/// wherever it is freed.
static TRACKING: AtomicBool = AtomicBool::new(false);

/// The size of block [`allocations_of`] counts, or 0 when nothing is
/// counted; and how many blocks of that size the watched thread allocated.
static COUNT_SIZE: AtomicUsize = AtomicUsize::new(0);
static COUNTED: AtomicUsize = AtomicUsize::new(0);

/// Whether the `len` bytes at `ptr` hold [`MARK`]. A freed block can hold
/// bytes Rust never initialised (a `Vec`'s spare capacity, a struct's
/// padding), and reading those through a `&[u8]` is undefined behaviour, so
/// the scan is libc's `memmem`, which reads the block as plain memory.
///
/// # Safety
///
/// `ptr` must point to `len` allocated bytes.
unsafe fn holds_mark(ptr: *const u8, len: usize) -> bool {
    extern "C" {
        fn memmem(
            haystack: *const c_void,
            haystack_len: usize,
            needle: *const c_void,
            needle_len: usize,
        ) -> *mut c_void;
    }
    !memmem(ptr.cast(), len, MARK.as_ptr().cast(), MARK.len()).is_null()
}

/// Whether the `len` bytes at `ptr` hold the data key in [`KEY`], read as
/// [`holds_mark`] reads.
///
/// The key is searched for where [`KEY`] holds it, under the lock, and never
/// copied out. This runs on every free during a watch, at whatever depth
/// the operation freed from; a copy in this frame would stay on the dead
/// stack, and a future the operation builds there next (a `JoinAll` whose
/// unused variant space the build leaves as it found it) would carry the
/// key into its box, which the spy would then report as the operation's.
///
/// # Safety
///
/// `ptr` must point to `len` allocated bytes.
unsafe fn holds_key(ptr: *const u8, len: usize) -> bool {
    BUSY.with(|busy| busy.set(true));
    let found = KEY
        .lock()
        .is_ok_and(|key| key.as_ref().is_some_and(|key| find(ptr, len, key)));
    BUSY.with(|busy| busy.set(false));
    found
}

/// [`holds_mark`] for any `needle`.
///
/// # Safety
///
/// `ptr` must point to `len` allocated bytes.
unsafe fn find(ptr: *const u8, len: usize, needle: &[u8]) -> bool {
    extern "C" {
        fn memmem(
            haystack: *const c_void,
            haystack_len: usize,
            needle: *const c_void,
            needle_len: usize,
        ) -> *mut c_void;
    }
    !memmem(ptr.cast(), len, needle.as_ptr().cast(), needle.len()).is_null()
}

struct Spy;

unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so a block holds only what was written into it during its
        // own lifetime: the system allocator hands memory out as its last
        // owner left it, and a block that is only partly written (a boxed
        // future's state, a `Vec`'s spare capacity) would otherwise show
        // what an earlier free left there and be blamed for it.
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null()
            && layout.size() == COUNT_SIZE.load(Ordering::SeqCst)
            && WATCHING.with(Cell::get)
            && !BUSY.with(Cell::get)
        {
            COUNTED.fetch_add(1, Ordering::SeqCst);
        }
        if !ptr.is_null()
            && TRACKING.load(Ordering::SeqCst)
            && WATCHING.with(Cell::get)
            && !BUSY.with(Cell::get)
        {
            if let Ok(mut live) = LIVE.lock() {
                if live.len < LIVE_SLOTS {
                    let at = live.len;
                    live.blocks[at] = (ptr as usize, layout.size());
                    live.len += 1;
                } else {
                    live.overflowed = true;
                }
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let watching = WATCHING.with(Cell::get) && !BUSY.with(Cell::get);
        if watching {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes until
            // the `System.dealloc` below.
            if holds_mark(ptr, layout.size())
                || holds_key(ptr, layout.size())
                || find(ptr, layout.size(), NUMBER_MARK)
                || find(ptr, layout.size(), TOKEN_MARK.as_bytes())
            {
                BUSY.with(|busy| busy.set(true));
                let trace = std::backtrace::Backtrace::force_capture().to_string();
                FOUND
                    .lock()
                    .unwrap()
                    .push(format!("{} bytes freed unwiped:\n{trace}", layout.size()));
                BUSY.with(|busy| busy.set(false));
            }
        }
        if TRACKING.load(Ordering::SeqCst) {
            if let Ok(mut live) = LIVE.lock() {
                let len = live.len;
                if let Some(at) = live.blocks[..len].iter().position(|b| b.0 == ptr as usize) {
                    live.blocks[at] = live.blocks[len - 1];
                    live.len -= 1;
                }
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static SPY: Spy = Spy;

/// Zero the stack below the caller's frame, so that a future `f` boxes
/// copies zeros rather than what earlier work left there (see the module
/// docs). Deep enough to cover every frame an operation and its runtime
/// nest beneath [`watched`].
#[inline(never)]
fn scrub_stack() {
    let mut pad = [0u8; 256 * 1024];
    for byte in pad.iter_mut() {
        // SAFETY: a volatile write to a live local, so the zeroing is not
        // elided as a dead store.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::hint::black_box(&pad);
}

/// Run `f` with this thread watched, and fail if any block it freed held
/// the marker.
fn watched<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let _gate = gate();
    watched_in_gate(what, f)
}

/// Take [`GATE`], which serializes every watch: the thread-local flags
/// keep other threads' allocations out of a watch, but [`FOUND`],
/// [`LIVE`] and [`TRACKING`] are shared, and a test running
/// alongside on another thread (plain `cargo test`) would otherwise reset
/// or switch them off mid-watch. A test that panicked holding it (a
/// `should_panic` control) poisons it; the state it guards is reset on
/// entry, so the poison is ignored.
fn gate() -> std::sync::MutexGuard<'static, ()> {
    GATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// [`watched`], for a caller already holding [`GATE`].
fn watched_in_gate<T>(what: &str, f: impl FnOnce() -> T) -> T {
    FOUND.lock().unwrap().clear();
    scrub_stack();
    WATCHING.with(|on| on.set(true));
    let out = f();
    WATCHING.with(|on| on.set(false));
    let found = std::mem::take(&mut *FOUND.lock().unwrap());
    assert!(
        found.is_empty(),
        "{what}: {} heap blocks were freed with plaintext in them:\n{}",
        found.len(),
        found.join("\n---\n")
    );
    out
}

/// [`watched`], and also fail if a block allocated during the watch is
/// still live when it ends and holds the marker: plaintext leaked rather
/// than freed, which the free-time scan cannot see. `f` returns nothing,
/// so nothing it built is meant to outlive it.
fn watched_for_leaks(what: &str, f: impl FnOnce()) {
    // Held from the reset of `LIVE` to the last read of it, so no other
    // watch can clear this one's records or turn `TRACKING` off under it.
    let _gate = gate();
    {
        let mut live = LIVE.lock().unwrap();
        live.len = 0;
        live.overflowed = false;
    }
    TRACKING.store(true, Ordering::SeqCst);
    // Stop recording whether `watched` returns or panics.
    struct Stop;
    impl Drop for Stop {
        fn drop(&mut self) {
            TRACKING.store(false, Ordering::SeqCst);
        }
    }
    let stop = Stop;
    watched_in_gate(what, f);
    drop(stop);
    // Read under the lock and released before asserting, so a failing
    // assertion (the negative control's, by design) does not poison
    // `LIVE` for the watches that follow in the same process.
    let (overflowed, leaked) = {
        let live = LIVE.lock().unwrap();
        let leaked: Vec<usize> = live.blocks[..live.len]
            .iter()
            // SAFETY: every recorded block is still allocated: a free
            // removes its record while `TRACKING` is on, and it was on
            // until `stop`.
            .filter(|(ptr, size)| unsafe { holds_mark(*ptr as *const u8, *size) })
            .map(|(_, size)| *size)
            .collect();
        (live.overflowed, leaked)
    };
    assert!(
        !overflowed,
        "{what}: more than {LIVE_SLOTS} blocks were live at once; raise LIVE_SLOTS"
    );
    assert!(
        leaked.is_empty(),
        "{what}: {} heap blocks allocated during the watch are still live with plaintext in them (sizes {leaked:?})",
        leaked.len()
    );
}

/// [`watched`], and count the blocks of exactly `size` bytes the watched
/// thread allocated meanwhile.
///
/// A copy of a string allocates a block of the string's length. So with a
/// string of a length nothing else allocates, two runs of one operation, one
/// that copies the string and one that does not, differ by one block.
fn allocations_of(size: usize, what: &str, f: impl FnOnce()) -> usize {
    assert_ne!(size, 0, "a block size to count");
    let _gate = gate();
    COUNTED.store(0, Ordering::SeqCst);
    COUNT_SIZE.store(size, Ordering::SeqCst);
    watched_in_gate(what, f);
    COUNT_SIZE.store(0, Ordering::SeqCst);
    COUNTED.load(Ordering::SeqCst)
}

fn marked(tail: &str) -> String {
    format!("{}-{tail}", std::str::from_utf8(MARK).unwrap())
}

fn null() -> OwnedFrame {
    frame(Raw(None, Physical::Null))
}

fn spec<'a>(field: &'a str, outputs: &[&str], ty: Option<&str>) -> (&'a str, OwnedFrame) {
    let mut entries = vec![
        ("context", frame(vec!["users", field])),
        ("outputs", frame(outputs.to_vec())),
    ];
    if let Some(ty) = ty {
        entries.push(("type", frame(ty)));
    }
    (field, object(entries))
}

fn plan() -> record::Plan {
    record::Plan::from_frame(
        object(vec![
            spec("email", &["c", "eq", "match", "ore"], Some("string")),
            spec("doc", &["c"], None),
            spec("id", &["passthrough"], None),
        ])
        .into_buffer()
        .as_protected_ref(),
    )
    .unwrap()
}

/// A row with a marked scalar field, a marked nested object field, and a
/// passthrough, as its frame. The strings it is built from are dropped
/// before anything is watched: they are the test's input, not the engine's.
///
/// The nested object ends with a value of several KiB after its marked
/// children, so the buffer its frame is joined into grows while it already
/// holds plaintext.
fn row() -> OwnedFrame {
    object(vec![
        ("email", frame(marked("email"))),
        (
            "doc",
            object(vec![
                ("k", frame(marked("doc"))),
                ("n", frame(vec![frame(marked("nested")), null()])),
                ("big", frame("x".repeat(8 * 1024))),
            ]),
        ),
        ("id", frame(7u64)),
    ])
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn a_record_encrypted_from_a_value_frame_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    let source = row();
    watched("record::encrypt (OwnedFrame)", || {
        rt.block_on(async {
            record::encrypt(&keyset, &source, &plan)
                .unwrap()
                .await
                .unwrap()
        });
        drop(source);
    });
}

#[test]
fn a_record_encrypted_from_a_raw_frame_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    let source = row();
    watched("record::encrypt (Frame)", || {
        let frame = Frame::parse(source.frame().as_bytes()).unwrap();
        rt.block_on(async {
            record::encrypt(&keyset, frame, &plan)
                .unwrap()
                .await
                .unwrap()
        });
        drop(source);
    });
}

#[test]
fn a_record_decrypted_with_a_nested_field_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    let sealed = rt.block_on(async {
        record::encrypt(&keyset, row(), &plan)
            .unwrap()
            .await
            .unwrap()
    });
    watched("record::decrypt", || {
        let opened = rt.block_on(async {
            record::decrypt(&cipher, sealed, &plan, None)
                .unwrap()
                .await
                .unwrap()
        });
        // The opened record holds the plaintext until here, in `Protected`.
        assert!(opened
            .frame()
            .as_bytes()
            .windows(MARK.len())
            .any(|window| window == MARK));
        drop(opened);
    });
}

/// A valid first row is followed by an authenticated value of the wrong type.
/// The failed batch returns no output and releases its decoded prefix cleanly.
#[test]
fn a_late_read_type_failure_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let writer = record::Plan::from_frame(
        object(vec![spec("value", &["c"], None)])
            .into_buffer()
            .as_protected_ref(),
    )
    .unwrap();
    let reader = record::Plan::from_frame(
        object(vec![spec("value", &["c"], Some("string"))])
            .into_buffer()
            .as_protected_ref(),
    )
    .unwrap();
    let source = frame(vec![
        object(vec![("value", frame(marked("first-row")))]),
        object(vec![("value", frame(true))]),
    ]);
    let sealed = rt.block_on(async { record::encrypt(&keyset, source, &writer).unwrap().await });
    let sealed = sealed.unwrap();
    watched("late authenticated read type failure", || {
        let result = rt.block_on(async {
            record::decrypt(&cipher, sealed, &reader, None)
                .unwrap()
                .await
        });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::Plan(
                stack_encrypt::plan::PlanError::FieldType { .. }
            ))
        ));
    });
}

/// The owned collection conversion: a column of owned strings is held by
/// the conversion's guard, handed to each element's declaration by
/// reference, and wiped before the pending is returned. Nothing it frees
/// may still hold a value.
#[test]
fn an_owned_column_encrypted_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::{EncryptInto, SealedValue};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let column = vec![marked("first"), marked("second"), marked("third")];
    watched("Vec<String> -> Vec<SealedValue>", || {
        let sealed: Vec<SealedValue> = rt
            .block_on(async { column.encrypt_into(&keyset).await })
            .unwrap();
        assert_eq!(sealed.len(), 3);
    });
}

/// A column whose later element fails after its key arrived, here with a
/// type the destination does not accept: the element recovered before it is
/// wiped rather than dropped as it is.
#[test]
fn a_late_type_failure_in_an_owned_column_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::DecryptFrom;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let column = rt.block_on(async {
        vec![
            keyset.encrypt(marked("first-row")).await.unwrap(),
            keyset.encrypt(true).await.unwrap(),
        ]
    });
    watched(
        "late type failure in Vec<SealedValue> -> Vec<String>",
        || {
            let result = rt.block_on(async { Vec::<String>::decrypt_from(column, &keyset).await });
            assert!(matches!(
                result,
                Err(stack_encrypt::Error::OpenedType { .. })
            ));
        },
    );
}

/// Three decrypts joined with `Pending::zip`, the last of which fails after
/// its key arrived. The plaintext the first two recovered is wiped, not
/// dropped as it is. The second opens under a context, so both `DecryptFrom`
/// calls are covered.
#[test]
fn a_late_failure_in_a_zip_of_decrypts_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::DecryptFrom;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let (first, second, third) = rt.block_on(async {
        (
            keyset.encrypt(marked("first")).await.unwrap(),
            keyset
                .encrypt_with_context(marked("second"), "users/second")
                .await
                .unwrap(),
            keyset.encrypt(true).await.unwrap(),
        )
    });
    watched("late type failure in a zip of decrypts", || {
        let result = rt.block_on(async {
            String::decrypt_from(first, &keyset)
                .zip(keyset.decrypt_with_context::<String>(second, "users/second"))
                .zip(String::decrypt_from(third, &keyset))
                .await
        });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::OpenedType { .. })
        ));
    });
}

/// Three decrypts collected with `Pending::all`, the last of which fails
/// after its key arrived. The plaintext the first two recovered is wiped,
/// not dropped as it is. The same holds when the failure is a decrypt
/// zipped after the collection.
#[test]
fn a_late_failure_in_all_of_decrypts_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::{DecryptFrom, Pending, SealedValue};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let column = || -> Vec<SealedValue> {
        rt.block_on(async {
            vec![
                keyset.encrypt(marked("first")).await.unwrap(),
                keyset.encrypt(marked("second")).await.unwrap(),
                keyset.encrypt(true).await.unwrap(),
            ]
        })
    };
    let decrypts = |rows: Vec<SealedValue>| {
        rows.into_iter()
            .map(|row| String::decrypt_from(row, &keyset))
            .collect::<Vec<_>>()
    };

    let rows = column();
    watched("late type failure in all of decrypts", || {
        let result = rt.block_on(async { Pending::all(&keyset, decrypts(rows)).await });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::OpenedType { .. })
        ));
    });

    let mut rows = column();
    let last = rows.pop().unwrap();
    watched("late type failure zipped after all of decrypts", || {
        let result = rt.block_on(async {
            Pending::all(&keyset, decrypts(rows))
                .zip(String::decrypt_from(last, &keyset))
                .await
        });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::OpenedType { .. })
        ));
    });
}

/// Three stored leaves a hand-written target opens with `Decryption::zip`,
/// the third sealed from a `bool` so that it fails after its key arrived.
/// No derive or `DecryptFrom` builds the pair: the target's own
/// description does, through `target::open`.
struct ThreeLeaves {
    first: stack_encrypt::StackCipherText,
    second: stack_encrypt::StackCipherText,
    third: stack_encrypt::StackCipherText,
}

#[derive(zeroize::Zeroize)]
struct ThreeTexts {
    first: String,
    second: String,
    third: String,
}

impl stack_encrypt::target::DecryptSource<ThreeTexts> for ThreeLeaves {
    type ContextInput =
        stack_encrypt::context::RequiredContext<stack_encrypt::context::AeadContext>;
    fn decryption<K: 'static>(
        self,
        context: Self::ContextInput,
    ) -> stack_encrypt::target::Decryption<ThreeTexts, K> {
        use stack_encrypt::target::open;
        let context = context.into_inner();
        open::<String, K>(self.first, context.clone())
            .zip(open::<String, K>(self.second, context.clone()))
            .zip(open::<String, K>(self.third, context))
            .map(|((first, second), third)| ThreeTexts {
                first,
                second,
                third,
            })
    }
}

/// A hand-written target that joins its leaves with `Decryption::zip`,
/// whose last leaf fails after its key arrived. The plaintext the first
/// two recovered is wiped, not dropped as it is.
#[test]
fn a_late_failure_in_a_hand_written_zip_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::AeadContext;
    use stack_encrypt::{DecryptFrom, EncryptInto, StackCipherText};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let context = || AeadContext::from(nonempty!("notes"));
    let leaves = rt.block_on(async {
        let first: StackCipherText = marked("first")
            .encrypt_into_with_context(&keyset, context())
            .await
            .unwrap();
        let second: StackCipherText = marked("second")
            .encrypt_into_with_context(&keyset, context())
            .await
            .unwrap();
        let third: StackCipherText = true
            .encrypt_into_with_context(&keyset, context())
            .await
            .unwrap();
        ThreeLeaves {
            first,
            second,
            third,
        }
    });
    watched("late type failure in a hand-written zip", || {
        let result = rt.block_on(async {
            ThreeTexts::decrypt_from_with_context(leaves, &keyset, context()).await
        });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::OpenedType { .. })
        ));
    });
}

/// A column a hand-written target opens with `Decryption::all`, one scalar
/// ciphertext per row.
struct Column(Vec<stack_encrypt::SealedValue>);

impl stack_encrypt::target::DecryptSource<Vec<String>> for Column {
    type ContextInput =
        stack_encrypt::context::OptionalContext<stack_encrypt::context::ScalarContext>;
    fn decryption<K: 'static>(
        self,
        context: Self::ContextInput,
    ) -> stack_encrypt::target::Decryption<Vec<String>, K> {
        use stack_encrypt::context::AllowsNoContext;
        use stack_encrypt::target::{DecryptSource, Decryption};
        let _ = context;
        Decryption::all(self.0.into_iter().map(|row| {
            <stack_encrypt::SealedValue as DecryptSource<String>>::decryption(
                row,
                AllowsNoContext::omitted(),
            )
        }))
    }
}

/// A hand-written target that collects its rows with `Decryption::all`,
/// whose last row fails after its key arrived. The plaintext the first two
/// rows recovered is wiped, not dropped as it is.
#[test]
fn a_late_failure_in_a_hand_written_all_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::DecryptFrom;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let column = rt.block_on(async {
        Column(vec![
            keyset.encrypt(marked("first")).await.unwrap(),
            keyset.encrypt(marked("second")).await.unwrap(),
            keyset.encrypt(true).await.unwrap(),
        ])
    });
    watched("late type failure in a hand-written all", || {
        let result = rt.block_on(async { Vec::<String>::decrypt_from(column, &keyset).await });
        assert!(matches!(
            result,
            Err(stack_encrypt::Error::OpenedType { .. })
        ));
    });
}

#[test]
fn a_query_term_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    // The order operators answer over integers alone, which carry no
    // marker; equality and match read text.
    for operator in [Op::Eq, Op::Matches] {
        let query = frame(marked("query"));
        watched(&format!("query_term ({operator:?})"), || {
            rt.block_on(async {
                query_term(&keyset, &plan, "email", operator, &query, &NoTargets)
                    .unwrap()
                    .await
                    .unwrap()
            });
            drop(query);
        });
    }
}

/// A record with one field that answers equality, for the marker query
/// below: `EncryptedAccount::EMAIL`, under `users/email`.
#[derive(Clone, zeroize::Zeroize)]
struct Account {
    email: String,
}

#[derive(stack_encrypt::target::EncryptTarget)]
#[stash(struct = Account, scope = "users")]
struct EncryptedAccount {
    email: stack_encrypt::Encrypted<stack_encrypt::index::EqualityTerm>,
}

/// A query from a field's marker copies the value it is handed by
/// reference and owns the copy. The equality index prepares the query
/// before any key is requested, by normalizing a copy of its own, and then
/// derives the term from the marker's. Each copy is wiped, so nothing of
/// the query reaches freed memory. A `matches` query from a marker is not
/// watched here: `matching` views the copy the marker hands it and drops
/// it unwiped, which is a known gap in the engine.
#[test]
fn a_typed_query_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::EncryptInto;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    // A stored record, sealed before the watch, to hold the query to.
    let account = Account {
        email: marked("query"),
    };
    let stored: EncryptedAccount = rt
        .block_on(async { account.encrypt_into(&keyset).await })
        .unwrap();
    // The caller's own value stays alive across the watch: the marker works
    // on its copy, and what the test owns is the test's residue, not the
    // engine's.
    let query = marked("query");
    let term = watched("marker query (Eq)", || {
        rt.block_on(async {
            EncryptedAccount::EMAIL
                .eq(&query)
                .encrypt(&keyset)
                .await
                .unwrap()
        })
    });
    drop(query);
    assert_eq!(
        term, stored.email.terms,
        "the watched query derived the term the field stores"
    );
}

/// A declaration with the equality index walks a value once, into the sink
/// of its ciphertext and the sink of its term. A value given by value is
/// the declaration's to wipe. The term's sink keeps the normalized scalar
/// in a wrapper that wipes it, until the term is derived. A query copies a
/// value given by reference, prepares the copy before any key is
/// requested, and wipes it. Decrypt reads the ciphertext and not the
/// term.
#[test]
fn a_declaration_with_an_index_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
    };
    use stack_encrypt::{op, segment};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let email = ciphertext()
        .index(equality())
        .path(segment!("users"))
        .path(segment!("email"));

    let value = marked("indexed");
    let stored = watched("declaration with an index (encrypt)", || {
        rt.block_on(async { email.encrypt(value, &keyset).await.unwrap() })
    });

    // The caller's own value stays alive across the watch: the query works
    // on its copy.
    let query = marked("indexed");
    let _ = watched("declaration with an index (query)", || {
        rt.block_on(async {
            email
                .query::<op::Eq>()
                .encrypt(query.as_str(), &keyset)
                .await
                .unwrap()
        })
    });
    drop(query);

    let opened: String = watched("declaration with an index (decrypt)", || {
        rt.block_on(async { email.decrypt(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        marked("indexed"),
        "the watched declaration should open the value that it sealed"
    );
}

/// The typed route moves the staged plaintext of a declaration into the
/// seal, as the tree route does. It opens the plaintext into the same
/// marked `Pending`. So its typed output and the value that it opens leave
/// no plaintext on the heap either.
#[test]
fn a_typed_declaration_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::{label, TenantId};
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
    use stack_encrypt::segment;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let email = ciphertext()
        .of::<String>()
        .path(label(segment!("users")))
        .partition(label(TenantId(42u64)));

    let value = marked("typed");
    let stored = watched("typed declaration (encrypt)", || {
        rt.block_on(async { email.encrypt(value, &keyset).typed().await.unwrap() })
    });

    let opened: String = watched("typed declaration (decrypt)", || {
        rt.block_on(async { email.decrypt_typed(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        marked("typed"),
        "the watched declaration should open the value that it sealed"
    );
}

/// A stored struct of the heap tests: an email with an equality term and a
/// tenant that the caller gives.
mod stored_email {
    use stack_encrypt::context::TenantId;
    use stack_encrypt::index::EqualityTerm;
    use stack_encrypt::output::stored::TranscodeError;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::SealedValue;

    #[derive(EncryptTarget)]
    #[stash(plaintext = String, error = TranscodeError)]
    #[stash(path = "emails", partition(label, TenantId<u64>))]
    pub struct Email {
        #[stash(default = Self::VERSION)]
        pub version: u8,
        sealed: SealedValue,
        tenant: TenantId<u64>,
        hm: EqualityTerm,
    }

    impl Email {
        /// The version of each stored email.
        pub const VERSION: u8 = 1;
    }
}

/// The stored calls run the typed route under the derived declaration, and
/// build the struct from its output. So the stored struct, and the value
/// that it opens to, leave no plaintext on the heap.
#[test]
fn a_stored_struct_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::TenantId;
    use stored_email::Email;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();

    let value = marked("stored struct");
    let stored: Email = watched("stored struct (encrypt)", || {
        rt.block_on(async {
            keyset
                .encrypt_stored(value)
                .with_partition(TenantId(42u64))
                .await
                .unwrap()
        })
    });
    assert_eq!(
        stored.version,
        Email::VERSION,
        "the email should have the version"
    );

    let opened: String = watched("stored struct (decrypt)", || {
        rt.block_on(async {
            cipher
                .decrypt_stored(stored)
                .expect(TenantId(42u64))
                .await
                .unwrap()
        })
    });
    assert_eq!(
        opened,
        marked("stored struct"),
        "the watched call should open the value that it sealed"
    );
}

/// A stored encrypt call walks the plaintext into its declaration when it
/// is made, as a typed call does. So a call that is dropped before it is
/// awaited leaves no plaintext on the heap: none freed unwiped, and none
/// left live.
#[test]
fn a_stored_call_dropped_before_it_is_awaited_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::TenantId;
    use stored_email::Email;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();

    let value = marked("stored call dropped");
    watched_for_leaks("stored call dropped before it is awaited", || {
        let call = keyset
            .encrypt_stored::<Email, String>(value)
            .with_partition(TenantId(42u64));
        drop(call);
    });
}

/// A batch of stored structs runs the typed route of `sequence().each(..)`.
/// So the stored structs, and the values that they open to, leave no
/// plaintext on the heap.
#[test]
fn a_batch_of_stored_structs_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::TenantId;
    use stored_email::Email;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();

    let values = vec![marked("stored batch one"), marked("stored batch two")];
    let stored: Vec<Email> = watched("stored batch (encrypt)", || {
        rt.block_on(async {
            keyset
                .encrypt_stored(values)
                .with_partition(TenantId(42u64))
                .await
                .unwrap()
        })
    });

    let opened: Vec<String> = watched("stored batch (decrypt)", || {
        rt.block_on(async {
            cipher
                .decrypt_stored(stored)
                .expect(TenantId(42u64))
                .await
                .unwrap()
        })
    });
    assert_eq!(
        opened,
        [marked("stored batch one"), marked("stored batch two")],
        "the watched batch should open the values that it sealed"
    );
}

/// The typed route with an index derives the term from the same staged
/// plaintext as the tree route, and moves the rest into the seal. So the
/// typed output, its term, and the value that it opens leave no plaintext
/// on the heap.
#[test]
fn a_typed_declaration_with_an_index_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
    };
    use stack_encrypt::segment;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let email = ciphertext()
        .of::<String>()
        .index(equality())
        .path(segment!("email"));

    let value = marked("typed index");
    let stored = watched("typed declaration with an index (encrypt)", || {
        rt.block_on(async { email.encrypt(value, &keyset).typed().await.unwrap() })
    });

    let opened: String = watched("typed declaration with an index (decrypt)", || {
        rt.block_on(async { email.decrypt_typed(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        marked("typed index"),
        "the watched declaration with an index should open the value that it sealed"
    );
}

/// The typed route through a sequence of records moves the staged
/// plaintext of each field of each row into its seal. It opens every row
/// into the same marked `Pending`. So the typed output of many rows, and
/// the rows that it opens, leave no plaintext on the heap.
#[test]
fn a_typed_sequence_of_records_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::{given, label, TenantId};
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        ciphertext, record, sequence, Declaration as _, EncryptionDeclaration as _,
        RecordDeclaration as _,
    };
    use stack_encrypt::segment;

    #[derive(
        Debug, PartialEq, stack_encrypt::Encrypt, stack_encrypt::Decrypt, zeroize::Zeroize,
    )]
    struct User {
        email: String,
        tags: Vec<String>,
    }
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let users = sequence().each(
        record()
            .path(label(segment!("users")))
            .partition(label(given::<TenantId<u64>>()))
            .field(
                "email",
                ciphertext().of::<String>().path(label(segment!("email"))),
            )
            .field(
                "tags",
                sequence().each(ciphertext().of::<String>().path(label(segment!("tags")))),
            ),
    );
    let user = |n: u32| User {
        email: marked(&format!("typed row {n}")),
        tags: vec![marked(&format!("typed tag {n}"))],
    };

    let rows = vec![user(0), user(1)];
    let stored = watched("typed sequence of records (encrypt)", || {
        rt.block_on(async {
            users
                .encrypt(rows, &keyset)
                .typed()
                .with_partition(TenantId(42))
                .await
                .unwrap()
        })
    });

    let opened: Vec<User> = watched("typed sequence of records (decrypt)", || {
        rt.block_on(async {
            users
                .decrypt_typed(stored, &cipher)
                .expect(TenantId(42u64))
                .await
                .unwrap()
        })
    });
    assert_eq!(
        opened,
        [user(0), user(1)],
        "the watched declaration should open the rows that it sealed"
    );
}

/// A dynamic declaration seals each element of a sequence on the typed
/// route, as a static declaration does. The dynamic declaration opens
/// its own output. Neither step leaves plaintext on the heap.
#[test]
fn the_typed_route_of_data_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::{label, TenantId};
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::dynamic::DynamicDeclaration;
    use stack_encrypt::encrypt::{
        ciphertext, sequence, Declaration as _, EncryptionDeclaration as _,
    };
    use stack_encrypt::segment;

    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let emails = sequence().each(
        DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64))),
        )
        .unwrap(),
    );

    let values = vec![marked("data row 0"), marked("data row 1")];
    let stored = watched("a sequence of data (encrypt)", || {
        rt.block_on(async {
            emails
                .clone()
                .encrypt(values, &keyset)
                .typed()
                .await
                .unwrap()
        })
    });
    let opened: Vec<String> = watched("a sequence of data (decrypt)", || {
        rt.block_on(async { emails.decrypt_typed(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        [marked("data row 0"), marked("data row 1")],
        "the watched data should open the values that it sealed"
    );
}

/// A declaration with an order index walks a value once, into the sink of
/// its ciphertext and the sink of each term. The order sink keeps the order
/// encoding of the text in a wrapper that wipes it, until the term is
/// derived. A query copies a value given by reference, or each bound of a
/// range, prepares the copy before any key is requested, and wipes it.
#[test]
fn a_declaration_with_an_order_index_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        ciphertext, equality, ope, ore, ore_block, Declaration as _, EncryptionDeclaration as _,
    };
    use stack_encrypt::{op, segment};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let with_ore = ciphertext()
        .index(equality())
        .index(ore::<String>())
        .path(segment!("users"))
        .path(segment!("surname"));
    let with_ope = ciphertext()
        .index(ope::<String>())
        .path(segment!("users"))
        .path(segment!("surname"));
    let with_block = ciphertext()
        .index(ore_block::<String>())
        .path(segment!("users"))
        .path(segment!("surname"));

    let value = marked("ordered");
    let stored = watched("declaration with an ORE index (encrypt)", || {
        rt.block_on(async { with_ore.encrypt(value, &keyset).await.unwrap() })
    });
    let value = marked("ordered");
    let _ = watched("declaration with an OPE index (encrypt)", || {
        rt.block_on(async { with_ope.encrypt(value, &keyset).await.unwrap() })
    });
    let value = marked("ordered");
    let _ = watched("declaration with a block ORE index (encrypt)", || {
        rt.block_on(async { with_block.encrypt(value, &keyset).await.unwrap() })
    });

    // The caller's own values stay alive across the watch: the query works
    // on its copies.
    let query = marked("ordered");
    let _ = watched("declaration with an ORE index (query)", || {
        rt.block_on(async {
            with_ore
                .query::<op::Lt>()
                .encrypt(query.as_str(), &keyset)
                .await
                .unwrap()
        })
    });
    let low = marked("ordered");
    let high = marked("ordered later");
    let _ = watched(
        "declaration with a block ORE index (query of a range)",
        || {
            rt.block_on(async {
                with_block
                    .query::<op::Between>()
                    .encrypt((low.as_str(), high.as_str()), &keyset)
                    .await
                    .unwrap()
            })
        },
    );
    drop((query, low, high));

    let opened: String = watched("declaration with an ORE index (decrypt)", || {
        rt.block_on(async { with_ore.decrypt(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        marked("ordered"),
        "the watched declaration should open the value that it sealed"
    );
}

/// A declaration with the match index seals text and derives its match
/// terms. The sink tokenizes the text before any key is requested. A
/// wrapper wipes the tokens once the terms are derived from them.
///
/// A query copies text given by reference, tokenizes it, and wipes the
/// copy. `with_result_verifier` copies the tokens into the
/// `MatchVerifier`. The `MatchVerifier` wipes them when it is dropped.
#[test]
fn a_declaration_with_the_match_index_leaves_no_plaintext_on_the_heap() {
    match_index_leaves_no_plaintext_on_the_heap("the match index", downcased());
}

/// The match index of [`long_tokens`]. The default index tokenizes text
/// into 3-grams.
/// A 3-gram is too short to contain [`TOKEN_MARK`], so the watch does not
/// see an unwiped token of that index. The first token of [`long_tokens`]
/// contains `TOKEN_MARK` whole. So the watch sees a token buffer that is
/// freed unwiped.
#[test]
fn a_declaration_with_a_match_index_of_long_tokens_leaves_no_plaintext_on_the_heap() {
    match_index_leaves_no_plaintext_on_the_heap("a match index of long tokens", long_tokens());
}

/// A match index whose tokens are long enough to contain [`TOKEN_MARK`]
/// whole: 12-grams, and the short words beside them, after the case is
/// folded.
///
/// The text [`match_text`] starts with `TOKEN_MARK`, which has 11
/// characters. So its first 12-gram contains `TOKEN_MARK`. Its first word
/// is `TOKEN_MARK`. The word is shorter than one gram, so it is a short
/// word. `TOKEN_MARK` has no separator, so no tokenizer splits it.
/// `TOKEN_MARK` is in lower case, so folding the case does not change it.
fn long_tokens() -> stack_encrypt::index::MatchIndex<
    stack_encrypt::index::WithTokenizer,
    stack_encrypt::index::WithFilter,
> {
    use stack_encrypt::encrypt::short_words;
    downcased()
        .with_tokenizer(stack_encrypt::index::Tokenizer::Ngram { length: 12 })
        .with_filter(short_words())
}

/// The text that the cases of the match index encrypt and query: both
/// markers, then words.
fn match_text() -> String {
    format!("{TOKEN_MARK} {}", marked("match these words"))
}

/// The match index that folds the case before it tokenizes. The cases of
/// the match index use it, so the watch covers the code that folds the
/// case.
fn downcased() -> stack_encrypt::index::MatchIndex<
    stack_encrypt::index::DefaultTokenizer,
    stack_encrypt::index::WithFilter,
> {
    use stack_encrypt::encrypt::{downcase, matching};
    matching().with_filter(downcase())
}

/// Watch each call of a declaration with the match index `index`. The
/// calls encrypt a value and a record, make a query with and without its
/// tokens, and decrypt the value.
fn match_index_leaves_no_plaintext_on_the_heap<TOKENIZER, FILTER, BLOOM, EXPECTED>(
    what: &str,
    index: stack_encrypt::index::MatchIndex<TOKENIZER, FILTER, BLOOM, EXPECTED>,
) {
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        ciphertext, equality, record, Declaration as _, EncryptionDeclaration as _,
        RecordDeclaration as _,
    };
    use stack_encrypt::{op, segment};

    #[derive(stack_encrypt::Encrypt)]
    struct User {
        bio: String,
    }
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let bio = ciphertext()
        .index(equality())
        .index(index.clone())
        .path(segment!("users"))
        .path(segment!("bio"));
    let users = record()
        .path(segment!("users"))
        .field("bio", ciphertext().index(index).path(segment!("bio")));

    // The index is `Clone` and not `Copy`. So each call but the last takes
    // a clone of the declaration, made before the watch.
    let value = match_text();
    let declaration = bio.clone();
    let stored = watched(&format!("declaration with {what} (encrypt)"), || {
        rt.block_on(async { declaration.encrypt(value, &keyset).await.unwrap() })
    });
    let user = User { bio: match_text() };
    let _ = watched(&format!("record with {what} (encrypt)"), || {
        rt.block_on(async { users.encrypt(user, &keyset).await.unwrap() })
    });

    // The caller's own text stays alive across the watch: the query works
    // on its copy.
    let query = match_text();
    let declaration = bio.clone();
    let _ = watched(&format!("declaration with {what} (query)"), || {
        rt.block_on(async {
            declaration
                .query::<op::Matches>()
                .encrypt(query.as_str(), &keyset)
                .await
                .unwrap()
        })
    });
    let declaration = bio.clone();
    watched(
        &format!("declaration with {what} (query to verify)"),
        || {
            let (_, verifier) = rt
                .block_on(async {
                    declaration
                        .query::<op::Matches>()
                        .encrypt(query.as_str(), &keyset)
                        .with_result_verifier()
                        .await
                })
                .unwrap();
            drop(verifier);
        },
    );
    drop(query);

    let opened: String = watched(&format!("declaration with {what} (decrypt)"), || {
        rt.block_on(async { bio.decrypt(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened,
        match_text(),
        "the watched declaration should open the value that it sealed"
    );
}

/// A stored struct of the heap tests: a bio with the match terms of the
/// options of [`long_tokens`].
mod stored_bio {
    use stack_encrypt::index::{MatchConfig, MatchOptions, MatchTerms, Tokenizer};
    use stack_encrypt::output::stored::TranscodeError;
    use stack_encrypt::target::EncryptTarget;
    use stack_encrypt::SealedValue;

    /// The options of [`long_tokens`](super::long_tokens): 12-grams, and
    /// the short words beside them, after the case is folded.
    pub struct LongTokens;

    impl MatchConfig for LongTokens {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Ngram { length: 12 },
                short_words: true,
                ..MatchOptions::default()
            }
        }
    }

    #[derive(EncryptTarget)]
    #[stash(plaintext = String, error = TranscodeError)]
    #[stash(path = "bios")]
    pub struct Bio {
        sealed: SealedValue,
        words: MatchTerms<LongTokens>,
    }
}

/// The match index under the options of a type tokenizes as `matching()`
/// does. A stored struct with match terms leaves no plaintext on the heap.
/// Its query and the value that it opens to leave none either.
/// The first token of [`match_text`] contains [`TOKEN_MARK`] whole, so the
/// watch sees a token buffer that is freed unwiped.
#[test]
fn a_stored_struct_with_match_terms_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::encrypt::{
        ciphertext, matching, Declaration as _, EncryptionDeclaration as _,
    };
    use stack_encrypt::{op, segment};
    use stored_bio::{Bio, LongTokens};
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();

    let value = match_text();
    let stored: Bio = watched("stored struct with match terms (encrypt)", || {
        rt.block_on(async { keyset.encrypt_stored(value).await.unwrap() })
    });

    // The caller's own text stays alive across the watch: the query works
    // on its copy.
    let query = match_text();
    let bio = ciphertext()
        .of::<String>()
        .index(matching().under::<LongTokens>())
        .path(segment!("bios"));
    watched("match index of a type (query to verify)", || {
        let (_, verifier) = rt
            .block_on(async {
                bio.query::<op::Matches>()
                    .encrypt(query.as_str(), &keyset)
                    .with_result_verifier()
                    .await
            })
            .unwrap();
        drop(verifier);
    });
    drop(query);

    let opened: String = watched("stored struct with match terms (decrypt)", || {
        rt.block_on(async { cipher.decrypt_stored(stored).await.unwrap() })
    });
    assert_eq!(
        opened,
        match_text(),
        "the watched call should open the value that it sealed"
    );
}

/// A JSON tree moves a `serde_json::Value` or a parsed document in, or
/// builds the document from the walk of a value in `AsJson`. It seals it.
/// A parsed document in a field of a record, or in a member of a struct,
/// reaches the walk as its JSON text. The sink parses the text into the
/// document, and the source wipes the text. Decryption writes the opened
/// document as its JSON text, and wipes it. A `serde_json::Value` is then
/// parsed from the text, and moved out with no copy.
#[test]
fn a_declaration_of_a_json_tree_leaves_no_plaintext_on_the_heap() {
    use serde_json::json;
    use stack_encrypt::decrypt::DecryptionDeclaration as _;
    use stack_encrypt::encrypt::{
        json_tree, record, Declaration as _, EncryptionDeclaration as _, RecordDeclaration as _,
    };
    use stack_encrypt::index::json::{JsonPath, JsonPlaintext};
    use stack_encrypt::{segment, AsJson};

    #[derive(stack_encrypt::Encrypt)]
    struct Profile {
        name: String,
        tags: Vec<String>,
    }
    #[derive(stack_encrypt::Encrypt)]
    struct User {
        profile: JsonPlaintext,
    }
    #[derive(stack_encrypt::Encrypt)]
    struct Customer {
        name: String,
        meta: JsonPlaintext,
    }
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let age = || JsonPath::parse("$.age").expect("`$.age` is a path");
    let profile = json_tree()
        .ordered([age()])
        .path(segment!("users"))
        .path(segment!("profile"));
    let users = record().path(segment!("users")).field(
        "profile",
        json_tree().ordered([age()]).path(segment!("profile")),
    );
    let document = || {
        json!({
            "name": marked("json name"),
            "age": 37,
            "tags": [marked("json tag")],
        })
    };

    let declared = profile.clone();
    let given = document();
    let stored = watched("JSON tree (encrypt a serde_json::Value)", || {
        rt.block_on(async { declared.encrypt(given, &keyset).await.unwrap() })
    });
    let declared = profile.clone();
    let given = JsonPlaintext::from(document());
    let parsed = watched("JSON tree (encrypt a JsonPlaintext)", || {
        rt.block_on(async { declared.encrypt(given, &keyset).await.unwrap() })
    });
    let walked = Profile {
        name: marked("json struct"),
        tags: vec![marked("json struct tag")],
    };
    let declared = profile.clone();
    let _ = watched("JSON tree (a struct in AsJson)", || {
        rt.block_on(async { declared.encrypt(AsJson(walked), &keyset).await.unwrap() })
    });
    let customer = Customer {
        name: marked("json member name"),
        meta: JsonPlaintext::from(json!({"note": marked("json member")})),
    };
    let declared = profile.clone();
    let _ = watched("JSON tree (a parsed member)", || {
        rt.block_on(async { declared.encrypt(AsJson(customer), &keyset).await.unwrap() })
    });
    let user = User {
        profile: JsonPlaintext::from(document()),
    };
    let _ = watched("record with a JSON tree (encrypt)", || {
        rt.block_on(async { users.encrypt(user, &keyset).await.unwrap() })
    });

    let declared = profile.clone();
    let opened: JsonPlaintext = watched("JSON tree (decrypt into a JsonPlaintext)", || {
        rt.block_on(async { declared.decrypt(parsed, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened.value()["name"],
        json!(marked("json name")),
        "the watched declaration should open the document that it sealed"
    );
    let opened: serde_json::Value = watched("JSON tree (decrypt into a serde_json::Value)", || {
        rt.block_on(async { profile.decrypt(stored, &cipher).await.unwrap() })
    });
    assert_eq!(
        opened["name"],
        json!(marked("json name")),
        "the watched declaration should open the document into a serde_json::Value"
    );
}

/// A walked array of more elements than its sink reserves room for grows.
/// The old buffer of the array is freed when it grows. The old buffer must
/// be wiped first: it has every number that was moved out of it.
///
/// The test writes the walk by hand, so no source array is freed in the
/// watch.
#[test]
fn a_walked_array_that_grows_leaves_no_plaintext_on_the_heap() {
    use recipher_aead::plaintext::{AnySink, MapSink as _, SeqSink as _, TakesMap};
    use recipher_aead::EncryptMap;
    use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
    use stack_encrypt::{segment, AsJson, Encrypt, EncryptNull};

    /// An array of `.0` numbers, each [`NUMBER`]. The walk gives its true
    /// length.
    struct Numbers(usize);

    impl Encrypt for Numbers {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut items = sink.seq(Some(self.0))?;
            for _ in 0..self.0 {
                NUMBER.visit(items.element()?)?;
            }
            items.end()
        }
    }

    impl EncryptNull for Numbers {}

    /// An object with one member, `readings`: the array of [`Numbers`].
    struct Meter(usize);

    impl Encrypt for Meter {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_map(sink)
        }
    }

    impl EncryptNull for Meter {}

    impl EncryptMap for Meter {
        fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(Some(1))?;
            Numbers(self.0).visit(map.entry("readings")?)?;
            map.end()
        }
    }

    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let declaration = json_tree().path(segment!("meters"));
    // The sink reserves room for at most 1,024 elements.
    let _ = watched("JSON tree (a walked array that grows)", || {
        rt.block_on(async {
            declaration
                .encrypt(AsJson(Meter(1025)), &keyset)
                .await
                .unwrap()
        })
    });
}

/// A query of a JSON tree that a declaration seals stages its document,
/// or its path and its value, and wipes them. A query that is refused wipes
/// them too. The key in each path is plaintext, so each path names a marked
/// key.
#[test]
fn a_query_of_a_declared_json_tree_leaves_no_plaintext_on_the_heap() {
    use serde_json::json;
    use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
    use stack_encrypt::index::json::{JsonPath, JsonPlaintext};
    use stack_encrypt::{op, segment};

    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let key = marked("json key");
    let path = format!("$[\"{key}\"]");
    let ordered = JsonPath::parse(path.as_str()).expect("the marked key is a path");
    let profile = json_tree().ordered([ordered]).path(segment!("users"));

    let document = JsonPlaintext::from(json!({ key.clone(): marked("contains") }));
    let query = profile.query::<op::Contains>();
    watched("query of a declared JSON tree (contains)", || {
        rt.block_on(async { query.encrypt(document, &keyset).await.unwrap() })
    });

    let document = json!({ key.clone(): [marked("contained by")] });
    let query = profile.query::<op::ContainedBy>();
    watched("query of a declared JSON tree (contained by)", || {
        rt.block_on(async { query.encrypt(document, &keyset).await.unwrap() })
    });

    let (at, value) = (path.clone(), marked("equal"));
    let query = profile.query::<op::AtPath<op::Eq>>();
    watched("query of a declared JSON tree (equality at a path)", || {
        rt.block_on(async { query.encrypt((at, value), &keyset).await.unwrap() })
    });

    let (at, value) = (path.clone(), marked("greater"));
    let query = profile.query::<op::AtPath<op::Gt>>();
    watched("query of a declared JSON tree (ordering at a path)", || {
        rt.block_on(async { query.encrypt((at, value), &keyset).await.unwrap() })
    });

    let (at, low, high) = (path.clone(), marked("low"), marked("high"));
    let query = profile.query::<op::AtPath<op::Between>>();
    watched("query of a declared JSON tree (range at a path)", || {
        rt.block_on(async { query.encrypt((at, (low, high)), &keyset).await.unwrap() })
    });

    // The value at a path that is not ordered: refused before any key.
    let (at, value) = (format!("$[\"{}\"]", marked("other key")), marked("refused"));
    let query = profile.query::<op::AtPath<op::Lt>>();
    watched("query of a declared JSON tree (refused)", || {
        let refused = rt.block_on(async { query.encrypt((at, value), &keyset).await });
        assert!(
            matches!(
                refused,
                Err(stack_encrypt::Error::Term(
                    stack_encrypt::index::TermError::JsonPathNotOrdered
                ))
            ),
            "an ordering at a path that is not ordered is refused, got: {refused:?}"
        );
    });
}

/// A call built through a default keyset that the cipher has not loaded
/// yet keeps what it needs of its plaintext until the pending has loaded
/// the keyset: a normalized scalar, a copy of a match text, an order
/// term's value, the order encoding of a declaration, the tokens of a
/// declaration's match index, a document. Each is
/// wiped when the pending is done with it, as on a loaded keyset. Each case
/// takes a cipher of its own, so its call is the one that loads the keyset.
#[test]
fn a_call_through_a_keyset_that_is_not_loaded_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::context::CallerContext;
    use stack_encrypt::index::{DefaultMatch, EqualityTerm, MatchTerms, OreTerm};
    use stack_encrypt::kms::{FakeCredentialKeySource, SecretToken};
    use stack_encrypt::target::{matching, Borrowed};
    use stack_encrypt::{EncryptInto, SealedValue, StackCipher};
    let rt = runtime();
    let not_loaded = || {
        rt.block_on(
            StackCipher::builder()
                .kms(FakeCredentialKeySource::new())
                .init(),
        )
        .unwrap()
    };
    let credential = || SecretToken::new("alice.jwt");

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("equality");
    watched("equality term (keyset not loaded)", || {
        let _: EqualityTerm = rt
            .block_on(async {
                text.encrypt_into_with_context(&keyset, nonempty!("users/email"))
                    .with_credential(credential())
                    .await
            })
            .unwrap();
    });

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    // The caller's own text stays alive across the watch: the pending
    // works on its copy.
    let text = marked("match these words");
    watched("match filter (keyset not loaded)", || {
        let _: MatchTerms = rt
            .block_on(async {
                keyset
                    .run(
                        matching::<_, _, Borrowed, DefaultMatch>(),
                        &text,
                        CallerContext::from(nonempty!("users/bio")),
                    )
                    .with_credential(credential())
                    .await
            })
            .unwrap();
    });
    drop(text);

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("order");
    watched("ORE term (keyset not loaded)", || {
        let _: OreTerm<String> = rt
            .block_on(async {
                text.encrypt_into_with_context(&keyset, nonempty!("users/surname"))
                    .with_credential(credential())
                    .await
            })
            .unwrap();
    });

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("declared equality");
    watched("declaration with an index (keyset not loaded)", || {
        use stack_encrypt::encrypt::{
            ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
        };
        let _ = rt
            .block_on(async {
                ciphertext()
                    .index(equality())
                    .path(stack_encrypt::segment!("users"))
                    .encrypt(text, &keyset)
                    .pending()
                    .with_credential(credential())
                    .await
            })
            .unwrap();
    });

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("declared order");
    watched(
        "declaration with an order index (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{
                ciphertext, ore, Declaration as _, EncryptionDeclaration as _,
            };
            let _ = rt
                .block_on(async {
                    ciphertext()
                        .index(ore::<String>())
                        .path(stack_encrypt::segment!("users"))
                        .encrypt(text, &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("declared match");
    watched(
        "declaration with the match index (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{
                ciphertext, Declaration as _, EncryptionDeclaration as _,
            };
            let _ = rt
                .block_on(async {
                    ciphertext()
                        .index(downcased())
                        .path(stack_encrypt::segment!("users"))
                        .encrypt(text, &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    // The first token of `long_tokens()` contains `TOKEN_MARK`, which
    // `match_text()` starts with. So the watch sees a token that is kept
    // until the keyset loads, and then freed unwiped.
    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = match_text();
    watched(
        "declaration with a match index of long tokens (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{
                ciphertext, Declaration as _, EncryptionDeclaration as _,
            };
            let _ = rt
                .block_on(async {
                    ciphertext()
                        .index(long_tokens())
                        .path(stack_encrypt::segment!("users"))
                        .encrypt(text, &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let document = stack_encrypt::index::json::JsonPlaintext::from(serde_json::json!({
        "name": marked("declared json"),
    }));
    watched("JSON tree (keyset not loaded)", || {
        use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
        let _ = rt
            .block_on(async {
                json_tree()
                    .path(stack_encrypt::segment!("users"))
                    .encrypt(document, &keyset)
                    .pending()
                    .with_credential(credential())
                    .await
            })
            .unwrap();
    });

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let document = serde_json::json!({"name": marked("declared json value")});
    watched(
        "JSON tree of a serde_json::Value (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
            let _ = rt
                .block_on(async {
                    json_tree()
                        .path(stack_encrypt::segment!("users"))
                        .encrypt(document, &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let document = serde_json::json!({ "name": marked("queried json") });
    watched(
        "containment query of a declared JSON tree (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
            let _ = rt
                .block_on(async {
                    json_tree()
                        .path(stack_encrypt::segment!("users"))
                        .query::<stack_encrypt::op::Contains>()
                        .encrypt(document, &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let bounds = (marked("low json"), marked("high json"));
    watched(
        "range query of a declared JSON tree (keyset not loaded)",
        || {
            use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
            let name = stack_encrypt::index::json::JsonPath::parse("$.name").expect("a path");
            let _ = rt
                .block_on(async {
                    json_tree()
                        .ordered([name])
                        .path(stack_encrypt::segment!("users"))
                        .query::<stack_encrypt::op::AtPath<stack_encrypt::op::Between>>()
                        .encrypt(("$.name", bounds), &keyset)
                        .pending()
                        .with_credential(credential())
                        .await
                })
                .unwrap();
        },
    );

    let cipher = not_loaded();
    let keyset = cipher.default_keyset();
    let text = marked("scalar");
    watched("encrypt (keyset not loaded)", || {
        let _: SealedValue = rt
            .block_on(async { keyset.encrypt(text).with_credential(credential()).await })
            .unwrap();
    });
}

/// Text encrypted into an order term is handed over by value. The engine
/// owns the `String` and must wipe it.
#[test]
fn an_order_term_of_owned_text_or_bytes_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::index::{OpeTerm, OreTerm};
    use stack_encrypt::EncryptInto;
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    // Each plaintext is built before its watch: building one can free a
    // partly written copy, which is the test's own residue, not the term's.
    let text = marked("order");
    watched("ORE term (String)", || {
        let _: OreTerm<String> = rt
            .block_on(async {
                text.encrypt_into_with_context(&keyset, nonempty!("users/surname"))
                    .await
            })
            .unwrap();
    });
    let text = marked("order");
    watched("OPE term (String)", || {
        let _: OpeTerm<String> = rt
            .block_on(async {
                text.encrypt_into_with_context(&keyset, nonempty!("users/surname"))
                    .await
            })
            .unwrap();
    });
}

#[test]
fn verify_leaves_no_plaintext_on_the_heap() {
    let plan = plan();
    let query = frame(marked("query"));
    let page = frame(vec![frame(marked("page")), null()]);
    watched("verify", || {
        let values = page.frame().elements().unwrap();
        let matched = verify(&plan, "email", Op::Matches, &query, values, &NoTargets).unwrap();
        assert_eq!(matched.len(), 2);
        drop(page);
        drop(query);
    });
}

/// A resolver holding `JsonSearch` alone, for checking a document
/// field's operators: a check derives nothing, so nothing here runs.
struct Documents;

impl stack_encrypt::dynamic::TargetResolver for Documents {
    fn targets(&self) -> Vec<stack_encrypt::dynamic::TargetDescriptor> {
        vec![stack_encrypt::dynamic::TargetDescriptor::new(
            "JsonSearch",
            "json",
            "",
            Some(stack_encrypt::dynamic::ValueKind::Json),
            "public.eql_v4_json_search",
            vec!["json".to_string()],
            Some("JsonSearchQuery".to_string()),
            Some("eql_v4.query_json".to_string()),
            true,
            None,
        )
        .with_leaf_query_sql_domain("eql_v4.query_json_leaf")
        .with_elements_query_sql_domain("eql_v4.query_json_elements")
        .with_predicate_query_sql_domain("eql_v4.query_json_predicate")]
    }
    fn encrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: Option<&stack_encrypt::dynamic::TargetOptions>,
        _: &'a stack_encrypt::KeysetCipher<'_, K>,
        _: &stack_encrypt::Label,
        _: &stack_encrypt::context::DeclaredContext,
        _: stack_encrypt::dynamic::frame::Frame<'_>,
    ) -> Result<stack_encrypt::Pending<'a, Vec<u8>, K>, stack_encrypt::dynamic::TargetError> {
        unreachable!("a check seals nothing")
    }
    fn decrypt<'a, K: 'static>(
        &self,
        _: &str,
        _: &'a stack_encrypt::StackCipher<K>,
        _: &stack_encrypt::Label,
        _: &stack_encrypt::context::DeclaredContext,
        _: &[u8],
    ) -> Result<stack_encrypt::Pending<'a, OwnedFrame, K>, stack_encrypt::dynamic::TargetError>
    {
        unreachable!("a check opens nothing")
    }
    fn query<'a, K: 'static>(
        &self,
        _: &str,
        _: &stack_encrypt::target::IndexSpec,
        _: &'a stack_encrypt::KeysetCipher<'_, K>,
        _: &stack_encrypt::Label,
        _: &stack_encrypt::context::DeclaredContext,
        _: stack_encrypt::dynamic::frame::Frame<'_>,
    ) -> Result<stack_encrypt::Pending<'a, Vec<u8>, K>, stack_encrypt::dynamic::TargetError> {
        unreachable!("a document's operators are the engine's")
    }
}

/// A document operator's JSON input is parsed and checked, and the parsed
/// needle wiped when the check drops it: a check derives nothing, so what
/// it frees is the input's alone.
#[test]
fn a_json_operators_input_leaves_no_plaintext_on_the_heap() {
    let wire = serde_json::json!({
        "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                    "target": {"name": "JsonSearch", "options": {"ordered": ["$.age"]}}}
    });
    let plan = record::Plan::from_frame_with(
        stack_encrypt::dynamic::frame::serde::to_vec(&wire)
            .unwrap()
            .as_protected_ref(),
        &Documents,
    )
    .unwrap();
    let mark = marked("needle");
    let pad = "x".repeat(160);
    let needle = joined(&[r#"{""#, &mark, r#"": [""#, &mark, r"\n", &pad, r#""]}"#]);
    let at = joined(&[r#"""#, &mark, r#"\n""#]);
    // Framed by the test's own writer, which leaves no copy behind, so a
    // block the watch sees is the engine's.
    let inputs = [
        (Op::Contains, object(vec![("json", frame(needle.as_str()))])),
        (
            Op::EqAt,
            object(vec![
                ("path", frame("$.name")),
                ("json", frame(at.as_str())),
            ]),
        ),
        (
            Op::GtAt,
            object(vec![("path", frame("$.age")), ("json", frame(at.as_str()))]),
        ),
    ];
    for (operator, input) in &inputs {
        watched(&format!("check_query ({operator:?})"), || {
            stack_encrypt::dynamic::check_query(&plan, "profile", *operator, input, &Documents)
                .expect("a document operator's input");
        });
    }
}

/// A JSON document a binding hands over is parsed by the engine's own
/// parser and held in a `JsonPlaintext`, which wipes it when it drops: the
/// marker in a key, in a string with an escape (decoded, not borrowed) and
/// past 128 bytes leaves no freed block. A refused document wipes what was
/// built.
#[test]
fn a_json_document_read_from_a_frame_leaves_no_plaintext_on_the_heap() {
    let mark = marked("doc");
    let pad = "x".repeat(160);
    let document = joined(&[
        r#"{""#,
        &mark,
        r#"": [""#,
        &mark,
        r"\n",
        &pad,
        r#"", 1.5], "n": ""#,
        &mark,
        r#""}"#,
    ]);
    let refused = joined(&[
        r#"{""#,
        &mark,
        r#"": ""#,
        &mark,
        r#"\n", ""#,
        &mark,
        r#"": 1}"#,
    ]);
    let (document, refused) = (frame(document.as_str()), frame(refused.as_str()));
    watched("read_json", || {
        let parsed = stack_encrypt::dynamic::read_json(document.frame()).expect("a document");
        drop(parsed);
        assert!(stack_encrypt::dynamic::read_json(refused.frame()).is_err());
    });
}

/// A match index folds its text to lower case, and `İ` is longer folded
/// than it is: three bytes for two. The marker comes first, so a buffer
/// sized to the text and grown while it is folded would be freed with the
/// marker in it. The fold's buffers are sized for the folded text.
#[test]
fn a_word_that_lengthens_when_folded_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    let dotted = "İ".repeat(64);
    let text = joined(&[&marked("folded"), " ", &dotted]);
    assert!(
        text.to_lowercase().len() > text.len(),
        "the text lengthens when it is folded"
    );
    let source = object(vec![
        ("email", frame(text.as_str())),
        ("doc", frame(1u64)),
        ("id", frame(7u64)),
    ]);
    watched("record::encrypt (a word that lengthens)", || {
        rt.block_on(async {
            record::encrypt(&keyset, &source, &plan)
                .unwrap()
                .await
                .unwrap()
        });
    });
    let query = frame(text.as_str());
    watched("query_term (a word that lengthens)", || {
        rt.block_on(async {
            query_term(&keyset, &plan, "email", Op::Matches, &query, &NoTargets)
                .unwrap()
                .await
                .unwrap()
        });
    });
    let page = frame(vec![frame(text.as_str())]);
    watched("verify (a word that lengthens)", || {
        let values = page.frame().elements().unwrap();
        let matched = verify(&plan, "email", Op::Matches, &query, values, &NoTargets).unwrap();
        assert_eq!(matched, [true]);
    });
    drop((source, query, page, text));
}

/// The keys of a map in a record are not held to this suite's rule, and
/// this is why: a sealed record stores them in the clear, beside the
/// values it seals (and binds each into its value's associated data). So
/// the copies of a key made while a record is sealed or opened hold nothing
/// the stored record does not, and the engine does not wipe them. A value
/// under a marked key is sealed, and is watched by every test above. The
/// keys of a JSON index document are sealed, and [`json_index`] holds them
/// to the rule.
#[test]
fn a_map_key_is_stored_in_the_clear() {
    use stack_encrypt::{CipherText, StackCipherText};

    /// Every map key in `tree`, at any depth.
    fn keys(tree: &StackCipherText, found: &mut Vec<String>) {
        match tree {
            CipherText::Map(entries) => {
                for (key, child) in entries {
                    found.push(key.clone());
                    keys(child, found);
                }
            }
            CipherText::Sequence(children) => children.iter().for_each(|child| keys(child, found)),
            _ => {}
        }
    }

    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let key = marked("key");
    let source = object(vec![
        ("email", frame(marked("email"))),
        ("doc", object(vec![(key.as_str(), frame(marked("value")))])),
        ("id", frame(7u64)),
    ]);
    let sealed = rt.block_on(async {
        record::encrypt(&keyset, &source, &plan())
            .unwrap()
            .await
            .unwrap()
    });
    let mut found = Vec::new();
    keys(&sealed, &mut found);
    assert!(
        found.contains(&key),
        "the stored record names the key: {found:?}"
    );
    assert!(
        !found.iter().any(|name| name.contains("value")),
        "and not the value under it: {found:?}"
    );
}

/// A predicate's string literal and quoted key are decoded when either has
/// an escape, not borrowed. Each is decoded into a buffer sized for it,
/// which is wiped; a decoder that grew a scratch buffer would free the
/// marker written before the escape.
#[test]
fn an_escaped_literal_in_a_predicate_leaves_no_plaintext_on_the_heap() {
    let wire = serde_json::json!({
        "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                    "target": {"name": "JsonSearch", "options": {"ordered": ["$.age"]}}}
    });
    let plan = record::Plan::from_frame_with(
        stack_encrypt::dynamic::frame::serde::to_vec(&wire)
            .unwrap()
            .as_protected_ref(),
        &Documents,
    )
    .unwrap();
    let mark = marked("literal");
    let pad = "x".repeat(160);
    let predicates = [
        joined(&[r#"$.name == ""#, &mark, r"\n", &pad, r#"""#]),
        joined(&[r#"$.""#, &mark, r"\n", &pad, r#"" == 1"#]),
        // Refused: the escape names no character.
        joined(&[r#"$.name == ""#, &mark, r"\x", &pad, r#"""#]),
        // Refused after a quoted key, and after a plain one, was read into
        // the path: the step that follows is not supported.
        joined(&[r#"$.""#, &mark, r"\n", &pad, r#"".** == 1"#]),
        joined(&["$.", &mark, ".** == 1"]),
    ];
    let inputs = predicates
        .iter()
        .map(|predicate| object(vec![("predicate", frame(predicate.as_str()))]));
    for (input, accepted) in inputs.zip([true, true, false, false, false]) {
        watched("check_query (an escaped literal)", || {
            let checked = stack_encrypt::dynamic::check_query(
                &plan,
                "profile",
                Op::Match,
                &input,
                &Documents,
            );
            assert_eq!(checked.is_ok(), accepted, "{checked:?}");
        });
    }
}

/// A document operator's input names keys in its path and its members, and
/// a predicate names them in its paths and its variables. Each is held in
/// a wiping buffer, whether the input is accepted or refused.
#[test]
fn a_key_in_an_operators_input_leaves_no_plaintext_on_the_heap() {
    let wire = serde_json::json!({
        "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                    "target": {"name": "JsonSearch", "options": {"ordered": ["$.age"]}}}
    });
    let plan = record::Plan::from_frame_with(
        stack_encrypt::dynamic::frame::serde::to_vec(&wire)
            .unwrap()
            .as_protected_ref(),
        &Documents,
    )
    .unwrap();
    let mark = marked("key");
    let path = joined(&["$.", &mark]);
    let elements = joined(&["$.", &mark, "[*]"]);
    let predicate = |text: &[&str]| object(vec![("predicate", frame(joined(text).as_str()))]);
    let inputs = [
        (
            Op::EqAt,
            object(vec![("path", frame(path.as_str())), ("json", frame("1"))]),
        ),
        (
            Op::GtAt,
            object(vec![("path", frame(path.as_str())), ("json", frame("1"))]),
        ),
        (
            Op::BetweenAt,
            object(vec![
                ("path", frame(path.as_str())),
                ("low", frame("1")),
                ("high", frame("2")),
            ]),
        ),
        (Op::Selector, object(vec![("path", frame(path.as_str()))])),
        (Op::Children, object(vec![("path", frame(path.as_str()))])),
        (Op::ChildCount, object(vec![("path", frame(path.as_str()))])),
        (Op::Subtree, object(vec![("path", frame(path.as_str()))])),
        (
            Op::ElementMatch,
            object(vec![
                ("path", frame(elements.as_str())),
                (
                    "predicates",
                    frame(vec![object(vec![
                        ("member", frame(mark.as_str())),
                        ("op", frame("eq")),
                        ("json", frame("1")),
                    ])]),
                ),
            ]),
        ),
        // An ordering at a wildcard, with no member after it.
        (Op::Match, predicate(&[r#"$.""#, &mark, r#""[*] < 5"#])),
        (Op::Match, predicate(&["$.", &mark, "[*] < 5"])),
        // A variable, named plainly and in quotes with an escape.
        (Op::Match, predicate(&["$.a == $", &mark])),
        (Op::Match, predicate(&[r#"$.a == $""#, &mark, r#"\n""#])),
    ];
    for (operator, input) in &inputs {
        watched(&format!("check_query ({operator:?}, a marked key)"), || {
            // Accepted or refused, by the operator: either way the input's
            // keys are wiped.
            drop(stack_encrypt::dynamic::check_query(
                &plan, "profile", *operator, input, &Documents,
            ));
        });
    }
}

/// A path's quoted key is decoded when it has an escape, into a buffer
/// sized for it, and the path wipes its keys when it is dropped. A path
/// refused after a key was read wipes that key too.
#[test]
fn a_quoted_key_in_a_path_leaves_no_plaintext_on_the_heap() {
    use stack_encrypt::index::json::JsonPath;
    let mark = marked("path-key");
    let pad = "x".repeat(160);
    let path = joined(&[r#"$[""#, &mark, r"\n", &pad, r#""].inner"#]);
    let plain = joined(&["$.", &mark, r#"["inner"]"#]);
    let refused = [
        // The escape names no character.
        joined(&[r#"$[""#, &mark, r"\x", &pad, r#""]"#]),
        // Refused after its first two keys were read.
        joined(&["$.", &mark, r#"[""#, &mark, r"\n", &pad, r#""]!"#]),
        // Refused with a quoted key decoded and not yet a step: no `]`.
        joined(&[r#"$[""#, &mark, r"\n", &pad, r#""x"#]),
    ];
    watched("JsonPath::parse", || {
        for text in [&path, &plain] {
            let parsed = JsonPath::parse(text).expect("a path");
            assert_eq!(parsed.segments().len(), 2);
            drop(parsed);
        }
        for text in &refused {
            assert!(JsonPath::parse(text).is_err(), "{text:?}");
        }
    });
}

/// Pending work dropped before it has run, and dropped while its key
/// request is in flight: the plaintext it planned is wiped as it is on
/// success, though no key ever arrives. `lifecycle_conformance` shows the
/// same drops release what the work owns; these show what is released is
/// wiped.
mod cancellation {
    use super::*;

    use std::borrow::Cow;
    use std::future::IntoFuture;
    use std::task::{Context, Waker};

    use stack_encrypt::index::json::JsonPlaintext;
    use stack_encrypt::target::{json_document, Borrowed};
    use stack_encrypt::{EncryptInto, OpaqueBlob, Pending, SealedValue, StackCipher};
    use stack_kms::{
        DataKey, DataKeySource, DataKeyWithTag, FakeDataKeySource, GenerateKeyPayload,
        IdentifiedBy, IndexKey, IndexKeySource, RetrieveKeyPayload, UnverifiedContext,
    };
    use uuid::Uuid;

    /// A key source that can stop answering: a request made while `block`
    /// is set never completes.
    struct Stalling {
        inner: FakeDataKeySource,
        block: Arc<AtomicBool>,
        requests: Arc<AtomicUsize>,
    }

    impl Stalling {
        async fn requested(&self) {
            self.requests.fetch_add(1, Ordering::SeqCst);
            if self.block.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        }
    }

    impl stack_kms::KeySourceKind for Stalling {
        type Kind = stack_kms::OwnIdentity;
    }

    impl DataKeySource for Stalling {
        async fn generate_keys(
            &self,
            payloads: Vec<GenerateKeyPayload<'_>>,
            keyset: Option<Uuid>,
            context: Option<Cow<'_, UnverifiedContext>>,
        ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
            self.requested().await;
            self.inner.generate_keys(payloads, keyset, context).await
        }

        async fn retrieve_keys(
            &self,
            payloads: Vec<RetrieveKeyPayload<'_>>,
            keyset: Option<Uuid>,
            context: Option<&UnverifiedContext>,
        ) -> Result<Vec<DataKey>, stack_kms::Error> {
            self.requested().await;
            self.inner.retrieve_keys(payloads, keyset, context).await
        }
    }

    impl IndexKeySource for Stalling {
        async fn load_index_key(
            &self,
            keyset: Option<IdentifiedBy>,
        ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
            self.inner.load_index_key(keyset).await
        }
    }

    /// A cipher over a [`Stalling`] source, the switch that stalls it, and
    /// the count of key requests it has been sent.
    fn cipher(
        rt: &tokio::runtime::Runtime,
    ) -> (StackCipher<Stalling>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let (block, requests) = (Arc::default(), Arc::default());
        let source = Stalling {
            inner: FakeDataKeySource::new(),
            block: Arc::clone(&block),
            requests: Arc::clone(&requests),
        };
        let cipher = rt
            .block_on(StackCipher::builder().kms(source).init())
            .unwrap();
        (cipher, block, requests)
    }

    /// Drop `pending` without running it: no key is requested.
    fn drop_unpolled<T>(pending: Pending<'_, T, Stalling>, requests: &AtomicUsize) {
        drop(pending);
        assert_eq!(requests.load(Ordering::SeqCst), 0, "no key was requested");
    }

    /// Run `pending` until its key request is in flight, then drop it.
    fn drop_in_flight<T>(pending: Pending<'_, T, Stalling>, requests: &AtomicUsize) {
        let mut future = pending.into_future();
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "the key request does not complete"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1, "one request in flight");
        drop(future);
    }

    #[derive(serde::Serialize, serde::Deserialize, zeroize::Zeroize, Default)]
    struct Note {
        title: String,
        /// Written after the marked field, so the blob's buffer regrows
        /// while it holds it.
        body: String,
    }

    fn note() -> OpaqueBlob<Note> {
        OpaqueBlob::new(Note {
            title: marked("note"),
            body: "x".repeat(8 * 1024),
        })
    }

    #[test]
    fn work_dropped_before_it_runs_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let (cipher, _, requests) = cipher(&rt);
        let keyset = cipher.default_keyset();
        let plan = plan();
        let source = row();
        watched("record::encrypt, dropped unpolled", || {
            drop_unpolled(record::encrypt(&keyset, &source, &plan).unwrap(), &requests);
        });
        drop(source);
        let column = vec![marked("first"), marked("second")];
        watched("Vec<String> -> Vec<SealedValue>, dropped unpolled", || {
            drop_unpolled::<Vec<SealedValue>>(column.encrypt_into(&keyset), &requests);
        });
        let text = marked("scalar");
        watched("String -> SealedValue, dropped unpolled", || {
            drop_unpolled(keyset.encrypt(text), &requests);
        });
        let blob = note();
        watched_for_leaks("OpaqueBlob -> SealedValue, dropped unpolled", || {
            drop_unpolled(keyset.encrypt_with_context(blob, "docs/body"), &requests);
        });
        let query = frame(marked("query"));
        watched("query_term, dropped unpolled", || {
            drop_unpolled(
                query_term(&keyset, &plan, "email", Op::Matches, &query, &NoTargets).unwrap(),
                &requests,
            );
        });
        let value = json_index::document();
        for sealed_root in [true, false] {
            let options = json_index::options(sealed_root);
            watched(
                &format!("JSON index document (sealed_root: {sealed_root}), dropped unpolled"),
                || {
                    drop_unpolled(
                        keyset.run(
                            json_document::<_, Borrowed>(options),
                            &value,
                            json_index::context(),
                        ),
                        &requests,
                    );
                },
            );
        }
        drop(value);
        let document = JsonPlaintext::from(json_plaintext::document());
        watched_for_leaks("JsonPlaintext -> SealedValue, dropped unpolled", || {
            drop_unpolled(
                keyset.encrypt_with_context(document, "docs/body"),
                &requests,
            );
        });
    }

    #[test]
    fn work_dropped_with_its_key_request_in_flight_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let (cipher, block, requests) = cipher(&rt);
        let keyset = cipher.default_keyset();
        let plan = plan();
        let stored = rt.block_on(async {
            record::encrypt(&keyset, row(), &plan)
                .unwrap()
                .await
                .unwrap()
        });
        block.store(true, Ordering::SeqCst);
        let in_flight = |what: &str, start: &mut dyn FnMut()| {
            requests.store(0, Ordering::SeqCst);
            watched(what, start);
        };

        let source = row();
        in_flight("record::encrypt, dropped in flight", &mut || {
            drop_in_flight(record::encrypt(&keyset, &source, &plan).unwrap(), &requests);
        });
        drop(source);
        let mut column = Some(vec![marked("first"), marked("second")]);
        in_flight(
            "Vec<String> -> Vec<SealedValue>, dropped in flight",
            &mut || {
                let column = column.take().unwrap();
                drop_in_flight::<Vec<SealedValue>>(column.encrypt_into(&keyset), &requests);
            },
        );
        let mut text = Some(marked("scalar"));
        in_flight("String -> SealedValue, dropped in flight", &mut || {
            drop_in_flight(keyset.encrypt(text.take().unwrap()), &requests);
        });
        let mut blob = Some(note());
        in_flight("OpaqueBlob -> SealedValue, dropped in flight", &mut || {
            let blob = blob.take().unwrap();
            drop_in_flight(keyset.encrypt_with_context(blob, "docs/body"), &requests);
        });
        // An opening holds no plaintext until its key arrives; dropping it
        // in flight frees only what is stored.
        let mut stored = Some(stored);
        in_flight("record::decrypt, dropped in flight", &mut || {
            let stored = stored.take().unwrap();
            drop_in_flight(
                record::decrypt(&cipher, stored, &plan, None).unwrap(),
                &requests,
            );
        });

        // A JSON index document, under either root option: the walked
        // nodes, and with a sealed root the document's text, wait on the
        // key. And a document sealed as one ciphertext.
        let value = json_index::document();
        for sealed_root in [true, false] {
            let options = json_index::options(sealed_root);
            in_flight(
                &format!("JSON index document (sealed_root: {sealed_root}), dropped in flight"),
                &mut || {
                    drop_in_flight(
                        keyset.run(
                            json_document::<_, Borrowed>(options.clone()),
                            &value,
                            json_index::context(),
                        ),
                        &requests,
                    );
                },
            );
        }
        drop(value);
        let mut document = Some(JsonPlaintext::from(json_plaintext::document()));
        in_flight(
            "JsonPlaintext -> SealedValue, dropped in flight",
            &mut || {
                let document = document.take().unwrap();
                drop_in_flight(
                    keyset.encrypt_with_context(document, "docs/body"),
                    &requests,
                );
            },
        );

        // The cipher is not poisoned: the same work runs once keys arrive.
        block.store(false, Ordering::SeqCst);
        let sealed: SealedValue = rt.block_on(async { keyset.encrypt(7u64).await }).unwrap();
        assert_eq!(
            rt.block_on(async { keyset.decrypt::<u64>(sealed).await })
                .unwrap(),
            7
        );
    }
}

/// `parts` joined into a string sized for them before it is written, so
/// building a marked input frees no marked block that a later allocation
/// could reuse and a watch then find.
fn joined(parts: &[&str]) -> String {
    let mut out = String::with_capacity(parts.iter().map(|p| p.len()).sum());
    for part in parts {
        out.push_str(part);
    }
    out
}

/// The spy itself: a plain `String` holding the marker, freed while
/// watched, fails the watch. Without this a spy that saw nothing would pass
/// every test above.
#[test]
#[should_panic(expected = "freed with plaintext in them")]
fn the_spy_sees_an_unwiped_free() {
    let text = marked("control");
    watched("control", || drop(text));
}

/// The spy sees [`NUMBER`] too: a `Vec` that has it, freed while watched,
/// fails the watch.
#[test]
#[should_panic(expected = "freed with plaintext in them")]
fn the_spy_sees_an_unwiped_number() {
    let numbers = vec![NUMBER];
    watched("control (number)", || drop(numbers));
}

/// The leak half's negative control: a marked block allocated during the
/// watch and never freed is seen by [`watched_for_leaks`], though the
/// free-time scan alone passes it.
#[test]
#[should_panic(expected = "still live with plaintext in them")]
fn the_spy_sees_a_leaked_block() {
    let text = marked("control");
    watched("control (leak, free-time scan only)", || {
        std::mem::forget(text.clone())
    });
    watched_for_leaks("control (leak)", || std::mem::forget(text.clone()));
}

/// `OpaqueBlob<T>`: the owned source, the storage blob it is encoded into
/// (which grows past its first allocation while it already holds the
/// marker), the planned leaf, and on decrypt the opened buffer the blob
/// is read from, all freed wiped, and none of them leaked rather than
/// freed. The opened value is wiped when it is dropped, before the watch
/// ends. A refusal of another shape found before any field is built leaves
/// nothing to wipe; one found after some fields are built wipes them.
mod opaque_blob {
    use super::*;

    use serde::{Deserialize, Serialize};
    use stack_encrypt::{Error, OpaqueBlob};
    use zeroize::Zeroize;

    #[derive(Serialize, Deserialize, Zeroize, Default)]
    struct Doc {
        title: String,
        notes: Vec<String>,
        /// Written after the marked fields, so the blob's buffer regrows
        /// while it holds them.
        body: String,
        n: u32,
    }

    fn doc() -> OpaqueBlob<Doc> {
        OpaqueBlob::new(Doc {
            title: marked("title"),
            notes: vec![marked("note-1"), marked("note-2")],
            body: "x".repeat(8 * 1024),
            n: 7,
        })
    }

    #[test]
    fn an_opaque_blob_encrypted_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let source = doc();
        watched_for_leaks("OpaqueBlob encrypt", || {
            rt.block_on(async {
                keyset
                    .encrypt_with_context(source, "docs/body")
                    .await
                    .unwrap()
            });
        });
    }

    #[test]
    fn an_opaque_blob_decrypted_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let sealed = rt.block_on(async {
            keyset
                .encrypt_with_context(doc(), "docs/body")
                .await
                .unwrap()
        });
        watched_for_leaks("OpaqueBlob decrypt", || {
            let opened = rt.block_on(async {
                keyset
                    .decrypt_with_context::<OpaqueBlob<Doc>>(sealed, "docs/body")
                    .await
                    .unwrap()
            });
            // The opened blob holds the plaintext in its `Zeroizing` guard
            // until it is dropped. Dropping it, with no explicit wipe, must
            // leave no plaintext on the heap.
            assert!(opened
                .get()
                .title
                .as_bytes()
                .windows(MARK.len())
                .any(|w| w == MARK));
            drop(opened);
        });
    }

    /// Refused before `Deserialize` builds a field: the first field of the
    /// target does not read the blob's text, so nothing of the marked value
    /// is built, and the opened buffer is wiped with the refusal.
    #[test]
    fn an_opaque_blob_of_another_shape_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let sealed = rt.block_on(async {
            keyset
                .encrypt_with_context(doc(), "docs/body")
                .await
                .unwrap()
        });
        #[derive(Deserialize, Zeroize, Default)]
        #[allow(dead_code)]
        struct Other {
            title: u32,
        }
        watched_for_leaks("OpaqueBlob decrypt (mismatch)", || {
            let result = rt.block_on(async {
                keyset
                    .decrypt_with_context::<OpaqueBlob<Other>>(sealed, "docs/body")
                    .await
            });
            assertions::is_a_mismatch(&result);
        });
    }

    /// A blob that reads part-way as the type it is opened as and is then
    /// refused. The decode fills a `T::default()` in place, so every field
    /// built before the refusal is in that value, and the refusal wipes it.
    mod given_a_blob_refused_after_fields_are_built {
        use super::*;

        use stack_encrypt::kms::FakeDataKeySource;
        use stack_encrypt::{SealedValue, StackCipher};

        #[derive(Serialize, Zeroize)]
        struct Shelf {
            label: String,
            sections: Vec<Section>,
            owner: Owner,
        }

        #[derive(Serialize, Zeroize)]
        struct Section {
            name: String,
            pages: u32,
        }

        #[derive(Serialize, Zeroize)]
        struct Owner {
            name: String,
            id: String,
        }

        /// Every text but the owner's id is marked; the id is read as a
        /// number, so a reader of that shape is refused last of all.
        fn shelf() -> OpaqueBlob<Shelf> {
            OpaqueBlob::new(Shelf {
                label: marked("label"),
                sections: vec![
                    Section {
                        name: marked("section-1"),
                        pages: 3,
                    },
                    Section {
                        name: marked("section-2"),
                        pages: 5,
                    },
                ],
                owner: Owner {
                    name: marked("owner"),
                    id: "not-a-number".to_owned(),
                },
            })
        }

        /// [`Doc`] read with a `u32` where its body is: the `String` and
        /// the `Vec<String>` read, then the `u32` refuses the text it finds.
        #[derive(Deserialize, Zeroize, Default)]
        #[allow(dead_code)]
        struct DocWithNumericBody {
            title: String,
            notes: Vec<String>,
            body: u32,
        }

        /// A source sealed under a cipher, with the runtime that cipher
        /// runs on.
        struct Sealed {
            rt: tokio::runtime::Runtime,
            cipher: StackCipher<FakeDataKeySource>,
            sealed: SealedValue,
        }

        /// `source` sealed under a fresh cipher.
        fn sealed<T>(source: OpaqueBlob<T>) -> Sealed
        where
            T: Serialize + Zeroize + Send + 'static,
        {
            let rt = runtime();
            let cipher = rt.block_on(common::stack_cipher());
            let sealed = rt.block_on(async {
                cipher
                    .default_keyset()
                    .encrypt_with_context(source, "docs/body")
                    .await
                    .expect("the source seals")
            });
            Sealed { rt, cipher, sealed }
        }

        /// Open `source` as an `OpaqueBlob<T>` while watched for marked
        /// frees and leaks, and check it is refused as another shape.
        fn opened_as<T>(what: &str, source: Sealed)
        where
            T: serde::de::DeserializeOwned + Default + Zeroize + Send + 'static,
        {
            let Sealed { rt, cipher, sealed } = source;
            let keyset = cipher.default_keyset();
            watched_for_leaks(what, || {
                let result = rt.block_on(async {
                    keyset
                        .decrypt_with_context::<OpaqueBlob<T>>(sealed, "docs/body")
                        .await
                });
                assertions::is_a_mismatch(&result);
            });
        }

        /// The `String` and the `Vec<String>` read before the `u32` that
        /// refuses the text it finds.
        #[test]
        fn the_fields_built_before_it_are_wiped() {
            opened_as::<DocWithNumericBody>(
                "OpaqueBlob decrypt (refused after fields)",
                sealed(doc()),
            );
        }

        /// A refusal inside a nested struct: the outer field, both whole
        /// elements of the sequence, and the nested struct's own field read
        /// before it are wiped.
        #[test]
        fn a_nested_field_and_whole_elements_built_before_it_are_wiped() {
            #[derive(Deserialize, Zeroize, Default)]
            #[allow(dead_code)]
            struct ShelfRead {
                label: String,
                sections: Vec<SectionRead>,
                owner: OwnerRead,
            }
            #[derive(Deserialize, Zeroize, Default)]
            #[allow(dead_code)]
            struct SectionRead {
                name: String,
                pages: u32,
            }
            #[derive(Deserialize, Zeroize, Default)]
            #[allow(dead_code)]
            struct OwnerRead {
                name: String,
                id: u32,
            }
            opened_as::<ShelfRead>(
                "OpaqueBlob decrypt (refused in a nested field)",
                sealed(shelf()),
            );
        }

        /// A limit that remains, held as a negative control. serde fills
        /// a struct's fields in place, but builds each element of a
        /// sequence whole before it stores it. A refusal inside an element
        /// drops the fields that element built as ordinary values,
        /// unwiped. The elements stored before it are wiped.
        #[test]
        #[should_panic(expected = "freed with plaintext in them")]
        fn a_refusal_inside_a_sequence_element_drops_what_the_element_built() {
            #[derive(Deserialize, Zeroize, Default)]
            #[allow(dead_code)]
            struct ShelfRead {
                label: String,
                sections: Vec<SectionRead>,
            }
            #[derive(Deserialize, Zeroize, Default)]
            #[allow(dead_code)]
            struct SectionRead {
                name: String,
                pages: String,
            }
            opened_as::<ShelfRead>(
                "OpaqueBlob decrypt (refused inside an element)",
                sealed(shelf()),
            );
        }

        /// A limit that remains, held as a negative control. serde's
        /// derive writes no in-place read for a `#[serde(transparent)]`
        /// struct, so the struct it wraps is built whole, and a refusal of
        /// that struct's later field drops the fields read before it as
        /// ordinary values, unwiped. `flatten`, `from`, `try_from`, and a
        /// struct whose every field uses `deserialize_with` read whole in
        /// the same way.
        #[test]
        #[should_panic(expected = "freed with plaintext in them")]
        fn a_refusal_in_a_struct_the_derive_reads_whole_drops_its_fields() {
            #[derive(Deserialize, Zeroize, Default)]
            #[serde(transparent)]
            struct Wrapped {
                inner: DocWithNumericBody,
            }
            opened_as::<Wrapped>(
                "OpaqueBlob decrypt (refused in a transparent struct)",
                sealed(doc()),
            );
        }
    }

    mod assertions {
        use super::*;

        use stack_encrypt::BlobError;

        pub(super) fn is_a_mismatch<T>(result: &Result<OpaqueBlob<T>, Error>)
        where
            T: Zeroize,
        {
            assert!(
                matches!(result, Err(Error::Blob(BlobError::Mismatch(_)))),
                "a blob of another shape is refused as a mismatch: {result:?}"
            );
        }
    }
}

/// `JsonPlaintext`: the owned document, the JSON text it is written as to
/// be sealed, the planned leaf, and on decrypt the opened text the document
/// is parsed from, all freed wiped, and none of them leaked rather than
/// freed. The marker sits in a key, in a string with an escape (so the
/// writer and the parser each handle it, rather than copy it through) and
/// beside a string long enough to make a short buffer regrow.
mod json_plaintext {
    use super::*;

    use serde_json::{json, Value};
    use stack_encrypt::index::json::JsonPlaintext;
    use stack_encrypt::Error;

    pub(super) fn document() -> Value {
        let mut members = serde_json::Map::new();
        members.insert(marked("key"), json!([marked("in-array"), 1.5, null]));
        members.insert(
            "escaped".to_owned(),
            Value::String(format!("{}\n\"", marked("escaped"))),
        );
        members.insert("pad".to_owned(), Value::String("x".repeat(8 * 1024)));
        Value::Object(members)
    }

    #[test]
    fn a_json_plaintext_encrypted_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let source = JsonPlaintext::from(document());
        watched_for_leaks("JsonPlaintext encrypt", || {
            rt.block_on(async {
                keyset
                    .encrypt_with_context(source, "docs/body")
                    .await
                    .unwrap()
            });
        });
    }

    /// `encrypt_into` hands the document to the JSON index by value: it is
    /// moved out of the `JsonPlaintext`, sealed and wiped.
    #[test]
    fn a_json_plaintext_sealed_into_a_document_leaves_no_plaintext_on_the_heap() {
        use stack_encrypt::index::json::JsonDocument;
        use stack_encrypt::EncryptInto;
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let source = JsonPlaintext::from(document());
        watched_for_leaks("JsonPlaintext -> JsonDocument", || {
            let _: JsonDocument = rt.block_on(async {
                source
                    .encrypt_into_with_context(&keyset, nonempty!("docs").with("body"))
                    .await
                    .unwrap()
            });
        });
    }

    /// A refused context: the document moved out of the `JsonPlaintext`
    /// is wiped with the refusal, not dropped as it is.
    #[test]
    fn a_json_plaintext_refused_a_document_leaves_no_plaintext_on_the_heap() {
        use stack_encrypt::context::{CallerContext, Scope};
        use stack_encrypt::index::json::JsonDocument;
        use stack_encrypt::plan::PlanError;
        use stack_encrypt::EncryptInto;
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let source = JsonPlaintext::from(document());
        let empty = CallerContext::from(Scope::new(String::new()));
        watched_for_leaks("JsonPlaintext -> JsonDocument, refused", || {
            let refused: Result<JsonDocument, _> =
                rt.block_on(async { source.encrypt_into_with_context(&keyset, empty).await });
            assert!(
                matches!(refused, Err(Error::Plan(PlanError::EmptyComponent))),
                "an empty scope is refused: {refused:?}"
            );
        });
    }

    /// A field marked `#[stash(json(..))]` is sealed through
    /// `JsonTarget::json_owned_encryption`, which moves the document out of
    /// the `JsonPlaintext` into the seal.
    #[test]
    fn a_json_plaintext_sealed_into_a_document_field_leaves_no_plaintext_on_the_heap() {
        use stack_encrypt::context::{CallerContext, RequiredContext};
        use stack_encrypt::index::json::{JsonDocument, JsonOptions, JsonTarget};
        let rt = runtime();
        let (cipher, generates, _) = rt.block_on(common::counting_cipher());
        let keyset = cipher.default_keyset();
        let source = JsonPlaintext::from(document());
        watched_for_leaks("JsonPlaintext -> JsonDocument field", || {
            let description = <JsonDocument as JsonTarget<JsonPlaintext>>::json_owned_encryption(
                JsonOptions::default(),
            );
            let context =
                RequiredContext::from(CallerContext::from(nonempty!("docs").with("body")));
            let _: JsonDocument =
                rt.block_on(async { keyset.run(description, source, context).await.unwrap() });
        });
        assert_eq!(generates.load(Ordering::SeqCst), 1, "one data key");
    }

    /// A refused context: the document moved out of the `JsonPlaintext` is
    /// wiped with the refusal, and no key is requested.
    #[test]
    fn a_json_plaintext_refused_a_document_field_leaves_no_plaintext_on_the_heap() {
        use stack_encrypt::context::{CallerContext, RequiredContext, Scope};
        use stack_encrypt::index::json::{JsonDocument, JsonOptions, JsonTarget};
        use stack_encrypt::plan::PlanError;
        let rt = runtime();
        let (cipher, generates, _) = rt.block_on(common::counting_cipher());
        let keyset = cipher.default_keyset();
        let source = JsonPlaintext::from(document());
        watched_for_leaks("JsonPlaintext -> JsonDocument field, refused", || {
            let description = <JsonDocument as JsonTarget<JsonPlaintext>>::json_owned_encryption(
                JsonOptions::default(),
            );
            let context = RequiredContext::from(CallerContext::from(Scope::new(String::new())));
            let refused: Result<JsonDocument, _> =
                rt.block_on(async { keyset.run(description, source, context).await });
            assert!(
                matches!(refused, Err(Error::Plan(PlanError::EmptyComponent))),
                "an empty scope is refused: {refused:?}"
            );
        });
        assert_eq!(generates.load(Ordering::SeqCst), 0, "no key is requested");
    }

    /// Neither form of a document field copies the document: the owned
    /// form and the borrowed form make the same number of blocks of the
    /// length of the document's one long string.
    #[test]
    fn a_json_plaintext_sealed_into_a_document_field_is_not_copied() {
        use stack_encrypt::context::{CallerContext, RequiredContext};
        use stack_encrypt::index::json::{JsonDocument, JsonOptions, JsonTarget};
        // A length no other block in the seal has.
        const LONG: usize = 12_289;
        let long = || {
            let mut text = marked("long");
            text.extend(std::iter::repeat_n('y', LONG - text.len()));
            json!({"long": text, "short": marked("short")})
        };
        let context = || RequiredContext::from(CallerContext::from(nonempty!("docs").with("body")));
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();

        let source = JsonPlaintext::from(long());
        let borrowed = allocations_of(LONG, "JsonDocument field, borrowed", || {
            let description = <JsonDocument as JsonTarget<JsonPlaintext>>::json_encryption(
                JsonOptions::default(),
            );
            let _: JsonDocument =
                rt.block_on(async { keyset.run(description, &source, context()).await.unwrap() });
        });
        drop(source);
        let source = JsonPlaintext::from(long());
        let owned = allocations_of(LONG, "JsonDocument field, owned", || {
            let description = <JsonDocument as JsonTarget<JsonPlaintext>>::json_owned_encryption(
                JsonOptions::default(),
            );
            let _: JsonDocument =
                rt.block_on(async { keyset.run(description, source, context()).await.unwrap() });
        });
        assert_eq!(
            borrowed, owned,
            "neither form copies the document (borrowed {borrowed}, owned {owned})"
        );
    }

    #[test]
    fn a_json_plaintext_decrypted_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let sealed = rt.block_on(async {
            keyset
                .encrypt_with_context(JsonPlaintext::from(document()), "docs/body")
                .await
                .unwrap()
        });
        watched_for_leaks("JsonPlaintext decrypt", || {
            let opened = rt.block_on(async {
                keyset
                    .decrypt_with_context::<JsonPlaintext>(sealed, "docs/body")
                    .await
                    .unwrap()
            });
            // The opened document holds the plaintext until it is dropped.
            // Dropping it, with no explicit wipe, must leave none on the
            // heap.
            assert!(opened.value()["escaped"]
                .as_str()
                .unwrap()
                .as_bytes()
                .windows(MARK.len())
                .any(|w| w == MARK));
            drop(opened);
        });
    }

    /// Text that is not a document is refused after the leaf opens. The
    /// part of the document the parser built, and the opened text, are
    /// wiped with the refusal.
    #[test]
    fn text_that_is_not_a_document_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        // A marked member, then the same key again: refused at the repeat,
        // after the first member was built.
        let text = joined(&[
            r#"{""#,
            &marked("key"),
            r#"": ""#,
            &marked("value"),
            r#"\n", ""#,
            &marked("key"),
            r#"": 1}"#,
        ]);
        let sealed = rt.block_on(async {
            keyset
                .encrypt_with_context(text, "docs/body")
                .await
                .unwrap()
        });
        watched_for_leaks(
            "JsonPlaintext decrypt of text that is not a document",
            || {
                let refused = rt.block_on(async {
                    keyset
                        .decrypt_with_context::<JsonPlaintext>(sealed, "docs/body")
                        .await
                });
                assert!(matches!(refused, Err(Error::OpenedType { .. })));
            },
        );
    }
}

/// A `plaintext = T` record with one field derived from the plaintext moves
/// the value into that field's owned form. When the record's indexes are
/// refused, the value it was handed is wiped with the refusal.
mod one_field_record {
    use super::*;

    use stack_encrypt::context::{CallerContext, RequiredContext};
    use stack_encrypt::index::EqualityTerm;
    use stack_encrypt::plan::PlanError;
    use stack_encrypt::target::{equality, Decryptable, EncryptTarget, Encryption, IndexSpec};
    use stack_encrypt::{EncryptInto, Error, StackCipherText};

    /// A field type that declares one index twice, so a record holding it
    /// is refused before any key is requested.
    struct Twice(#[allow(dead_code)] EqualityTerm);
    impl EncryptTarget<String> for Twice {
        type ContextInput = RequiredContext<CallerContext>;
        fn encryption<'s, K: 'static>() -> Encryption<'s, String, Self, K, Self::ContextInput> {
            equality().map(Twice).accepting()
        }
        fn indexes() -> Vec<IndexSpec> {
            vec![IndexSpec::Equality, IndexSpec::Equality]
        }
    }
    impl Decryptable for Twice {
        const DECRYPTABLE: bool = false;
    }

    #[derive(EncryptTarget)]
    #[stash(plaintext = String)]
    struct Refused {
        #[allow(dead_code)]
        twice: Twice,
    }

    #[derive(EncryptTarget)]
    #[stash(plaintext = String)]
    struct Sealed {
        #[allow(dead_code)]
        c: StackCipherText,
    }

    #[test]
    fn a_value_sealed_into_its_one_field_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(common::stack_cipher());
        let keyset = cipher.default_keyset();
        let source = marked("one-field");
        watched_for_leaks("one-field record", || {
            let _: Sealed = rt.block_on(async {
                source
                    .encrypt_into_with_context(&keyset, nonempty!("docs").with("body"))
                    .await
                    .unwrap()
            });
        });
    }

    #[test]
    fn a_record_whose_indexes_are_refused_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let (cipher, generates, _) = rt.block_on(common::counting_cipher());
        let keyset = cipher.default_keyset();
        let source = marked("refused-indexes");
        watched_for_leaks("one-field record, indexes refused", || {
            let refused: Result<Refused, _> = rt.block_on(async {
                source
                    .encrypt_into_with_context(&keyset, nonempty!("docs").with("body"))
                    .await
            });
            assert!(
                matches!(refused, Err(Error::Plan(PlanError::DuplicateIndex { .. }))),
                "one index declared twice is refused: {:?}",
                refused.err()
            );
        });
        assert_eq!(generates.load(Ordering::SeqCst), 0, "no key is requested");
    }
}

/// The JSON index: sealing a document under either root option, opening it
/// whole (from the sealed root, and by walking its chain with the root
/// open), opening a subtree read's rows and an extracted entry, and
/// building a containment needle. Every freed block is checked for the
/// marker, which sits in key names and in string values (one past 128
/// bytes), and for the data key the document is sealed under, which the key
/// source below records as it hands it out.
///
/// The input document is built before each watch and the opened values are
/// dropped after it: they are the caller's, not the engine's.
mod json_index {
    use super::*;

    use std::borrow::Cow;

    use serde_json::{json, Value};
    use stack_encrypt::context::{AeadContext, CallerContext};
    use stack_encrypt::index::json::{
        JsonDocument, JsonNode, JsonOptions, JsonPath, JsonPlaintext, JsonQuery,
    };
    use stack_encrypt::target::{json_document, Borrowed};
    use stack_encrypt::{DecryptFrom, StackCipher};
    use stack_kms::{
        DataKey, DataKeySource, DataKeyWithTag, DeterministicSource, GenerateKeyPayload,
        IdentifiedBy, IndexKey, IndexKeySource, RetrieveKeyPayload, UnverifiedContext,
    };
    use uuid::Uuid;

    /// The deterministic source, recording every data key it hands out in
    /// [`KEY`] so the spy can look for it.
    struct Recorded(DeterministicSource);

    /// Written into [`KEY`] in place, not built on the stack and moved in,
    /// for the reason [`holds_key`] reads it in place.
    fn record(key: &DataKey) {
        KEY.lock()
            .unwrap()
            .get_or_insert([0; 32])
            .copy_from_slice(key.key());
    }

    impl stack_kms::KeySourceKind for Recorded {
        type Kind = stack_kms::OwnIdentity;
    }

    impl DataKeySource for Recorded {
        async fn generate_keys(
            &self,
            payloads: Vec<GenerateKeyPayload<'_>>,
            keyset_id: Option<Uuid>,
            unverified_context: Option<Cow<'_, UnverifiedContext>>,
        ) -> Result<Vec<DataKeyWithTag>, stack_kms::Error> {
            let keys = self
                .0
                .generate_keys(payloads, keyset_id, unverified_context)
                .await?;
            keys.iter().for_each(|key| record(&key.key));
            Ok(keys)
        }

        async fn retrieve_keys(
            &self,
            payloads: Vec<RetrieveKeyPayload<'_>>,
            keyset_id: Option<Uuid>,
            unverified_context: Option<&UnverifiedContext>,
        ) -> Result<Vec<DataKey>, stack_kms::Error> {
            let keys = self
                .0
                .retrieve_keys(payloads, keyset_id, unverified_context)
                .await?;
            keys.iter().for_each(record);
            Ok(keys)
        }
    }

    impl IndexKeySource for Recorded {
        async fn load_index_key(
            &self,
            keyset_id: Option<IdentifiedBy>,
        ) -> Result<(Uuid, IndexKey), stack_kms::Error> {
            self.0.load_index_key(keyset_id).await
        }
    }

    async fn cipher() -> StackCipher<Recorded> {
        StackCipher::builder()
            .kms(Recorded(DeterministicSource::new([9; 32])))
            .init()
            .await
            .unwrap()
    }

    /// The root option, with the long string and the marked key's `inner`
    /// ordered, so the ordering terms over marked text are derived too.
    pub(super) fn options(sealed_root: bool) -> JsonOptions {
        let inner = format!("$[\"{}\"].inner", marked("key"));
        JsonOptions {
            sealed_root,
            ..JsonOptions::new()
        }
        .ordering(["$.long", inner.as_str()])
        .unwrap()
    }

    pub(super) fn context() -> CallerContext {
        CallerContext::from(nonempty!("users").with("profile"))
    }

    fn aead() -> AeadContext {
        AeadContext::from(nonempty!("users").with("profile"))
    }

    /// A document with the marker in a key name, in a short string, in a
    /// string past 128 bytes, and in an array element under an object.
    pub(super) fn document() -> Value {
        let mut long = marked("long");
        long.push_str(&"x".repeat(160));
        json!({
            marked("key"): {"inner": marked("short"), "list": [marked("element"), 1, null]},
            "long": long,
            "escaped": format!("{}\n\"", marked("escaped")),
            "n": 7,
        })
    }

    /// The key a read of the marked key's `inner` member sends, by path.
    fn inner_path() -> JsonPath {
        JsonPath::parse(&format!("$[\"{}\"].inner", marked("key"))).unwrap()
    }

    /// Seal `value` with this thread watched.
    fn sealed(
        rt: &tokio::runtime::Runtime,
        cipher: &StackCipher<Recorded>,
        value: &Value,
        sealed_root: bool,
    ) -> JsonDocument {
        // Built before the watch: the ordered paths are the test's input.
        let options = options(sealed_root);
        watched(&format!("seal (sealed_root: {sealed_root})"), || {
            rt.block_on(async {
                cipher
                    .default_keyset()
                    .run(json_document::<_, Borrowed>(options), value, context())
                    .await
                    .unwrap()
            })
        })
    }

    #[test]
    fn sealing_and_opening_a_document_leaves_no_plaintext_or_key_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(cipher());
        let value = document();
        for sealed_root in [true, false] {
            let doc = sealed(&rt, &cipher, &value, sealed_root);
            // The opened document is dropped inside the watch, so a
            // `JsonPlaintext` that stopped wiping itself fails here.
            watched(&format!("open (sealed_root: {sealed_root})"), || {
                let opened = rt.block_on(async {
                    JsonPlaintext::decrypt_from_with_context(doc.clone(), &cipher, aead())
                        .await
                        .unwrap()
                });
                assert_eq!(opened.value(), &value);
                drop(opened);
            });
        }
        *KEY.lock().unwrap() = None;
    }

    #[test]
    fn a_read_and_an_extraction_leave_no_plaintext_or_key_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(cipher());
        let value = document();
        for sealed_root in [true, false] {
            let doc = sealed(&rt, &cipher, &value, sealed_root);
            let keyset = cipher.default_keyset();
            let path = inner_path();
            let key = rt
                .block_on(async {
                    keyset
                        .json_subtree_key(
                            &path,
                            &options(sealed_root),
                            nonempty!("users").with("profile"),
                        )
                        .await
                })
                .unwrap();
            // The rows as the SQL returns them, built before the watch.
            let rows: Vec<JsonNode> = eql_simulator::json_tree_subtree(&doc, &key.token_bytes())
                .iter()
                .map(|(j, _, d)| {
                    let mut wire =
                        serde_json::to_value(eql_simulator::entry_row(&doc, *j).unwrap()).unwrap();
                    wire["d"] = json!(d);
                    serde_json::from_value(wire).unwrap()
                })
                .collect();
            let read = key.open(rows);
            // Built before the watch, and the opened value dropped inside
            // it, as for the whole document.
            let expected = json!(marked("short"));
            watched(
                &format!("subtree read (sealed_root: {sealed_root})"),
                || {
                    let opened = rt.block_on(async {
                        JsonPlaintext::decrypt_from_with_context(read, &cipher, aead())
                            .await
                            .unwrap()
                    });
                    assert_eq!(opened.value(), &expected);
                    drop(opened);
                },
            );
            let selector = rt
                .block_on(async {
                    keyset
                        .json_selector(&path, nonempty!("users").with("profile"))
                        .await
                })
                .unwrap();
            let (j, _) = eql_simulator::find_by_token(&doc, &key.token_bytes()[0]).unwrap();
            let node = selector.open(eql_simulator::entry_row(&doc, j).unwrap());
            watched(&format!("-> (sealed_root: {sealed_root})"), || {
                let opened = rt.block_on(async {
                    JsonPlaintext::decrypt_from_with_context(node, &cipher, aead())
                        .await
                        .unwrap()
                });
                assert_eq!(opened.value(), &expected);
                drop(opened);
            });
        }
        *KEY.lock().unwrap() = None;
    }

    #[test]
    fn a_containment_needle_leaves_no_plaintext_on_the_heap() {
        let rt = runtime();
        let cipher = rt.block_on(cipher());
        let keyset = cipher.default_keyset();
        // The field as a binding's plan names it, under the index's default
        // options.
        let wire = json!({
            "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                        "target": "JsonSearch"}
        });
        let plan = record::Plan::from_frame_with(
            stack_encrypt::dynamic::frame::serde::to_vec(&wire)
                .unwrap()
                .as_protected_ref(),
            &Documents,
        )
        .unwrap();
        // The needle's text, the path and the value at it are the test's
        // input, built and framed before the watch and alive across it. The
        // path names the marked key, in quotes, and is an owned string.
        let needle = document().to_string();
        let path = format!("$[\"{}\"].inner", marked("key"));
        let short = json!(marked("short")).to_string();
        let inputs = [
            (Op::Contains, object(vec![("json", frame(needle.as_str()))])),
            (
                Op::EqAt,
                object(vec![
                    ("path", frame(path.as_str())),
                    ("json", frame(short.as_str())),
                ]),
            ),
        ];
        for (operator, input) in &inputs {
            let term = watched(&format!("{operator:?} needle"), || {
                rt.block_on(async {
                    query_term(&keyset, &plan, "profile", *operator, input, &Documents)
                        .expect("a document operator")
                        .await
                        .expect("its needle")
                })
            });
            // The operand is the needle the database is sent.
            let stack_encrypt::dynamic::Operand::One(operand) = term.operand() else {
                panic!("{operator:?}: one operand")
            };
            let query: JsonQuery = serde_json::from_slice(operand).expect("a needle");
            drop(query);
        }
        drop((needle, path, short));
    }

    /// A document field's operators through the data plan
    /// (`dynamic::query_term`) and its reads opened against their request
    /// (`dynamic::json_open`) free no block holding plaintext or a data
    /// key: the operator's parsed input and the document built from it,
    /// and each opened value once its text is written.
    #[test]
    fn a_document_fields_operators_and_reads_leave_no_plaintext_or_key_on_the_heap() {
        use base64ct::{Base64, Encoding};
        use stack_encrypt::dynamic::json_open;

        let rt = runtime();
        let cipher = rt.block_on(cipher());
        let keyset = cipher.default_keyset();
        let wire = json!({
            "profile": {"context": ["users", "profile"], "type": "json", "null": "sql",
                        "target": {"name": "JsonSearch", "options": {"ordered": ["$.age", "$.visits[*].at"]}}}
        });
        let plan = record::Plan::from_frame_with(
            stack_encrypt::dynamic::frame::serde::to_vec(&wire)
                .unwrap()
                .as_protected_ref(),
            &Documents,
        )
        .unwrap();

        let mark = marked("operand");
        let quoted = format!("{mark:?}");
        let document = format!(r#"{{{quoted}: [{quoted}], "name": {quoted}}}"#);
        // Every leaf kind, with a literal and a variable carrying the mark.
        let predicate = format!(
            "$.name == {quoted} && $.name != $v && $.age > {quoted} && \
             exists($.visits[*] ? (@.at == $v && @.at < {quoted})) && $.visits[*].at >= $v"
        );
        let vars = format!(r#"{{"v": {quoted}}}"#);
        let inputs = [
            (
                Op::Contains,
                object(vec![("json", frame(document.as_str()))]),
            ),
            (
                Op::EqAt,
                object(vec![
                    ("path", frame("$.name")),
                    ("json", frame(quoted.as_str())),
                ]),
            ),
            (
                Op::GtAt,
                object(vec![
                    ("path", frame("$.age")),
                    ("json", frame(quoted.as_str())),
                ]),
            ),
            (
                Op::BetweenAt,
                object(vec![
                    ("path", frame("$.age")),
                    ("low", frame(quoted.as_str())),
                    ("high", frame(quoted.as_str())),
                ]),
            ),
            (
                Op::ElementMatch,
                object(vec![
                    ("path", frame("$.visits[*]")),
                    (
                        "predicates",
                        frame(vec![
                            object(vec![
                                ("member", frame("at")),
                                ("op", frame("eq")),
                                ("json", frame(quoted.as_str())),
                            ]),
                            object(vec![
                                ("member", frame("at")),
                                ("op", frame("between")),
                                ("low", frame(quoted.as_str())),
                                ("high", frame(quoted.as_str())),
                            ]),
                        ]),
                    ),
                ]),
            ),
            (
                Op::Match,
                object(vec![
                    ("predicate", frame(predicate.as_str())),
                    ("vars", frame(vars.as_str())),
                ]),
            ),
        ];
        for (operator, input) in &inputs {
            let term = watched(&format!("query_term ({operator:?})"), || {
                rt.block_on(async {
                    query_term(&keyset, &plan, "profile", *operator, input, &Documents)
                        .expect("a document operator")
                        .await
                        .expect("its operand")
                })
            });
            drop(term);
        }

        // A stored document, sealed and laid out as the SQL returns its
        // rows, before the watch.
        let value = json!({
            "name": marked("name"),
            "age": 34,
            "visits": [{"at": 3, "place": marked("place")}, {"at": 1}],
        });
        let doc = rt
            .block_on(async {
                keyset
                    .run(
                        json_document::<_, Borrowed>(
                            JsonOptions::new().ordering(["$.age"]).unwrap(),
                        ),
                        &value,
                        context(),
                    )
                    .await
            })
            .unwrap();
        let operand = |operator: Op, path: &str| {
            rt.block_on(async {
                query_term(
                    &keyset,
                    &plan,
                    "profile",
                    operator,
                    object(vec![("path", frame(path))]),
                    &Documents,
                )
                .unwrap()
                .await
                .unwrap()
            })
        };
        let tag =
            |text: &str| -> [u8; 16] { Base64::decode_vec(text).unwrap().try_into().unwrap() };
        let row = |j: usize, d: Option<u64>| {
            let mut wire =
                serde_json::to_value(eql_simulator::entry_row(&doc, j).unwrap()).unwrap();
            if let Some(d) = d {
                wire["d"] = json!(d);
            }
            wire.to_string()
        };
        let stack_encrypt::dynamic::Operand::Text(name) =
            operand(Op::Selector, "$.name").operand().clone()
        else {
            panic!("a selector is text")
        };
        let at = doc
            .entries()
            .iter()
            .position(|entry| entry.selector() == &tag(&name))
            .unwrap();
        let selected = vec![vec![row(at, None)]];
        let stack_encrypt::dynamic::Operand::TextList(tokens) =
            operand(Op::Subtree, "$.visits").operand().clone()
        else {
            panic!("a subtree read's tokens are a text array")
        };
        let tokens: Vec<[u8; 16]> = tokens.iter().map(|t| tag(t)).collect();
        let read = vec![eql_simulator::json_tree_subtree(&doc, &tokens)
            .into_iter()
            .map(|(j, _, d)| row(j, Some(u64::from(d))))
            .collect::<Vec<_>>()];
        for (what, request, rows) in [
            (
                "json_open (selector)",
                object(vec![
                    ("operation", frame("selector")),
                    ("path", frame("$.name")),
                ]),
                selected,
            ),
            (
                "json_open (subtree)",
                object(vec![
                    ("operation", frame("subtree")),
                    ("path", frame("$.visits")),
                ]),
                read,
            ),
        ] {
            let rows = frame(rows);
            let opened = watched(what, || {
                rt.block_on(async {
                    json_open(&keyset, &plan, "profile", &request, &rows, &Documents)
                        .expect("a read")
                        .await
                        .expect("its values")
                })
            });
            assert!(opened
                .frame()
                .as_bytes()
                .windows(MARK.len())
                .any(|window| window == MARK));
        }
        *KEY.lock().unwrap() = None;
    }

    /// The spy sees the data key too: a copy of the key a seal was handed,
    /// freed while watched, fails the watch.
    #[test]
    #[should_panic(expected = "freed with plaintext in them")]
    fn the_spy_sees_a_freed_data_key() {
        let rt = runtime();
        let cipher = rt.block_on(cipher());
        let value = document();
        let _ = sealed(&rt, &cipher, &value, true);
        let key = KEY.lock().unwrap().expect("the seal recorded its key");
        let copy = key.to_vec();
        watched("control (key)", || drop(copy));
    }
}

/// A batch of records sealed and opened through the dynamic path, so every
/// row builds through the batch's row closure (`BatchRows::build`) rather
/// than one record's.
#[test]
fn a_batch_of_records_leaves_no_plaintext_on_the_heap() {
    let rt = runtime();
    let cipher = rt.block_on(common::stack_cipher());
    let keyset = cipher.default_keyset();
    let plan = plan();
    let source = frame(vec![row(), row(), row()]);
    let sealed = watched("record::encrypt (a batch)", || {
        let sealed = rt.block_on(async {
            record::encrypt(&keyset, &source, &plan)
                .unwrap()
                .await
                .unwrap()
        });
        drop(source);
        sealed
    });
    watched("record::decrypt (a batch)", || {
        let opened = rt.block_on(async {
            record::decrypt(&cipher, sealed, &plan, None)
                .unwrap()
                .await
                .unwrap()
        });
        drop(opened);
    });
}
