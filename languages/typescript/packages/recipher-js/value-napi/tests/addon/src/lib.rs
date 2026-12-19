//! The test language binding the Node suites load. It has the bridge's
//! walk and build, and the ciphertext projection. It encrypts with Stack
//! Encrypt's cipher over an in-memory key source. So every row of the ADR
//! 0001 section 6 mapping encrypts and decrypts inside a live Node.

use std::future::IntoFuture;
use std::sync::OnceLock;

use napi::bindgen_prelude::{AsyncTask, Buffer, FnArgs, JsObjectValue, JsValue, Object, Unknown};
use napi::{Env, Error, Result, Status, Task};
use napi_derive::napi;
use recipher_aead::plaintext::{AnySink, TakesScalar};
use recipher_aead::{
    to_frame, CipherText, Encrypt, EncryptNull, EncryptRef, Float, Frame, Int, Logical, MapSink,
    Node, OwnedFrame, PassthroughFrame, Physical, SeqSink, TimeUnit,
};
use recipher_value_napi::{JsBuilder, JsCipherText, JsRef, Refusal, Wrapper, Wrappers};
use stack_encrypt::kms::FakeDataKeySource;
use stack_encrypt::{SealedValue, StackCipher, StackCipherText};
use vitaminc_protected::Controlled;

/// The wrapper classes, exported so JavaScript can make instances with
/// their static `from(text)`. The factory `from` calls returns
/// `{ value: instance }`, or `{ code, message }` for a refusal, since this
/// addon has no `Result` class.
#[napi(module_exports)]
fn init(mut exports: Object<'_>, env: Env) -> Result<()> {
    let wrappers = Wrappers::exports(&env)?;
    for name in ["RcDate", "RcTimestamp", "RcDecimal", "RcUuid"] {
        exports.set_named_property(name, wrappers.get_named_property::<Unknown>(name)?)?;
    }
    let from = env
        .create_function_from_closure::<FnArgs<(String, Unknown<'_>)>, napi::sys::napi_value, _>(
            "from",
            |call| {
                let env = &*call.env;
                let name: String = call.get(0)?;
                let text: Unknown<'_> = call.get(1)?;
                let wrapper = Wrapper::from_class_name(&name)
                    .ok_or_else(|| Error::new(Status::InvalidArg, "not a wrapper class"))?;
                let mut out = Object::new(env)?;
                match Wrappers::get(env)?.from_text(wrapper, text)? {
                    Ok(instance) => out.set_named_property("value", instance)?,
                    Err(refusal) => {
                        out.set_named_property("code", refusal_code(&refusal))?;
                        out.set_named_property("message", refusal.to_string())?;
                    }
                }
                Ok(out.raw())
            },
        )?;
    Wrappers::get(&env)?.install_from(from.to_unknown())?;
    Ok(())
}

/// Tries to install a second factory, one that returns `"replaced"`.
/// Returns whether it was installed: the first factory must be kept.
#[napi]
pub fn install_second_factory(env: Env) -> Result<bool> {
    let other = env
        .create_function_from_closure::<FnArgs<(String, Unknown<'_>)>, &str, _>("from", |_| {
            Ok("replaced")
        })?;
    Wrappers::get(&env)?.install_from(other.to_unknown())
}

/// A new instance of the wrapper class `name` holding `text`, with no check
/// of the text, as a decrypt builds one. The suites use it to make
/// instances whose text `encode` must refuse.
#[napi]
pub fn make_wrapper<'e>(env: &'e Env, name: String, text: String) -> Result<Unknown<'e>> {
    let wrapper = Wrapper::from_class_name(&name)
        .ok_or_else(|| Error::new(Status::InvalidArg, "not a wrapper class"))?;
    Wrappers::get(env)?.construct(wrapper, &text)
}

/// Take the environment's instance data for the addon itself, as an addon
/// author may: the binding must not depend on that slot.
#[napi]
pub fn claim_instance_data(env: Env) -> Result<()> {
    struct Mine;
    env.set_instance_data(Mine, (), |_| {})
}

/// The one cipher of this process. Its key source keeps every data key it
/// generates in memory, so a value encrypted in one call decrypts in
/// another.
fn cipher() -> Result<&'static StackCipher<FakeDataKeySource>> {
    static CIPHER: OnceLock<StackCipher<FakeDataKeySource>> = OnceLock::new();
    if let Some(cipher) = CIPHER.get() {
        return Ok(cipher);
    }
    let built =
        futures::executor::block_on(StackCipher::builder().kms(FakeDataKeySource::new()).init())
            .map_err(|_| Error::new(Status::GenericFailure, "cipher"))?;
    Ok(CIPHER.get_or_init(|| built))
}

/// Encrypt a frame under `aad` with the default keyset.
fn encrypt_frame(frame: Frame<'_>, aad: &str) -> Result<Node<Vec<u8>>> {
    let keyset = cipher()?.default_keyset();
    let sealed = futures::executor::block_on(keyset.encrypt_tree(frame, aad).into_future())
        .map_err(|error| Error::new(Status::GenericFailure, format!("encrypt: {error}")))?;
    Ok(leaf_bytes(sealed))
}

/// Decrypt a ciphertext under `aad` into a `T`. A leaf that does not
/// authenticate is "cipher failed".
fn decrypt<T: stack_encrypt::Decrypt>(ct: Ct, aad: &str) -> Result<T> {
    let tree = sealed_values(ct.0)?;
    futures::executor::block_on(cipher()?.decrypt(tree, aad).into_future()).map_err(|error| {
        match error {
            stack_encrypt::Error::Aead => {
                Error::new(Status::GenericFailure, "decrypt: cipher failed")
            }
            other => Error::new(Status::InvalidArg, format!("decrypt: {other}")),
        }
    })
}

/// Each sealed value of a tree as its bytes. The projection carries bytes.
fn leaf_bytes(node: StackCipherText) -> Node<Vec<u8>> {
    match node {
        CipherText::Single(leaf) => CipherText::Single(leaf.to_bytes()),
        CipherText::EmptySequence(leaf) => CipherText::EmptySequence(leaf.to_bytes()),
        CipherText::EmptyMap(leaf) => CipherText::EmptyMap(leaf.to_bytes()),
        CipherText::Sequence(items) => {
            CipherText::Sequence(items.into_iter().map(leaf_bytes).collect())
        }
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(key, node)| (key, leaf_bytes(node)))
                .collect(),
        ),
        CipherText::Passthrough(payload) => CipherText::Passthrough(payload),
        CipherText::Term(term) => CipherText::Term(term),
        CipherText::Label(label) => CipherText::Label(label),
    }
}

/// The reverse of [`leaf_bytes`]. Bytes that are not a sealed value are
/// refused.
fn sealed_values(node: Node<Vec<u8>>) -> Result<StackCipherText> {
    let leaf = |bytes: Vec<u8>| {
        SealedValue::from_bytes(&bytes)
            .map_err(|_| Error::new(Status::InvalidArg, "decrypt: not a sealed value"))
    };
    Ok(match node {
        CipherText::Single(bytes) => CipherText::Single(leaf(bytes)?),
        CipherText::EmptySequence(bytes) => CipherText::EmptySequence(leaf(bytes)?),
        CipherText::EmptyMap(bytes) => CipherText::EmptyMap(leaf(bytes)?),
        CipherText::Sequence(items) => CipherText::Sequence(
            items
                .into_iter()
                .map(sealed_values)
                .collect::<Result<_>>()?,
        ),
        CipherText::Map(entries) => CipherText::Map(
            entries
                .into_iter()
                .map(|(key, node)| Ok((key, sealed_values(node)?)))
                .collect::<Result<_>>()?,
        ),
        CipherText::Passthrough(payload) => CipherText::Passthrough(payload),
        CipherText::Term(term) => CipherText::Term(term),
        CipherText::Label(label) => CipherText::Label(label),
    })
}

type Ct = JsCipherText<Vec<u8>, PassthroughFrame>;

/// Walk a JavaScript value into a frame.
#[napi]
pub fn encode(value: Unknown<'_>) -> Result<Buffer> {
    let frame = JsRef::new(value).to_frame()?;
    Ok(Buffer::from(frame.risky_ref().to_vec()))
}

/// Write a JavaScript value as the text of a JSON document, nested at most
/// `max_depth` levels. A refused value comes back as `{ code, message }`,
/// the refusal's diagnostic code and message. Any other failure throws.
#[napi(ts_return_type = "{ text: string } | { code: string; message: string }")]
pub fn json_text<'e>(env: &'e Env, value: Unknown<'_>, max_depth: u32) -> Result<Object<'e>> {
    let mut out = Object::new(env)?;
    match JsRef::new(value).to_json(max_depth as usize) {
        Ok(text) => {
            let text = std::str::from_utf8(text.risky_ref())
                .map_err(|_| Error::from_reason("JSON text is not UTF-8"))?;
            out.set_named_property("text", text)?;
        }
        Err(fault) => match fault.refusal() {
            Some(refusal) => {
                out.set_named_property("code", refusal_code(&refusal))?;
                out.set_named_property("message", refusal.to_string())?;
            }
            None => return Err(fault.into()),
        },
    }
    Ok(out)
}

fn refusal_code(refusal: &Refusal) -> String {
    use miette::Diagnostic;
    refusal
        .code()
        .map_or_else(String::new, |code| code.to_string())
}

/// Build the JavaScript value of the JSON document `text`. A refused
/// document comes back as `{ code, message }`. Any other failure throws.
#[napi(ts_return_type = "{ value: unknown } | { code: string; message: string }")]
pub fn json_value<'e>(env: &'e Env, text: String) -> Result<Object<'e>> {
    let document: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| Error::from_reason("not JSON text"))?;
    json_built(env, &document)
}

/// Nest `true` inside `levels` JSON containers, then build the document as a
/// JavaScript value. `wrap` names the kind of container: "array" or "object".
/// A parser would refuse the deepest of these documents, so the build's own
/// depth limit applies.
#[napi(ts_return_type = "{ value: unknown } | { code: string; message: string }")]
pub fn json_nested_value<'e>(env: &'e Env, levels: u32, wrap: String) -> Result<Object<'e>> {
    let mut document = serde_json::Value::Bool(true);
    for _ in 0..levels {
        document = match wrap.as_str() {
            "array" => serde_json::Value::Array(vec![document]),
            _ => serde_json::Value::Object([("k".to_owned(), document)].into_iter().collect()),
        };
    }
    json_built(env, &document)
}

/// The JavaScript value of `document` as `{ value }`, or its refusal as
/// `{ code, message }`.
fn json_built<'e>(env: &'e Env, document: &serde_json::Value) -> Result<Object<'e>> {
    let mut out = Object::new(env)?;
    match JsBuilder::build_json(env, document) {
        Ok(value) => out.set_named_property("value", value)?,
        Err(fault) => match fault.refusal() {
            Some(refusal) => {
                out.set_named_property("code", refusal_code(&refusal))?;
                out.set_named_property("message", refusal.to_string())?;
            }
            None => return Err(fault.into()),
        },
    }
    Ok(out)
}

/// napi-rs's own conversion of a JavaScript value to a `serde_json::Value`,
/// as the JSON text of what it read. The bridge does not use it.
#[napi]
pub fn napi_json_text(value: serde_json::Value) -> String {
    value.to_string()
}

/// napi-rs's own conversion of a `serde_json::Value` to a JavaScript value.
/// The bridge uses it for scalars only.
#[napi]
pub fn napi_json_value(text: String) -> Result<serde_json::Value> {
    serde_json::from_str(&text).map_err(|_| Error::from_reason("not JSON text"))
}

/// Walk a JavaScript value and drop the frame, to test the walk alone.
#[napi]
pub fn convert(value: Unknown<'_>) -> Result<()> {
    Ok(JsRef::new(value).to_frame().map(drop)?)
}

/// Build a JavaScript value from a frame.
#[napi]
pub fn decode<'e>(env: &'e Env, bytes: Buffer) -> Result<Unknown<'e>> {
    let frame = Frame::parse(&bytes).map_err(|_| Error::from_reason("frame decode failed"))?;
    Ok(JsBuilder::build(env, frame)?)
}

/// Parse a frame and write it again from its own walk.
#[napi]
pub fn codec_round_trip(bytes: Buffer) -> Result<Buffer> {
    let frame = Frame::parse(&bytes).map_err(|_| Error::from_reason("frame decode failed"))?;
    let written = to_frame(frame).map_err(|_| Error::from_reason("frame encode failed"))?;
    Ok(Buffer::from(written.risky_ref().to_vec()))
}

/// Encrypt a JavaScript value under `aad`. The value is walked into a
/// frame first, so a value the walk refuses throws the walk's own error.
#[napi(ts_return_type = "unknown")]
pub fn encrypt_value(value: Unknown<'_>, aad: String) -> Result<Ct> {
    let frame = JsRef::new(value).to_frame()?;
    let parsed = Frame::parse(frame.risky_ref())
        .map_err(|_| Error::from_reason("the walk wrote no frame"))?;
    Ok(JsCipherText(encrypt_frame(parsed, &aad)?))
}

/// Decrypt a ciphertext into a JavaScript value, built from the frame it
/// decrypts to.
#[napi]
pub fn decrypt_value<'e>(
    env: &'e Env,
    #[napi(ts_arg_type = "unknown")] ct: Ct,
    aad: String,
) -> Result<Unknown<'e>> {
    let opened: OwnedFrame = decrypt(ct, &aad)?;
    Ok(JsBuilder::build(env, opened.frame())?)
}

/// Decrypt a ciphertext as a Rust `Option<String>` and report whether it
/// is `None`: a JavaScript `null` sealed by the binding reads as `None`.
#[napi]
pub fn decrypts_as_none(#[napi(ts_arg_type = "unknown")] ct: Ct, aad: String) -> Result<bool> {
    let value: Option<String> = decrypt(ct, &aad)?;
    Ok(value.is_none())
}

/// Encrypt off the JavaScript thread: the value is snapshotted as a frame
/// here, on the JavaScript thread, and the worker seals the frame with no
/// JavaScript access at all.
pub struct EncryptFrame {
    frame: Option<vitaminc_protected::Buffer>,
    aad: String,
}

impl Task for EncryptFrame {
    type Output = Node<Vec<u8>>;
    type JsValue = Ct;

    fn compute(&mut self) -> Result<Self::Output> {
        let frame = self
            .frame
            .take()
            .ok_or_else(|| Error::from_reason("frame already sealed"))?;
        let parsed = Frame::parse(frame.risky_ref())
            .map_err(|_| Error::from_reason("snapshot is not a frame"))?;
        encrypt_frame(parsed, &self.aad)
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(JsCipherText(output))
    }
}

#[napi(ts_return_type = "Promise<unknown>")]
pub fn encrypt_value_async(value: Unknown<'_>, aad: String) -> Result<AsyncTask<EncryptFrame>> {
    let frame = JsRef::new(value).to_frame()?;
    Ok(AsyncTask::new(EncryptFrame {
        frame: Some(frame),
        aad,
    }))
}

/// A leaf sealed under the given AAD, for ciphertext nodes built here.
fn sealed_leaf(aad: &str) -> Result<Vec<u8>> {
    let keyset = cipher()?.default_keyset();
    match futures::executor::block_on(keyset.encrypt_tree(true, aad).into_future()) {
        Ok(CipherText::Single(leaf)) => Ok(leaf.to_bytes()),
        _ => Err(Error::from_reason("seal")),
    }
}

/// Read a ciphertext node tree into Rust and project it back to JS.
#[napi(ts_return_type = "unknown")]
pub fn ciphertext_round_trip(#[napi(ts_arg_type = "unknown")] ct: Ct) -> Ct {
    ct
}

/// `levels` containers of one `wrap` kind ("array", "object" or
/// "passthrough") around `true`, written as a frame in Rust and built from
/// it, so the build's own depth limit is what applies.
#[napi]
pub fn nested_value<'e>(env: &'e Env, levels: u32, wrap: String) -> Result<Unknown<'e>> {
    let frame = to_frame(Nest {
        levels: levels as usize,
        wrap,
    })
    .map_err(|e| Error::from_reason(format!("frame: {e}")))?;
    let frame = Frame::parse(frame.risky_ref()).map_err(|_| Error::from_reason("frame"))?;
    Ok(JsBuilder::build(env, frame)?)
}

#[derive(Clone)]
struct Nest {
    levels: usize,
    wrap: String,
}

/// Passthrough lends its value, so the nested source walks by reference too.
impl Encrypt for &Nest {
    fn visit<S: AnySink>(self, sink: S) -> std::result::Result<S::Ok, S::Error> {
        self.clone().visit(sink)
    }
}

impl Encrypt for Nest {
    fn visit<S: AnySink>(self, sink: S) -> std::result::Result<S::Ok, S::Error> {
        if self.levels == 0 {
            return sink.scalar(None, Physical::Bool(true));
        }
        let inner = Nest {
            levels: self.levels - 1,
            wrap: self.wrap.clone(),
        };
        match self.wrap.as_str() {
            "array" => {
                let mut seq = sink.seq(Some(1))?;
                inner.visit(seq.element()?)?;
                seq.end()
            }
            "object" => {
                let mut map = sink.map(Some(1))?;
                inner.visit(map.entry("k")?)?;
                map.end()
            }
            _ => inner.visit_ref(sink.passthrough()?),
        }
    }
}

impl EncryptNull for Nest {}

/// `levels` ciphertext containers of one `wrap` kind ("seq" or "map")
/// around one sealed leaf.
#[napi(ts_return_type = "unknown")]
pub fn nested_ciphertext(levels: u32, wrap: String) -> Result<Ct> {
    let mut node = CipherText::Single(sealed_leaf("nested")?);
    for _ in 0..levels {
        node = match wrap.as_str() {
            "seq" => CipherText::Sequence(vec![node]),
            _ => CipherText::Map(vec![("k".into(), node)]),
        };
    }
    Ok(JsCipherText(node))
}

/// `ct_levels` ciphertext sequences around a passthrough node whose payload
/// is `value_levels` arrays around `true`: one tree whose depth spans both.
#[napi(ts_return_type = "unknown")]
pub fn ciphertext_with_payload(ct_levels: u32, value_levels: u32) -> Result<Ct> {
    // Written at the payload's depth, as the encrypt sink writes it, so a
    // payload too deep for the frame's own limit is still a frame here and
    // the projection's limit is what refuses it.
    let payload = recipher_aead::to_frame(Nest {
        levels: value_levels as usize,
        wrap: "array".into(),
    });
    let payload = match payload {
        Ok(frame) => frame.risky_ref().to_vec(),
        // Past the frame writer's bound: hand-write the frame bytes.
        Err(_) => {
            let mut bytes = Vec::new();
            for _ in 0..value_levels {
                bytes.extend_from_slice(&[0xF0, 1, 0, 0, 0]);
            }
            bytes.push(0x03);
            bytes
        }
    };
    let mut node = CipherText::Passthrough(PassthroughFrame(payload));
    for _ in 0..ct_levels {
        node = CipherText::Sequence(vec![node]);
    }
    Ok(JsCipherText(node))
}

/// Read a ciphertext node tree into Rust and drop it, to test reading alone.
#[napi]
pub fn read_ciphertext(#[napi(ts_arg_type = "unknown")] ct: Ct) {
    drop(ct);
}

/// As `read_ciphertext`, for a cipher with no passthrough payload.
#[napi]
pub fn read_unit_ciphertext(#[napi(ts_arg_type = "unknown")] ct: JsCipherText<Vec<u8>, ()>) {
    drop(ct);
}

/// `levels` ciphertext sequences around a passthrough node with no payload.
#[napi(ts_return_type = "unknown")]
pub fn unit_ciphertext(levels: u32) -> JsCipherText<Vec<u8>, ()> {
    let mut node = CipherText::Passthrough(());
    for _ in 0..levels {
        node = CipherText::Sequence(vec![node]);
    }
    JsCipherText(node)
}

/// Every scalar kind the binding can build, each from one `TakesScalar::scalar`
/// call, keyed by name: the inventory `tests/kind_inventory.cjs` checks.
#[napi]
pub fn kind_inventory<'e>(env: &'e Env) -> Result<Object<'e>> {
    let samples: Vec<(&str, Option<Logical>, Physical<'_>)> = vec![
        ("null", None, Physical::Null),
        ("undefined", Some(Logical::Undefined), Physical::Null),
        ("bool", None, Physical::Bool(true)),
        ("int8", None, Physical::Int(Int::I8(i8::MIN))),
        ("uint8", None, Physical::Int(Int::U8(u8::MAX))),
        ("int16", None, Physical::Int(Int::I16(i16::MIN))),
        ("uint16", None, Physical::Int(Int::U16(u16::MAX))),
        ("int32", None, Physical::Int(Int::I32(-32))),
        ("uint32", None, Physical::Int(Int::U32(u32::MAX))),
        ("int64", None, Physical::Int(Int::I64(i64::MIN))),
        ("uint64", None, Physical::Int(Int::U64(u64::MAX))),
        ("int128", None, Physical::Int(Int::I128(i128::MIN))),
        ("uint128", None, Physical::Int(Int::U128(u128::MAX))),
        ("float32", None, Physical::Float(Float::F32(1.5))),
        ("float64", None, Physical::Float(Float::F64(2.5))),
        ("string", None, Physical::Text("hello")),
        ("bytes", None, Physical::Bytes(&[0, 255])),
        ("date", Some(Logical::Date), Physical::Int(Int::I32(19782))),
        (
            "timestamp",
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I64(0)),
        ),
        (
            "timestampMillis",
            Some(Logical::Timestamp(TimeUnit::Millis)),
            Physical::Int(Int::I64(-1)),
        ),
        (
            "timestampMicros",
            Some(Logical::Timestamp(TimeUnit::Micros)),
            Physical::Int(Int::I64(1)),
        ),
        (
            "timestampNanos",
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I64(-1)),
        ),
        (
            "decimal",
            Some(Logical::Decimal { scale: 2 }),
            Physical::Int(Int::I128(150)),
        ),
        (
            "uuid",
            Some(Logical::Uuid),
            Physical::Bytes(&[
                0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17,
                0x40, 0x00,
            ]),
        ),
    ];
    let mut exports = Object::new(env)?;
    for (name, ty, value) in samples {
        let built = JsBuilder::new(env).scalar(ty, value)?;
        exports.set_named_property(name, built)?;
    }
    // Containers and passthrough, built through the whole walk.
    let frame = to_frame(Nest {
        levels: 1,
        wrap: "array".into(),
    })
    .map_err(|_| Error::from_reason("frame"))?;
    let array = JsBuilder::build(
        env,
        Frame::parse(frame.risky_ref()).map_err(|_| Error::from_reason("frame"))?,
    )?;
    exports.set_named_property("array", array)?;
    let frame = to_frame(Nest {
        levels: 1,
        wrap: "object".into(),
    })
    .map_err(|_| Error::from_reason("frame"))?;
    let object = JsBuilder::build(
        env,
        Frame::parse(frame.risky_ref()).map_err(|_| Error::from_reason("frame"))?,
    )?;
    exports.set_named_property("object", object)?;
    let frame = to_frame(Nest {
        levels: 1,
        wrap: "passthrough".into(),
    })
    .map_err(|_| Error::from_reason("frame"))?;
    let passthrough = JsBuilder::build(
        env,
        Frame::parse(frame.risky_ref()).map_err(|_| Error::from_reason("frame"))?,
    )?;
    exports.set_named_property("passthrough", passthrough)?;
    Ok(exports)
}

/// A known logical type over a value it does not admit, sent straight to
/// the build, which must refuse it rather than show the physical value. A
/// frame never gets this far: `Frame::parse` checks what each type admits.
#[napi]
pub fn build_mismatched<'e>(env: &'e Env, case: String) -> Result<Unknown<'e>> {
    let (ty, value) = match case.as_str() {
        "date-over-text" => (Logical::Date, Physical::Text("2024-02-29")),
        "date-out-of-range" => (Logical::Date, Physical::Int(Int::I128(i128::MAX))),
        "timestamp-out-of-range" => (
            Logical::Timestamp(TimeUnit::Nanos),
            Physical::Int(Int::I128(i128::MAX)),
        ),
        "uuid-short" => (Logical::Uuid, Physical::Bytes(&[0; 15])),
        "decimal-scale" => (Logical::Decimal { scale: 29 }, Physical::Int(Int::I128(1))),
        other => return Err(Error::from_reason(format!("no such case: {other}"))),
    };
    Ok(JsBuilder::new(env).scalar(Some(ty), value)?)
}

/// A frame carrying a logical type this binding does not know, to pin that
/// the build refuses it rather than dropping the type.
#[napi]
pub fn unknown_logical_frame() -> Buffer {
    // The `0xF3` envelope: id 200, parameter 0, over an int8 of 7.
    Buffer::from(vec![0xF3, 200, 0, 0x0C, 7])
}
