```rust
use eql_bindings::v4::text::TextEq;
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::sealed::Reader as _;
use stack_encrypt::{segment, StackCipher};

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# #[cfg(any())]
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let keyset = cipher.default_keyset();

// The path is a label: the table, then the column. The partition of the
// tenant is a label too.
let email = ciphertext()
    .index(equality())
    .path(label(segment!("users")))
    .path(label(segment!("email")))
    .partition(label(TenantId(42u64)));

let stored: TextEq = email.encrypt("ada@example.com", &keyset).await?.transcode()?;
assert_eq!(stored.i.t, "users");
assert_eq!(stored.i.c, "email");
// The label of the partition is stored in `l`.
assert_eq!(stored.l.keys().collect::<Vec<_>>(), ["tenant_id"]);

// The same declaration opens the `TextEq` that it stored.
let opened: String = email.decrypt(stored.transcode()?, &cipher).await?;
assert_eq!(opened, "ada@example.com");
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```
