```rust
use eql_bindings::v4::text::TextEq;
use stack_encrypt::context::label;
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

// The path is a label: the table, then the column.
let email = ciphertext()
    .index(equality())
    .path(label(segment!("users")))
    .path(label(segment!("email")));

let stored: TextEq = email.encrypt("ada@example.com", &keyset).await?.transcode()?;
assert_eq!(stored.i.t, "users");
assert_eq!(stored.i.c, "email");
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```
