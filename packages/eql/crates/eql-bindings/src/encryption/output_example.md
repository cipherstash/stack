The column `users`, `email`, in the partition of tenant 42, stores a
`TextEq`. The same declaration opens it:

```
use eql_bindings::encryption::IntoOutput as _;
use eql_bindings::v4::text::TextEq;
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _, EncryptionDeclaration as _};
use stack_encrypt::output::Reader as _;
use stack_encrypt::{segment, StackCipher};

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# // Stack Encrypt's `http` feature, which this call needs, is off here.
# #[cfg(any())]
# async fn with_zerokms() -> Result<(), Box<dyn std::error::Error>> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let email = || {
    ciphertext()
        .of::<String>()
        .index(equality())
        .path(label(segment!("users")))
        .path(label(segment!("email")))
        .partition(label(TenantId(42u64)))
};

let stored: TextEq = email()
    .encrypt("ada@example.com", &cipher.default_keyset())
    .typed()
    .await?
    .transcode()?;
assert_eq!(
    (stored.i.t.as_str(), stored.i.c.as_str()),
    ("users", "email"),
    "`i` should be the labelled path: the table, then the column"
);
assert_eq!(
    serde_json::to_value(&stored.l)?,
    serde_json::json!({ "tenant_id": 42 }),
    "`l` should have the tenant of the partition, as a JSON number"
);
// INSERT ... VALUES ($1::public.eql_v4_text_eq), binding sqlx::types::Json(&stored)

let opened: String = email().decrypt_typed(stored.into_output()?, &cipher).await?;
assert_eq!(opened, "ada@example.com", "the declaration should open the value that it stored");
# Ok::<(), Box<dyn std::error::Error>>(())
# }).unwrap();
```
