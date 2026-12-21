//! Owned conversions over core-owned declarations.

use super::{Decryption, Encryption, IndexSpec, Owned};
use crate::cipher::CipherRef;
use crate::context::{AcceptsContext, AllowsNoContext, ContextInput, ScalarContext};
use crate::KeysetCipher;
use crate::Pending;
use crate::{OpaqueDecode, OpaqueEncode, SealedValue};
use vitaminc_protected::{Controlled, Protected};
use zeroize::Zeroize;

/// A declaration has two forms of one description. The library runs the form
/// that matches how the call passes the plaintext:
///
/// - [`encryption`](Self::encryption) is given the plaintext **by reference**.
///   A declaration composes this form when it takes a field out of a borrowed
///   struct ([`Encryption::project`]). A collection or a plan runs it for each
///   element.
/// - [`owned_encryption`](Self::owned_encryption) is given the plaintext **by
///   value**. [`EncryptInto`] runs this form. By default, it guards the value
///   with [`Protected`], runs the borrowed description over it, and wipes it
///   before the pending request is returned. The value is wiped even when
///   building or running the description fails. A `struct = ..` record
///   overrides this form, field by field ([`Encryption::split`]). It moves
///   the fields it stores in the clear into its output, and guards the
///   fields it seals. A `plaintext = T` record with one field moves the
///   value into that field's owned form. A ciphertext moves the value into
///   the seal, with no copy.
///
/// Neither form is given the cipher and the plaintext together. The source
/// does not need to implement `Clone`.
pub trait EncryptTarget<S: Zeroize>: Sized + 'static {
    /// What the caller must or may supply, independently of declared context.
    type ContextInput: ContextInput;
    /// Describe the encryption over a borrowed plaintext. Key requests wait
    /// until the returned pending request runs.
    fn encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput>
    where
        S: 's;
    /// Describe the encryption over the plaintext by value. This form is
    /// responsible for wiping what it does not move into the output.
    ///
    /// The default guards the whole value, and runs
    /// [`encryption`](Self::encryption) over a borrow of it. So a declaration
    /// that only composes operations over a borrow does not need to implement
    /// this method.
    fn owned_encryption<'s, K: 'static>() -> Encryption<'s, S, Self, K, Self::ContextInput, Owned>
    where
        S: 's,
    {
        Encryption::from_owned_build(
            Self::encryption::<K>().shapes(),
            move |source: S, cipher, context| {
                let guarded = Protected::new(source);
                // The borrowed description takes a plain `&S`, not a
                // protected borrow: a declaration takes a field out of a
                // borrowed struct (`Encryption::project`), and a
                // `ProtectedRef` of a struct cannot lend one of its fields.
                let pending = cipher.run(Self::encryption(), guarded.risky_ref(), context);
                drop(guarded);
                pending
            },
        )
    }
    /// The indexes that this target's terms support, as data. A plan field
    /// typed with this target lets a query use these indexes. The default is
    /// none. That is correct for a ciphertext, and for a record whose fields
    /// have contexts of their own.
    fn indexes() -> Vec<IndexSpec> {
        vec![]
    }
}

/// Declare how stored output recovers plaintext, without performing key I/O.
pub trait DecryptSource<P: Zeroize>: Sized {
    /// The decrypt-side caller requirement, independent of the encrypt side.
    type ContextInput: ContextInput;
    /// Inspect this stored value and describe its opening.
    fn decryption<K: 'static>(self, context: Self::ContextInput) -> Decryption<P, K>;
}

/// Consume plaintext and execute a target declaration through the shared engine.
pub trait EncryptInto: Zeroize + Sized {
    /// Encrypt with explicitly omitted caller context.
    fn encrypt_into<'a, T, K: 'static>(self, cipher: &'a KeysetCipher<'_, K>) -> Pending<'a, T, K>
    where
        T: EncryptTarget<Self>,
        T::ContextInput: AllowsNoContext,
    {
        // The plaintext stays guarded while the declaration is built. It also
        // stays guarded while the omitted context is initialised. Either step
        // can panic, because a record's declaration builds its fields'
        // declarations here. The plaintext must not then be dropped without
        // being wiped. The declaration takes over the guard once both exist.
        let source = Protected::new(self);
        let description = T::owned_encryption();
        let context = T::ContextInput::omitted();
        cipher.run(description, source.risky_unwrap(), context)
    }

    /// Encrypt with a supplied context, without manually wrapping its presence.
    fn encrypt_into_with_context<'a, T, K: 'static>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        context: impl Into<<T::ContextInput as AcceptsContext>::Value>,
    ) -> Pending<'a, T, K>
    where
        T: EncryptTarget<Self>,
        T::ContextInput: AcceptsContext,
    {
        // The plaintext stays guarded while the caller's context is converted.
        // It also stays guarded while the declaration is built. Either step
        // can panic. If one does, the plaintext must not be dropped without being
        // wiped. The declaration takes over the guard once both exist.
        let source = Protected::new(self);
        let context = T::ContextInput::supplied(context.into());
        let description = T::owned_encryption();
        cipher.run(description, source.risky_unwrap(), context)
    }
}
impl<S: Zeroize> EncryptInto for S {}

/// Construct owned plaintext from a declared encrypted source.
///
/// **Decrypt a record into a [`Protected`].** A `Zeroize` bound does not make
/// a returned value wipe itself when it is dropped, and the plaintext of a
/// derived `struct = ..` record cannot implement `ZeroizeOnDrop` at all. A
/// derived record implements `DecryptSource<Protected<P>>` as well, so
/// `Protected::<P>::decrypt_from(record, &cipher)` returns a value that is
/// wiped when it is dropped. A bare `P` must be wiped by the caller.
pub trait DecryptFrom: Zeroize + Sized + 'static {
    /// Decrypt with explicitly omitted caller context.
    fn decrypt_from<'a, S, K: 'static>(
        source: S,
        cipher: impl Into<CipherRef<'a, K>>,
    ) -> Pending<'a, Self, K>
    where
        S: DecryptSource<Self>,
        S::ContextInput: AllowsNoContext,
    {
        source
            .decryption(S::ContextInput::omitted())
            .open_in(cipher)
            .wiping()
    }

    /// Decrypt with the context supplied at encryption.
    fn decrypt_from_with_context<'a, S, K: 'static>(
        source: S,
        cipher: impl Into<CipherRef<'a, K>>,
        context: impl Into<<S::ContextInput as AcceptsContext>::Value>,
    ) -> Pending<'a, Self, K>
    where
        S: DecryptSource<Self>,
        S::ContextInput: AcceptsContext,
    {
        source
            .decryption(S::ContextInput::supplied(context.into()))
            .open_in(cipher)
            .wiping()
    }
}
impl<P: Zeroize + 'static> DecryptFrom for P {}

impl<K: 'static> KeysetCipher<'_, K> {
    /// Consume and encrypt a scalar as one opaque ciphertext with empty context.
    /// The owned source is wiped before this returns the batched pending request.
    ///
    /// # Errors
    /// Awaiting reports encoding, provider or encryption failures.
    pub fn encrypt<S: OpaqueEncode>(&self, value: S) -> Pending<'_, SealedValue, K> {
        value.encrypt_into(self)
    }
    /// Consume and encrypt a scalar, authenticating the supplied context.
    /// Context conversion preserves the existing canonical AAD encoding.
    ///
    /// # Errors
    /// Awaiting reports invalid descriptors, encoding, provider or encryption failures.
    pub fn encrypt_with_context<'c, S: OpaqueEncode>(
        &self,
        value: S,
        context: impl crate::IntoContext<'c>,
    ) -> Pending<'_, SealedValue, K> {
        value.encrypt_into_with_context(self, context)
    }
    /// Open a scalar sealed with empty context, constrained to this keyset.
    /// The caller owns and is responsible for wiping the returned plaintext.
    /// To have it wiped on drop, decrypt into a `Protected`:
    /// `keyset.decrypt::<Protected<String>>(ciphertext)`.
    ///
    /// # Errors
    /// Refuses foreign keysets before retrieval; also reports provider,
    /// authentication and plaintext type errors.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, Controlled, Protected, SealedValue, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let keyset = cipher.default_keyset();
    /// let stored: SealedValue = keyset.encrypt(String::from("sk_live_1234")).await?;
    ///
    /// let api_key: Protected<String> = keyset
    ///     .decrypt(stored)
    ///     .audit(
    ///         AuditMetadata::new()
    ///             .with("purpose", "list issues")
    ///             .with("request_id", "req_01J9Z3"),
    ///     )
    ///     .await?;
    /// assert_eq!(api_key.risky_ref(), "sk_live_1234");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    pub fn decrypt<P: OpaqueDecode>(&self, ciphertext: SealedValue) -> Pending<'_, P, K> {
        P::decrypt_from(ciphertext, self)
    }
    /// Open a scalar under the same context used when encrypting it.
    ///
    /// # Errors
    /// Refuses foreign keysets before retrieval; wrong context or altered
    /// ciphertext fails authentication. Provider and type errors propagate.
    ///
    /// # Audit metadata
    ///
    /// ZeroKMS logs every key request with the identity that made it. To
    /// provide additional context for the audit log, call `.audit(..)`
    /// before you await the result. `.audit(..)` takes an
    /// [`AuditMetadata`](crate::AuditMetadata): facts about the call, such
    /// as its purpose or a request id.
    ///
    /// ```
    /// use stack_encrypt::{AuditMetadata, SealedValue, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let keyset = cipher.default_keyset();
    /// let stored: SealedValue = keyset.encrypt_with_context(42i64, "users/age").await?;
    ///
    /// let age: i64 = keyset
    ///     .decrypt_with_context(stored, "users/age")
    ///     .audit(AuditMetadata::new().with("purpose", "profile page"))
    ///     .await?;
    /// assert_eq!(age, 42);
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    ///
    /// ZeroKMS records the facts as given and does not verify them. The
    /// decrypt does not need them. The facts can differ from those sent
    /// with the encrypt. ZeroKMS writes the facts to its logs, so do not
    /// send plaintext or secrets.
    pub fn decrypt_with_context<'c, P: OpaqueDecode>(
        &self,
        ciphertext: SealedValue,
        context: impl crate::IntoContext<'c>,
    ) -> Pending<'_, P, K> {
        P::decrypt_from_with_context(ciphertext, self, ScalarContext::from(context))
    }
}
