//! [`FieldQuery`], the query of one field of a stored record.

use core::marker::PhantomData;

use crate::__private::PrivateTrait;
use crate::encrypt::{EncryptCall, EncryptionDeclaration, Encrypts, IntoDeclaration, Queries};
use crate::field_reference::QueryInput;
use crate::op::Operator;
use crate::output::NoCiphertext;
use crate::query::{DeclaredQuery, Satisfies};
use crate::KeysetCipher;

/// The query of the operator `OP` of one field of a stored record.
/// [`FieldReference::query`](crate::output::stored::FieldReference::query)
/// returns it.
///
/// `DECLARATION` is the declaration of the field alone. `STORED` is the
/// stored type of the field. It is the query of a field, and not the query
/// of its declaration, so it keeps the stored type of the field.
///
/// A query encrypts a value in two ways:
///
/// - [`encrypt_with`](crate::KeysetCipher::encrypt_with) encrypts it into
///   the query struct that `STORED` satisfies for `OP` ([`Satisfies`]).
///   The query struct states the plaintext of its query, and which terms
///   the query derives ([`DeclaredQuery`]). A value of a plaintext that
///   the query struct does not state does not compile.
/// - [`encrypt`](Self::encrypt) encrypts it into a
///   [`StackCipherText`](crate::StackCipherText), with the term of the
///   index that answers `OP`.
///
/// A query is not a declaration. So it goes into no call but these two.
///
/// [`stack_encrypt::field_reference::FieldQuery`](crate::field_reference::FieldQuery)
/// is another type. It is the field query of the older interface.
pub struct FieldQuery<DECLARATION, STORED, OP> {
    /// The declaration of the field alone.
    field: DECLARATION,
    /// The stored type of the field, and the operator.
    operator: PhantomData<fn() -> (STORED, OP)>,
}

impl<DECLARATION, STORED, OP> FieldQuery<DECLARATION, STORED, OP> {
    /// The query of the field whose declaration alone is `field`.
    pub(crate) fn new(field: DECLARATION) -> Self {
        Self {
            field,
            operator: PhantomData,
        }
    }
}

impl<DECLARATION, STORED, OP> PrivateTrait for FieldQuery<DECLARATION, STORED, OP> {}

impl<DECLARATION, STORED, OP> FieldQuery<DECLARATION, STORED, OP>
where
    OP: Operator,
    DECLARATION: Queries<OP>,
{
    /// Encrypts `value` under the query of the field for `OP`, into a
    /// [`StackCipherText`](crate::StackCipherText).
    ///
    /// It is [`encrypt`](crate::encrypt::EncryptionDeclaration::encrypt) of
    /// the query of the declaration of the field. So
    /// [`typed`](EncryptCall::typed) gives the
    /// [`EncryptedQuery`](crate::output::EncryptedQuery) of the query.
    pub fn encrypt<'a, V, K>(
        self,
        value: V,
        cipher: &'a KeysetCipher<'_, K>,
    ) -> EncryptCall<'a, DECLARATION::Query, K, DECLARATION::GivenPartitions, ()>
    where
        DECLARATION::Query: EncryptionDeclaration + Encrypts<V>,
        K: 'static,
    {
        self.field.into_query().encrypt(value, cipher)
    }
}

/// A query encrypts a `V` into the query struct `OUT` that the stored type
/// of the field satisfies for `OP`. The query struct states the
/// declaration of its query for the owned type of `V`, from the
/// declaration of the field. So `OUT` states the plaintext of the query,
/// and `V` picks the impl.
impl<DECLARATION, STORED, OP, OUT, V> IntoDeclaration<OUT, V>
    for FieldQuery<DECLARATION, STORED, OP>
where
    OP: Operator,
    DECLARATION: Queries<OP>,
    V: QueryInput,
    STORED: Satisfies<OP, OUT>,
    OUT: DeclaredQuery<DECLARATION, OP, V::Value>,
{
    type Leaf = NoCiphertext;
    type Declaration = <OUT as DeclaredQuery<DECLARATION, OP, V::Value>>::Declaration;

    fn into_declaration(self) -> OUT::Declaration {
        <OUT as DeclaredQuery<DECLARATION, OP, V::Value>>::declaration(self.field)
    }
}
