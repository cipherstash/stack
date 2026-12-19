//! One value or many: the shape of a call that takes one record or a
//! batch of them, and answers in the shape it was asked in.

/// One `T`, or many of them.
///
/// A caller encrypts or decrypts one record, or a batch in one call. Each
/// step of the call keeps that shape, so the result is one record for one
/// record and a batch for a batch.
pub(super) enum OneOrMany<T> {
    /// One value: the call was given one record.
    One(T),
    /// A batch: one value for each record, in the order the caller gave
    /// them. It can be empty.
    Many(Vec<T>),
}
