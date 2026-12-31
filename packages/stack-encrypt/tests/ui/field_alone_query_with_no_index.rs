//! A field alone answers the queries of the indexes of its field. The
//! email has an equality index and no order index, so it has no query of
//! `op::Gt`.
//!
//! The age has no index at all, so it has no query of any operator. For
//! the age, the error is E0599: "the method `query` exists ... but its
//! trait bounds were not satisfied".
use stack_encrypt::op;

#[path = "support/users.rs"]
mod users;
use users::EncryptedUser;

fn main() {
    let _query = EncryptedUser::EMAIL.query::<op::Gt>();
    let _query = EncryptedUser::AGE.query::<op::Eq>();
}
