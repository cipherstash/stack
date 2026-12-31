//! A record that reads its bind or its partition from a field has a field
//! alone. One record value gives the whole record and the field alone. In
//! the record of the field alone, the caller gives the value that the
//! whole record reads from the field.
use stack_encrypt::context::{
    from_field, label, Given, Labelled, PathSegment, TenantId, UniqueId,
};
use stack_encrypt::encrypt::{
    ciphertext, passthrough, record, Bind, Ciphertext, Declaration as _, FieldAlone, Partition,
    Path, Record, RecordDeclaration as _,
};
use stack_encrypt::segment;

/// The field `email`.
type Email = Path<Ciphertext<String>, PathSegment>;

fn main() {
    let email = ciphertext().of::<String>().path(segment!("email"));

    // A bind read from a field is a bind that the caller gives.
    let accounts = record()
        .path(segment!("accounts"))
        .bind(from_field::<UniqueId<u64>>("id"));
    let _whole = accounts
        .field("id", passthrough().of::<u64>())
        .field("email", email);
    let _: FieldAlone<Bind<Path<Record, PathSegment>, Given<UniqueId<u64>>>, Email> =
        accounts.field_alone(email);

    // A labelled one is a labelled bind that the caller gives.
    let accounts = record()
        .path(segment!("accounts"))
        .bind(label(from_field::<UniqueId<u64>>("id")));
    let _: FieldAlone<Bind<Path<Record, PathSegment>, Labelled<Given<UniqueId<u64>>>>, Email> =
        accounts.field_alone(email);

    // The same for a partition, with a label or not.
    let members = record()
        .path(segment!("members"))
        .partition(from_field::<TenantId<u64>>("tenant"));
    let _: FieldAlone<Partition<Path<Record, PathSegment>, Given<TenantId<u64>>>, Email> =
        members.field_alone(email);
    let members = record()
        .path(segment!("members"))
        .partition(label(from_field::<TenantId<u64>>("tenant")));
    let _: FieldAlone<
        Partition<Path<Record, PathSegment>, Labelled<Given<TenantId<u64>>>>,
        Email,
    > = members.field_alone(email);
}
