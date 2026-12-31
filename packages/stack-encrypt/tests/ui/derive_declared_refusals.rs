//! The refusals of the attributes `path`, `partition`, and `bind` on a
//! stored struct. Each one says what to write.
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

type StoredError = ();

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = ["users", "note"])]
struct TwoSegments {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = users)]
struct PathThatIsNotText {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", bind(UniqueId<u64> = field(id)))]
struct BindReadFromAField {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", bind(UniqueId<u64> = field("id")))]
struct BindReadFromAFieldByText {
    sealed: SealedValue,
}

const TENANT: u64 = 7;

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", partition(TenantId<u64> = TENANT))]
struct PartitionOfAConstant {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", partition(TenantId<String> = "acme"))]
struct PartitionOfAString {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", bind(field = "id"))]
struct BindInTheGrammarOfTheOlderDerive {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", partition(label))]
struct PartitionWithNoKind {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(path = "users", bind(UniqueId<u64>), bind(UniqueId<u128>))]
struct TwoBinds {
    sealed: SealedValue,
}

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = StoredError)]
#[stash(partition(TenantId<u64>))]
struct PartitionWithNoPath {
    sealed: SealedValue,
}

fn main() {}
