//! A label of borrowed text is not read back: a value that is read back
//! owns its text.

use stack_encrypt::context::TenantId;
use stack_encrypt::output::DeserializeLabel;
use stack_encrypt::NonEmpty;

fn read_back<LABEL: DeserializeLabel>() {}

fn main() {
    read_back::<TenantId<NonEmpty<&'static str>>>();
}
