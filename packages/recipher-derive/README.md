# recipher-derive

Derive macros for [`recipher-aead`](https://docs.rs/recipher-aead):
`Encrypt` and `Decrypt`, with the `aead` attribute.

`recipher-aead` re-exports both macros. Depend on that crate, not on this
one:

```sh
cargo add recipher-aead
```

```rust
use recipher_aead::{Decrypt, Encrypt};

#[derive(Encrypt, Decrypt)]
struct User {
    name: String,
    age: u32,
}
```

`#[derive(Encrypt)]` walks a struct into a sink as a map with one entry per
field. `#[derive(Decrypt)]` builds the struct back from that map. The
[crate documentation](https://docs.rs/recipher-derive) describes the wire
shape and every attribute.

The generated code names `::recipher_aead`. To use the macros through a
re-export, name its path with `#[aead(crate = "...")]`.

Requires Rust 1.89.0 or later.

## License

MIT. See [LICENSE](LICENSE).
