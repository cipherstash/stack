# Supply-chain checks for the recipher-aead crates

This directory holds the `cargo deny` config and the `cargo vet` store for
`recipher-aead`, `recipher-frame`, `recipher-derive`,
`recipher-normalize`, `vitaminc-prf` and `vitaminc-ore`, and their dependency
graph **only**. Nothing here checks the rest of the root
workspace; that is #1842.

CI runs both in `.github/workflows/supply-chain-recipher-aead.yml`, on pull
requests that change the six crates, `Cargo.lock`, `Cargo.toml` or this
directory. `cargo deny` also runs nightly, for advisories published against
versions already in the lockfile.

- `deny.toml`: advisories, yanked versions, licences, sources, and the crates
  allowed a build script.
- `config.toml`, `audits.toml`, `imports.lock`: the `cargo vet` store. It
  started as `cipherstash/vitaminc`'s, with its audits and imported
  registries. The policies name every root workspace member, because cargo
  vet checks policies against the whole workspace before it applies the
  filter; naming one does not vet it. The six crates' policies set
  `criteria = "safe-to-deploy"`: they are not roots of the workspace graph
  (stack-encrypt depends on them), and once the filter drops their
  dependents nothing else would require more than `safe-to-run` of their
  runtime dependencies. The thin crates, `vitaminc-aead` and
  `vitaminc-normalize` (the old names), are root workspace members too,
  so they have policies. Each only re-exports a renamed crate, and the filter drops
  them.
- `filter-graph`: the `--filter-graph` expression that drops every other
  root workspace member, so the graph vetted is the six crates and their
  dependencies.

## Commands

From the repository root:

```sh
# cargo deny, one crate at a time
cargo deny --locked --config supply-chain/recipher-aead/deny.toml \
  --manifest-path packages/recipher-aead/Cargo.toml check

# cargo vet
cargo vet --locked --store-path supply-chain/recipher-aead \
  --filter-graph "$(cat supply-chain/recipher-aead/filter-graph)"
```

`cargo vet regenerate` and `cargo vet prune` refuse `--filter-graph`. Edit
exemptions by hand, then run the `cargo vet` command above without
`--locked`, which also refreshes `imports.lock`.

## When `cargo vet` fails

A version moved and the store does not cover it.

1. Run the `cargo vet` command above without `--locked`. If it passes and the
   only change is to `imports.lock`, a trusted registry already audits the
   version: commit `imports.lock`.
2. Otherwise nobody has read the delta. Read it with
   `cargo vet diff --store-path supply-chain/recipher-aead <crate> <old> <new>`
   and record it with
   `cargo vet certify --store-path supply-chain/recipher-aead <crate> <old> <new>`.
   A subcommand refuses `--store-path` before its name, so the option goes
   after it. Then run the `cargo vet` command above without `--locked`, and
   check the diff of `config.toml` as well as `audits.toml`.
   An exemption instead of an audit is a decision for the reviewer of the
   pull request, not a way to make the check pass.
