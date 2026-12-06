# CipherStash Stack — Claude Code

The project instructions for this repo live in `AGENTS.md`, shared by every agent
that works here. It is imported below rather than duplicated, so there is exactly
one source of truth.

@AGENTS.md

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues for `cipherstash/stack`. See
`docs/agents/issue-tracker.md`.

### Triage labels

Use the five default triage labels. See `docs/agents/triage-labels.md`.

### Domain docs

Use a multi-context layout rooted at `CONTEXT-MAP.md`, with package-specific
`CONTEXT.md` files added as needed. See `docs/agents/domain.md`.

## Before you finish

Three rules from `AGENTS.md` are the ones most often missed. They are repeated
here because each fails silently — nothing in CI catches any of them:

1. **Check the skills.** If you changed a package's public API, the CLI command
   surface, or a user-facing workflow, update the affected `skills/*/SKILL.md` in
   the same PR. These files ship inside the `stash` npm tarball and get copied
   into customer repos, so drift becomes wrong guidance in someone else's
   codebase. See "Agent Skills — these ship to customers".

2. **Add a changeset** when the change affects a published package's surface —
   including a skills-only change, since `skills/` ships in the `stash` tarball.

3. **Check the vitaminc skill.** Read `.claude/skills/vitaminc/SKILL.md` if
   you wrote or changed Rust that holds a key, a token, a plaintext or another
   secret. Check the change against it, and against the two rules that the
   "vitaminc" section of `AGENTS.md` adds. For example, a type with a secret in
   it derives `OpaqueDebug`. It never has `Debug` written by hand to hide a
   value.

## Package-specific notes

`languages/typescript/packages/cli` has its own `AGENTS.md` covering the two Vitest configs (unit vs.
the pty-driven e2e suite) and when each needs to run. Read it before touching
`languages/typescript/packages/cli/src/bin/main.ts`, `languages/typescript/packages/cli/src/messages.ts`, or the command
registry at `languages/typescript/packages/cli/src/cli/registry.ts`.
