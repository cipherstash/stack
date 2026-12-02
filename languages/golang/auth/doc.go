// Package auth is the Go binding of the developer profile: the
// directory `stash auth login` writes (~/.cipherstash, or CS_CONFIG_PATH),
// read through the stack-profile crate running unmodified inside a WASI
// guest under wazero (CGO_ENABLED=0), so the on-disk layout is never
// re-derived by hand in Go.
//
// # Shape
//
// A [ProfileStore] is one guest instance over one mounted directory.
// [Resolve] finds the profile directory the way the Rust crate does
// (CS_CONFIG_PATH, then ~/.cipherstash); [Open] takes one;
// [OpenWithoutProfile] mounts nothing, for the access-key and OIDC
// strategies where there is no profile. The guest is given that directory
// and nothing else: no environment, no other path, and no way out through a
// symlink inside it, which the mount refuses to follow. The guest never
// waits on the network: a token operation that needs the token service
// pauses at its request, Go performs it, and the guest carries on with the
// answer. Everything the napi
// binding of stack-profile exposes is a method here, named as in Rust: the
// current workspace ([ProfileStore.CurrentWorkspace],
// [ProfileStore.SetCurrentWorkspace], [ProfileStore.ClearCurrentWorkspace]),
// the workspaces on disk ([ProfileStore.ListWorkspaces]), a store scoped to
// one workspace ([ProfileStore.WorkspaceStore],
// [ProfileStore.CurrentWorkspaceStore]), and the typed reads of the files a
// workspace holds: [ProfileStore.SecretKey] hands out the ZeroKMS client key
// as the opaque [ClientKey] that encrypt.NewCredentials takes,
// [ProfileStore.Token] the stored access token, [ProfileStore.DeviceIdentity]
// the identity the CLI created. [ProfileStore.Close] releases the guest;
// stores scoped from it are closed with it.
//
// For authentication and refresh, use [ProfileStore.AccessKey],
// [ProfileStore.OIDC], [ProfileStore.OIDCWithDetectedWorkspace],
// [ProfileStore.DeviceSession], or [ProfileStore.Auto].
// Each returns a [Strategy], which is what encrypt.NewCredentials takes
// for the bearer token: the only way a token reaches an encrypt client.
// A raw token — [ProfileStore.Token]'s included — cannot be refreshed when
// it expires, and would bypass the cross-process lock a device-session
// refresh holds with the CLI, so encrypt does not accept one. A
// strategy lives in its store's guest, and closing the store closes it. A
// encrypt client given one never closes the strategy or the store:
// both are the caller's, and stay open until the client is closed.
// [OAuth2TokenSource] adapts an existing golang.org/x/oauth2.TokenSource
// into the OIDC provider interface.
//
// Callers of one strategy do not wait for each other. While one caller's
// token is exchanged or refreshed with the token service, another whose
// token still works gets it at once, and one with no usable token waits
// for that exchange rather than starting a second.
//
// An access-key or device-session strategy refreshes its token in the
// background, from a goroutine of its own, between 90 seconds and two
// minutes before the token expires, so no call waits for the token service
// while its token has more than 30 seconds left. A call whose token has
// less left refreshes it, or waits for the refresh already running;
// [WithRefreshFloor] sets that refresh floor. It refreshes only while the
// strategy is in use: a strategy no call has used since its last refresh
// is left alone.
// After a refresh fails, the next attempt waits about a second, doubling
// with each failure up to 30 seconds. Meanwhile a call whose token still works gets it, and
// one whose token has expired fails at once with the failed refresh's
// error rather than asking the service itself. [Strategy.Close] and
// [ProfileStore.Close] stop the goroutine, as does the strategy being
// garbage collected. An OIDC strategy has none: its [OIDCProvider] is asked
// for a JWT on every call, and a timer cannot ask for one. The refresh
// floor does not apply to it: a call inside the 90 seconds before expiry
// refreshes.
//
// A call whose context ends, [Strategy.Token] included, fails with the
// context's error and leaves the store and its strategies open: a request
// cancelled while its token is exchanged or refreshed does not stop the
// encrypt clients that read tokens from the same store. A request to the
// token service is cancelled with its caller, except a device session's
// refresh: the service rotates the refresh token when it answers one, so
// the caller returns at once while the refresh runs on, for up to 10
// seconds, and the store keeps what it sends back for the next call.
// [Strategy.Close] and [ProfileStore.Close] wait for such a refresh. The
// store closes itself, and every later call is [ErrState], only when its
// guest traps or a call into it runs on for 30 seconds after its context
// ended.
//
// A call can run the application's own code: the RoundTripper given to
// [WithRoundTripper], and an [OIDCProvider]. A panic in it reaches the
// caller, as a panic in a net/http handler does, and the store stays open.
// Code that ignores its context is left running when the caller's context
// ends: the call fails with the context's error, the store's next call goes
// ahead, and what the code returns later is discarded. At most four such
// calls are left running for a store; past that a call fails at once with
// [ErrTransport] until one returns. A device session's refresh is waited
// for until the 30-second backstop instead, so the rotated refresh token
// the service sends back is kept; one still running then fails as a
// transport failure.
//
// # Why a second guest
//
// The crypto guest behind encrypt has no filesystem and no
// environment: a bug or compromise inside it cannot read credentials off
// disk. Mounting the profile into it would trade that away, and it is the
// module that handles plaintext and data keys. So the profile lives in its
// own module with its own, smaller blast radius: one directory of
// credentials. ADR-0005 in packages/stack-encrypt/docs/adr records the
// decision and the alternatives.
//
// # What the guest cannot do
//
// WASI preview 1 has no file locking, so the guest takes none. Go holds the
// same cross-process lock as the Rust CLI, on the path [ProfileStore.LockPath]
// names, across each device-session call. The guest re-reads auth.json after
// the lock and saves a rotated token before Go releases it. Creating a device
// identity is native-only in the crate and
// CLI territory; this package only reads one. Files the guest creates are
// mode 0600, which is wazero's create mode rather than the crate's own
// (skipped on wasm32), so a test pins it.
//
// # Memory
//
// The guest's memory holds the client key and the token while a read is
// in flight. It is supplied the way encrypt's is — reserved once so it
// never moves, locked in RAM and excluded from core dumps where the
// platform allows, wiped before release, none of it depending on Close
// running — and [ProfileStore.MemoryLocked] reports whether the lock was
// granted. [RequireLockedMemory] makes a refused lock an error from Open.
package auth
