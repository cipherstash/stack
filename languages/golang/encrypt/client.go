package encrypt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/cipherstash/vitaminc/bindings/go/vcffi"
	"github.com/cipherstash/vitaminc/bindings/go/vcvalue"
)

// Client is one wasm instance holding one ZeroKMS client: its key, its
// default keyset, and the keysets it has loaded since. It is safe for
// concurrent use; the guest runs one call's step at a time, because a wasm
// instance is single-threaded, but never waits on the network inside one:
// a ZeroKMS request is performed between steps, with the client free for
// other callers (see step.go). Close it when done, as with any resource.
//
// A call whose context ends fails with the context's error, and only that
// call: one request's cancellation or deadline never closes the client for
// the others sharing it. A call waiting its turn leaves the queue when its
// context ends; a call waiting on ZeroKMS has its request cancelled, and
// the error matches both the context's error and [ErrTransport].
//
// The client closes itself, and every later call is [ErrState], only when
// the guest's state is unknown. Either the guest trapped, or a call ran on
// long after its caller gave up, which is a bug. Nothing can interrupt
// such a call, so its own caller waits until it returns. Every other
// caller, queued or later, gets [ErrState] at once.
//
// Its key material lives in the guest's linear memory, which this package
// supplies: reserved once so it never moves, locked in RAM and excluded
// from core dumps where the platform allows, and wiped before it is
// released. None of that depends on Close running — no exit path a process
// can take (a signal with no handler, SIGKILL, the OOM killer, a panic on
// another goroutine, os.Exit) runs deferred calls, and none of them is
// where the protection lives. [Client.MemoryLocked] reports whether the
// lock was granted.
type Client struct {
	mu        guest.Lock
	inst      *instance
	transport *transport
	// stuck is how long a call may run on after its context ends before
	// the guest is treated as stuck and the client closed. guest.StuckAfter;
	// tests shorten it.
	stuck time.Duration
	// wedged ends, once, when a step is still running stuck after its
	// caller's context ended (see Client.step); markWedged ends it. The
	// runtime cannot interrupt the step (it is built without
	// WithCloseOnContextDone, see newInstance), and the step holds mu. So
	// every wait an operation makes before its step (a paused slot, its
	// token, mu) also ends when wedged does, and the operation fails with
	// ErrState. The stuck step releases the instance itself if it ever
	// returns.
	wedged     context.Context
	markWedged context.CancelFunc
	// paused bounds the operations that may be paused in the guest at once
	// to its cap (maxPaused): an operation that can reach ZeroKMS takes a
	// slot before its first step and gives it back when it ends, so a
	// caller past the cap waits here for one rather than being refused by
	// the guest.
	paused chan struct{}
	// onYield, when set, runs each time a step pauses to yield rather than
	// to reach ZeroKMS (see step.go), on the caller's goroutine, before the
	// host resumes the step. Only tests set it.
	onYield func()
	// closed refuses further calls: Close ran, or a trapped or stuck call
	// closed the client (see Client.step).
	closed bool
	// released records that the runtime, and the host modules beside it,
	// are freed. It is tracked apart from closed because the two come
	// apart: a trapped call closes the module but leaves the runtime
	// allocated, and Close frees it, so Close does its work even on a
	// client that is already closed. A stuck step frees it itself, once it
	// returns. It is atomic because a Close that finds the client wedged
	// reads it without the lock, which the stuck step holds.
	released atomic.Bool
	def      KeysetID
	// releaseCredentials is the resolved credentials' Close, run at most
	// once (a sync.OnceValue). Release runs it, and so does a Close that
	// finds the client wedged: the stuck step reads only the token it was
	// handed, so the credentials need not wait for it. Nil when they hold
	// nothing open.
	releaseCredentials func() error
	// credentialsLockErr is the resolved credentials' MemoryLockError: the
	// memory the key passed through before it reached this guest, asked
	// live and folded into MemoryLocked so the report covers every guest
	// that held it, as it is now. Nil when the credentials report nothing.
	credentialsLockErr func() error
	// cleanup releases the instance if the Client becomes unreachable
	// without Close: the forgot-to-close case in a running process. It
	// does nothing at process exit, and is not meant to.
	cleanup runtime.Cleanup
}

// NewClient resolves the credentials, instantiates the guest, loads the
// client key into it, and loads the default keyset — one ZeroKMS round trip,
// which is where credentials that resolve but do not work fail: a token that
// cannot be minted or is refused fails here, not at first use. The returned
// client is ready to seal.
//
// With no options it is a working client: the credentials are
// [AutoCredentials], and every other setting has a default. Each
// [ClientOption] changes one.
func NewClient(ctx context.Context, opts ...ClientOption) (_ *Client, err error) {
	var cfg clientOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	rt := cfg.transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	creds := cfg.credentials
	if creds == nil {
		creds = AutoCredentials()
	}
	// Credentials a later WithCredentials replaced are never resolved, but
	// an explicit key in them is still the client's to consume — unless the
	// replacement is the same credentials passed again, whose key is the
	// one this client resolves.
	for _, c := range cfg.superseded {
		if !sameExplicit(c, creds) {
			consumeUnresolved(c)
		}
	}
	// The host-side checks come first: they resolve nothing, and under
	// AutoCredentials resolving means instantiating the credential guest
	// and reading the profile, which a config refused here should not pay
	// for. A refused config still consumes an explicit key, as
	// WithCredentials promises; any other Credentials has not been asked
	// yet, so holds nothing of this client's.
	zerokmsURL, err := zerokmsEndpoint(cfg.zerokmsURL)
	if err == nil && cfg.keysetCacheSize < 0 {
		err = fmt.Errorf("%w: WithKeysetCacheSize must not be negative", ErrEncoding)
	}
	if err == nil {
		err = checkCredentials(creds)
	}
	wasm := cfg.guest
	if err == nil && wasm == nil {
		wasm, err = embeddedGuest()
	}
	if err != nil {
		consumeUnresolved(creds)
		return nil, err
	}
	resolved, err := creds.resolve(ctx, resolveOptions{Transport: rt, RequireLockedMemory: cfg.requireLockedMemory})
	if err != nil {
		// A resolve that fails may still hand back what it built. The key
		// is consumed and what Close holds is released, as on every other
		// path: nothing of the client's outlives a failed NewClient.
		if resolved != nil {
			resolved.ClientKey.Wipe()
			if resolved.Close != nil {
				_ = resolved.Close()
			}
		}
		return nil, err
	}
	if resolved == nil {
		return nil, fmt.Errorf("%w: the credentials resolved to nothing", ErrEncoding)
	}
	// Nil-safe, and a no-op after the wipe on the accepted path.
	defer resolved.ClientKey.Wipe()
	// The credentials are the client's to release once it exists — its
	// Close does, on the paths below as at the end of its life — and until
	// then NewClient's.
	owned := false
	defer func() {
		if err != nil && !owned && resolved.Close != nil {
			_ = resolved.Close()
		}
	}()
	if cfg.requireLockedMemory && resolved.MemoryLockError != nil {
		// The credentials' own guest held the key, and holds the token
		// strategy: under the strict policy its memory must be locked too.
		// AutoCredentials, AccessKeyCredentials, OIDCFederation, and
		// OIDCFederationWithDetectedWorkspace open it strict and cannot get
		// here unlocked; NewCredentials' store is the caller's, opened
		// however the caller chose.
		if lockErr := resolved.MemoryLockError(); lockErr != nil {
			return nil, fmt.Errorf("encrypt: the credentials' memory: %w", lockErr)
		}
	}
	encoded, err := encodeConfig(initConfig{
		clientID:        resolved.ClientID,
		clientKey:       resolved.ClientKey,
		zerokmsURL:      zerokmsURL,
		keysetCacheSize: cfg.keysetCacheSize,
	})
	if err != nil {
		return nil, err
	}
	defer wipe(encoded)
	// The key is consumed: it is in the config buffer now, and the buffer
	// is wiped once the guest has it. Wiping the key here rather than after
	// the init call keeps the exposure to one copy from this point on,
	// whatever the init's outcome.
	resolved.ClientKey.Wipe()

	t := &transport{rt: rt, token: resolved.Token}
	inst, err := newInstance(ctx, wasm, t, guest.PolicyFor(cfg.requireLockedMemory))
	if err != nil {
		return nil, err
	}
	c := newClient(inst, t)
	// From here the credentials are the client's: every exit below goes
	// through its Close, which releases them once, and so does the
	// client's own Close later. That includes a panic in the caller's
	// RoundTripper, which reaches the caller through the init call: a
	// caller that recovers it never gets the client to close.
	if resolved.Close != nil {
		c.releaseCredentials = sync.OnceValue(resolved.Close)
	}
	c.credentialsLockErr = resolved.MemoryLockError
	owned = true
	ready := false
	defer func() {
		if !ready {
			_ = c.Close()
		}
	}()
	out, err := c.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.cipherInit, buf(encoded))
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt: cipher init: %w", err)
	}
	if len(out) != len(KeysetID{}) {
		return nil, fmt.Errorf("%w: cipher init returned %d bytes for the keyset id", ErrInternal, len(out))
	}
	copy(c.def[:], out)
	ready = true
	return c, nil
}

// checkCredentials refuses credentials that were built wrong. Each of these
// checks needs nothing resolved, and this is the only place it is made.
func checkCredentials(creds Credentials) error {
	switch c := creds.(type) {
	case *explicitCredentials:
		if c.token == nil {
			return fmt.Errorf("%w: NewCredentials needs an auth strategy for the token", ErrEncoding)
		}
	case AccessKeyCredentials:
		return c.validate()
	case *AccessKeyCredentials:
		// A nil pointer inside the Credentials interface passes NewClient's
		// nil check. Calling its value method would then panic.
		if c == nil {
			return fmt.Errorf("%w: the credentials are a nil *AccessKeyCredentials", ErrEncoding)
		}
		return c.validate()
	case *OIDCFederationCredentials:
		// As for *AccessKeyCredentials: a nil pointer passes NewClient's
		// nil check.
		if c == nil {
			return errNilOIDCFederation
		}
		if c.key != nil {
			return c.key.validate()
		}
	}
	return nil
}

// sameExplicit reports whether a and b hold the same key from
// construction: the same NewCredentials value, or the same
// ClientKeyFromValues source. It compares the concrete pointers: comparing
// the interfaces would panic on an implementation that is not comparable,
// such as a func type.
func sameExplicit(a, b Credentials) bool {
	x, y := heldKey(a), heldKey(b)
	return x != nil && x == y
}

// consumeUnresolved is what NewClient owes a Credentials it refuses a
// config without asking: NewCredentials and a ClientKeyFromValues source
// hold their key from construction, so it is wiped rather than handed back
// live, and they are marked consumed, so a retry with a corrected config is
// refused with ErrCredentialsConsumed rather than told the wiped values are
// missing. Any other implementation has not been asked, and holds nothing
// of this client's.
func consumeUnresolved(creds Credentials) {
	if held := heldKey(creds); held != nil {
		held.discard()
	}
}

// keyHolder is a value that stores a ZeroKMS client key from the moment it
// is built. The client key is the secret that identifies the application
// to ZeroKMS. It is not a token, a JWT, or an access key. Two kinds of
// value store one: the credentials from [NewCredentials], and a
// [ClientKeyFromValues] source.
//
// NewClient must wipe that key on every path, even one that never reads
// it. A value that reads its key later, from the environment or the
// profile, has no key until then. It is not a keyHolder.
type keyHolder interface {
	// discard wipes the key and marks it used, unless a NewClient has
	// taken the key already. That NewClient owns the key and wipes it.
	discard()
}

// heldKey is the keyHolder in creds: the credentials themselves, or their
// client key source. It is nil when nothing in creds holds a key.
func heldKey(creds Credentials) keyHolder {
	switch c := creds.(type) {
	case *explicitCredentials:
		return c
	case *OIDCFederationCredentials:
		if c == nil {
			return nil
		}
		if holder, ok := c.key.(keyHolder); ok {
			return holder
		}
	}
	return nil
}

// newClient wraps an instance and arms its cleanup. The cleanup takes the
// instance, not the client: a cleanup whose argument reaches its object
// keeps that object alive forever.
func newClient(inst *instance, t *transport) *Client {
	wedged, markWedged := context.WithCancel(context.Background())
	c := &Client{inst: inst, transport: t, stuck: guest.StuckAfter, paused: make(chan struct{}, maxPaused), wedged: wedged, markWedged: markWedged}
	c.cleanup = runtime.AddCleanup(c, func(inst *instance) { _ = inst.release() }, inst)
	return c
}

// MemoryLocked reports whether the memory the client's key material lives
// in — this guest's, where the client key and every loaded index key are,
// and whatever the credentials held it in on the way (auth's
// credential guest, for [AutoCredentials], [AccessKeyCredentials],
// [OIDCFederation], and [OIDCFederationWithDetectedWorkspace]) — is locked
// in RAM and, on
// Linux, excluded from core dumps. False means a lock was refused (on
// Linux, most often RLIMIT_MEMLOCK, which defaults to 64 KiB on many
// hosts) or is not available on this platform, and the client is working
// on with memory the kernel may swap out. Nothing else changes. A
// production checklist should assert this, or set
// [WithRequireLockedMemory] and let NewClient refuse.
// [Client.MemoryLockError] says why.
func (c *Client) MemoryLocked() bool { return c.MemoryLockError() == nil }

// MemoryLockError is why MemoryLocked is false: an error wrapping
// ErrMemoryLock that names what was refused and the limit that refused it,
// for this guest, the credentials' memory, or both. Nil while every one is
// locked.
func (c *Client) MemoryLockError() error {
	var err error
	if lerr := c.inst.mem.LockError(); lerr != nil {
		err = guest.MemoryLockError(lerr)
	}
	if c.credentialsLockErr != nil {
		err = errors.Join(err, c.credentialsLockErr())
	}
	return err
}

// memoryState is the memory's state for a log line: "locked", or the
// refusal. Nothing secret is printed.
func (c *Client) memoryState() string {
	if err := c.MemoryLockError(); err != nil {
		return fmt.Sprintf("unlocked: %v", err)
	}
	return "locked"
}

// String implements fmt.Stringer so that a Client printed with %v or %s
// shows its memory state: "locked", or the refusal. Nothing secret is
// printed. The state is what an operator reading a startup log needs to
// see, and [Client.LogValue] gives it structured form.
func (c *Client) String() string {
	return fmt.Sprintf("encrypt.Client{memory: %s}", c.memoryState())
}

// LogValue implements slog.LogValuer: a group with memory_locked and, when
// false, memory_lock_error.
func (c *Client) LogValue() slog.Value {
	if err := c.MemoryLockError(); err != nil {
		return slog.GroupValue(slog.Bool("memory_locked", false), slog.String("memory_lock_error", err.Error()))
	}
	return slog.GroupValue(slog.Bool("memory_locked", true))
}

// initConfig is what se_cipher_init takes: the resolved credentials' id
// and key, and the settings that reach the guest.
type initConfig struct {
	clientID        string
	clientKey       *ClientKey
	zerokmsURL      string
	keysetCacheSize int
}

// encodeConfig renders the se_cipher_init object. The result holds the
// client key; the caller wipes it, and the key it was read from.
func encodeConfig(cfg initConfig) ([]byte, error) {
	if cfg.clientID == "" || cfg.clientKey.IsZero() {
		return nil, errors.New("encrypt: the credentials' client id and client key are required")
	}
	// The key crosses as text: the guest's config parser takes the hex or
	// base64 form as the CS_CLIENT_KEY variable and secretkey.json hold it.
	// The string is a copy the marshaller reads once — and copies once more
	// into its own scratch before appending — and the encoded buffer that
	// results is what the caller wipes. A string cannot be wiped, and
	// neither can the marshaller's copy; both live until the collector takes
	// them: the copies of the key this package cannot zero, accepted for the
	// length of NewClient. A marshaller that took bytes would remove both.
	fields := vcvalue.Object{
		{Key: "client_id", Value: cfg.clientID},
		{Key: "client_key", Value: string(guest.KeyBytes(cfg.clientKey))},
	}
	if cfg.zerokmsURL != "" {
		fields = append(fields, vcvalue.Field{Key: "zerokms_url", Value: cfg.zerokmsURL})
	}
	if cfg.keysetCacheSize > 0 {
		fields = append(fields, vcvalue.Field{Key: "keyset_cache_size", Value: strconv.Itoa(cfg.keysetCacheSize)})
	}
	return vcffi.Marshal(fields)
}

// Close shuts the guest down — the client key and every loaded index key
// are wiped inside the instance — and releases the runtime and the
// guest's memory, which is wiped on the way out. Idempotent. Every call
// after it fails with ErrState.
//
// It takes no context because it does no I/O and must not be skippable:
// a deferred Close is ordinary resource hygiene, and the memory's
// protection (see [Client]) does not wait on it.
//
// A client closed by a call that ran on after its context ended (see
// [Client]) cannot free its guest while that call runs in the guest's
// memory. Close then releases the credentials and returns [ErrState]
// without waiting for that call. Releasing the credentials can wait for a
// token refresh already sent, as it does on any Close. The call frees the
// guest, wiped, if it ever returns. A Close after that returns nil.
func (c *Client) Close() error {
	if c.mu.AcquireUnless(context.Background(), c.wedged.Done()) != nil {
		return c.closeWedged()
	}
	defer c.mu.Unlock()
	return c.release()
}

// closeWedged is Close on a wedged client. It runs without the lock, which
// the stuck step holds until it returns, and then releases the instance
// itself (see Client.step).
func (c *Client) closeWedged() error {
	if c.released.Load() {
		return nil
	}
	err := fmt.Errorf("%w; the guest is released if the call returns", errStuck)
	if c.releaseCredentials != nil {
		err = errors.Join(err, c.releaseCredentials())
	}
	return err
}

// release is Close's work, under the lock.
func (c *Client) release() error {
	// Idempotency turns on the runtime, not on the client: a client a
	// trapped call already closed has not released its runtime. It is set
	// last, so a Close that reads it without the lock (closeWedged) sees
	// it only once everything is freed.
	if c.released.Load() {
		return nil
	}
	defer c.released.Store(true)
	c.closed = true
	c.cleanup.Stop()
	err := c.inst.release()
	if c.releaseCredentials != nil {
		err = errors.Join(err, c.releaseCredentials())
	}
	return err
}

// Keyset binds the client to one keyset, by name or by id: Rust's
// StackCipher::keyset. No request is made here — Go has no await, so the
// keyset is resolved by the guest on the cipher's first use (and cached),
// which makes a Cipher cheap to make per call, per tenant or per request.
// [Cipher.KeysetID] is the explicit resolution point. A nil selector gives a
// cipher whose every call fails with [ErrEncoding]; the default keyset is
// [Client.DefaultKeyset].
func (c *Client) Keyset(sel KeysetSelector) *Cipher {
	if sel == nil {
		return &Cipher{client: c, keyset: defaultKeyset{}, err: fmt.Errorf("%w: Client.Keyset(nil); the default keyset is Client.DefaultKeyset", ErrEncoding)}
	}
	return &Cipher{client: c, keyset: sel}
}

// DefaultKeyset binds the client to its default keyset — the one a ZeroKMS
// administrator set for this client, which is what naming no keyset
// resolves to: Rust's StackCipher::default_keyset. Loaded at NewClient, so
// using it never touches ZeroKMS. There is no way to redefine it from here;
// which keyset is the default is the server's to say. Any other keyset is
// [Client.Keyset].
func (c *Client) DefaultKeyset() *Cipher { return &Cipher{client: c, keyset: defaultKeyset{}} }

// resolveKeyset asks the guest for a selector's keyset id: the first use
// of a name or id on this client is one ZeroKMS round trip, later uses
// come from the guest's cache. The default keyset never makes a request.
func (c *Client) resolveKeyset(ctx context.Context, sel KeysetSelector) (KeysetID, error) {
	encoded, err := vcffi.Marshal(sel.selector())
	if err != nil {
		return KeysetID{}, err
	}
	out, err := c.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.keyset, buf(encoded))
	})
	if err != nil {
		return KeysetID{}, err
	}
	var id KeysetID
	if len(out) != len(id) {
		return id, fmt.Errorf("%w: se_keyset returned %d bytes", ErrInternal, len(out))
	}
	copy(id[:], out)
	return id, nil
}

// maxPaused is the most operations the guest holds paused at once: MAX_OPEN
// in stack-guest-abi's step module. One more is refused there, so the
// client never starts more than this many operations that can pause.
const maxPaused = 64

// call runs an operation that never reaches ZeroKMS (a plan check, the
// catalog, a verify): the step loop with no token to fetch.
func (c *Client) call(ctx context.Context, f stepFunc) ([]byte, error) {
	return c.drive(ctx, false, f)
}

// callKMS runs an operation that can reach ZeroKMS: the step loop, with a
// token fetched before its first step.
func (c *Client) callKMS(ctx context.Context, f stepFunc) ([]byte, error) {
	return c.drive(ctx, true, f)
}

// drive runs an operation to its end, a step at a time (see step.go): its
// first step is f, and each later one resumes it with the responses to the
// requests the step before asked for. The client's lock is held for each
// step and released while the requests run, so callers share the client
// between steps rather than queue behind a round trip.
//
// When kms is set, the operation first takes one of the guest's paused
// slots (see Client.paused), and the token is fetched once, before its
// first step and outside the lock; every step of the operation hands it
// over, so the guest's token_get never waits. The token source is asked
// once per such operation, including one the guest answers from its cache
// without asking for the token (a query term on a loaded keyset, a cached
// keyset lookup): which operations reach ZeroKMS is known only once the
// guest has run. A source that fails is reported only if the guest asks.
//
// An operation without kms takes no slot, because it cannot pause. It
// never reaches ZeroKMS, and it does not yield either: it runs no batch of
// records, and the guest yields only while it builds, seals or opens one,
// after each chunk of rows that take 64 keys (see step.go). Fields with an
// EQL type are not built in chunks: the guest prepares every such field of
// every row before its first yield, and for an encrypt that derives all of
// their search terms.
//
// The caller's context governs everything the host waits on: the slot, the
// token fetch, the wait for the lock and the requests, which run under it.
// A wedged client (see Client.step) ends the first three as well, and the
// call fails with ErrState: its step could only fail behind the stuck one. It
// never reaches the guest, which runs each step under guest.Detach (see
// step). An operation whose caller gives up between steps is aborted,
// which drops it in the guest with everything it held, and the call fails
// with the context's error; one abandoned while it waited on ZeroKMS
// matches ErrTransport too. One abandoned at a yield does not: it asked
// for no requests, so none was sent or about to be.
func (c *Client) drive(ctx context.Context, kms bool, f stepFunc) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.wedged.Err() != nil {
		return nil, errStuck
	}
	token, tokenErr := "", error(nil)
	if kms {
		select {
		case c.paused <- struct{}{}:
			defer func() { <-c.paused }()
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.wedged.Done():
			return nil, errStuck
		}
	}
	if kms && c.transport != nil {
		token, tokenErr = c.fetchToken(ctx)
		// A caller that gave up waiting on its token never starts the
		// operation, and nor does one the client wedged under.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.wedged.Err() != nil {
			return nil, errStuck
		}
	}
	step, resumed := f, false
	var handle uint64
	var responses []byte
	for {
		out, io, err := c.step(ctx, token, tokenErr, step)
		if resumed {
			// The resume step wipes its responses when it runs; when it
			// never ran (its caller gave up waiting for the client, or the
			// client closed meanwhile) they are wiped here.
			wipe(responses)
		}
		if errors.Is(err, errLockWait) {
			// The step never ran: a paused operation is still the
			// guest's to drop.
			if resumed {
				c.abort(handle)
			}
			return nil, ctx.Err()
		}
		if io == nil {
			return settle(ctx, out, err)
		}
		yield := len(io.requests) == 0
		// A caller that gave up while the guest ran sends no request.
		if err := ctx.Err(); err != nil {
			io.wipe()
			c.abort(io.handle)
			return nil, abandoned(err, yield)
		}
		if yield {
			// A yield: nothing to perform. The lock was released when the
			// step returned, so other callers, and the garbage collector,
			// had their turn.
			if c.onYield != nil {
				c.onYield()
			}
			responses, err = vcffi.Marshal([]any{})
		} else {
			responses, err = c.performStep(ctx, io)
		}
		if err != nil {
			c.abort(io.handle)
			return nil, err
		}
		// The requests ran under the caller's context, so one it cancelled
		// came back a transport failure: the guest is not resumed with it.
		// Nor is a yield whose caller gave up meanwhile.
		if err := ctx.Err(); err != nil {
			wipe(responses)
			c.abort(io.handle)
			return nil, abandoned(err, yield)
		}
		h, pending := io.handle, responses
		handle, resumed = h, true
		step = func(ctx context.Context, inst *instance) ([]byte, error) {
			defer wipe(pending)
			return inst.call(ctx, inst.resume, scalar(h), buf(pending))
		}
	}
}

// performStep performs a paused operation's requests. A panic in the
// caller's RoundTripper, which performStep raises again on this goroutine,
// aborts the operation before it goes on up: a caller that recovers it, as
// net/http does in each handler, would otherwise leave the operation
// paused in the guest, holding its plaintext and keys and one of the
// guest's maxPaused slots, and one paused in se_cipher_init would refuse
// every later init.
func (c *Client) performStep(ctx context.Context, io *ioStep) ([]byte, error) {
	done := false
	defer func() {
		if !done {
			c.abort(io.handle)
		}
	}()
	responses, err := c.transport.performStep(ctx, io)
	done = true
	return responses, err
}

// abandoned is how an operation fails when its caller gave up at a pause:
// with the context's error, ctxErr. A pause that asked for requests also
// matches ErrTransport, because they were sent or about to be. A yield
// asked for none, so its error is the context's alone, as it would be had
// the batch run to its end in one step (see settle).
func abandoned(ctxErr error, yield bool) error {
	if yield {
		return ctxErr
	}
	return fmt.Errorf("%w: %w", ctxErr, ErrTransport)
}

// settle is how an operation ends for its caller. A call that failed after
// its context ended failed because of it, or as good as: the caller asks
// errors.Is(err, context.Canceled) or DeadlineExceeded, and the cause
// stays matchable too. A call that succeeded after its context ended fails
// as well: work the guest does without the network (a query term, a batch
// under a cached key) runs on through a cancellation, and the caller was
// promised the context's error. The output nobody will read is wiped.
func settle(ctx context.Context, out []byte, err error) ([]byte, error) {
	ctxErr := ctx.Err()
	if err != nil {
		if ctxErr != nil && !errors.Is(err, ctxErr) {
			err = fmt.Errorf("%w: %w", ctxErr, err)
		}
		return nil, err
	}
	if ctxErr != nil {
		wipe(out)
		return nil, ctxErr
	}
	return out, nil
}

// fetchToken fetches an operation's token under its caller's context, and
// stops when the client is wedged. A stopped fetch also lets go of the
// credentials, so a Close of the wedged client does not wait for it.
func (c *Client) fetchToken(ctx context.Context) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.wedged, cancel)
	defer stop()
	return c.transport.fetchToken(ctx)
}

// wedge marks the client unusable while a stuck step holds its lock.
func (c *Client) wedge() { c.markWedged() }

// abort drops a paused operation in the guest, for a caller that gave up
// on it between steps. It waits for the lock however long that takes, and
// runs under no deadline: the operation's plaintext and keys are wiped
// only when it is dropped.
//
// A wedged client is the exception: the step holding the lock may never
// return, and the paused operation is dropped with the instance.
func (c *Client) abort(handle uint64) {
	if c.mu.AcquireUnless(context.Background(), c.wedged.Done()) != nil {
		return
	}
	defer c.mu.Unlock()
	if c.closed || c.inst.module.IsClosed() {
		return
	}
	ctx := context.Background()
	_, _ = c.inst.call(ctx, c.inst.abort, scalar(handle))
}

// errLockWait marks a step that never ran because its caller's context
// ended while it waited for the client.
var errLockWait = errors.New("encrypt: the caller's context ended waiting for the client")

// errStuck is how a call fails, and how Close fails while the call still
// runs, once a call ran on long after its caller's context ended (see
// step). It matches ErrState.
var errStuck = fmt.Errorf("%w: %w, and the client is closed", ErrState, guest.ErrStuck)

// step runs one step of an operation on the instance under the client's
// lock: the operation's output when it finishes, or its next step when it
// pauses, taken from the guest before the lock is released (a host reads a
// step before it runs any other).
//
// The caller's context bounds the wait for the lock, and is refused if it
// has already ended, so a step whose caller timed out in the queue never
// reaches the guest. The guest then runs under guest.Detach, never the
// caller's context: the caller's context reaches only the host functions
// (guest.Caller), so one caller giving up cancels its own requests and
// nothing else.
//
// The client is closed, so later calls are ErrState rather than a runtime
// error, when the guest's state is unknown. A guest that trapped is one:
// it builds with panic-as-abort, so a trap is an abort mid-export, after
// which its keys are better wiped than reused. A guest still running
// c.stuck after its caller's context ended is the other: Detach's context
// ends with guest.ErrStuck, and the client is wedged at that moment, so
// that every caller waiting for the lock, and every later one, fails with
// ErrState rather than wait on a step nothing can interrupt. The runtime
// is built without WithCloseOnContextDone (see newInstance), so the step
// itself runs on, and its own caller waits for it. If it returns, the
// instance is released here, and its key material goes with its memory.
func (c *Client) step(ctx context.Context, token string, tokenErr error, f stepFunc) ([]byte, *ioStep, error) {
	if err := c.mu.AcquireUnless(ctx, c.wedged.Done()); err != nil {
		if errors.Is(err, guest.ErrAbandoned) {
			return nil, nil, errStuck
		}
		return nil, nil, fmt.Errorf("%w: %w", errLockWait, err)
	}
	defer c.mu.Unlock()
	if c.closed || c.inst.module.IsClosed() {
		c.closed = true
		return nil, nil, ErrState
	}
	growth := c.inst.mem.GrowthRefusal()
	if c.transport != nil {
		c.transport.held, c.transport.fetchErr, c.transport.tokenErr = token, tokenErr, nil
		defer func() { c.transport.held, c.transport.fetchErr = "", nil }()
	}
	run, done := guest.Detach(ctx, c.stuck)
	// The watchdog: wedge the client the moment the backstop fires, while
	// the step may still be running, so nobody queues behind it.
	stopWatch := context.AfterFunc(run, func() {
		if guest.Stuck(run) {
			c.wedge()
		}
	})
	out, err := f(run, c.inst)
	var io *ioStep
	if errors.Is(err, guest.ErrNeedsIO) {
		// A step that cannot be read cannot be resumed; the guest drops
		// the operation at shutdown, and refuses new pauses past its cap.
		io, err = c.inst.takeIO(run)
	}
	done()
	stopWatch()
	switch {
	case guest.Stuck(run) || c.inst.module.IsClosed():
		// The step outlived the backstop. It has returned now, so no guest
		// code is running and the release is immediate: the client is
		// already unusable, so its instance goes, with its memory wiped,
		// as Close would release it. A step it paused is dropped with the
		// instance; its requests carry the bearer token and key-material
		// contexts, so they are wiped here, as drive wipes them on every
		// other path that drops a step.
		c.wedge()
		wipe(out)
		if io != nil {
			io.wipe()
		}
		out, io = nil, nil
		_ = c.release()
		if err == nil {
			err = errStuck
		} else {
			err = fmt.Errorf("%w: %w", errStuck, err)
		}
	case errors.Is(err, errGuestTrap):
		// No guest code is running (f has returned), so the close is
		// immediate: the module's memory is wiped and freed here.
		c.closed = true
		_ = c.inst.module.Close(context.Background())
		err = fmt.Errorf("%w; the client is closed", err)
	}
	// Under RequireLockedMemory a growth that cannot be locked is refused,
	// and the guest sees only a failed allocation — or, for an allocation
	// of its own, aborts, and the trap closed the client above. Name the
	// real cause either way. The refusal is this call's, not the client's:
	// the range went back unused, so MemoryLocked still holds.
	if g := c.inst.mem.GrowthRefusal(); err != nil && g.Refused != growth.Refused {
		err = fmt.Errorf("%w (growth refused under RequireLockedMemory): %w", guest.MemoryLockError(g.Reason), err)
	}
	// The guest reports a failed token_get as a transport failure and no
	// more; the token source said why. When the source's error is a
	// Diagnostic it goes first, so errors.As finds the cause rather than the
	// guest's "token_get failed"; errors.Is still matches both.
	if err != nil && c.transport != nil && c.transport.tokenErr != nil {
		var cause *guest.Diagnostic
		if errors.As(c.transport.tokenErr, &cause) {
			err = fmt.Errorf("token source: %w (%w)", c.transport.tokenErr, err)
		} else {
			err = fmt.Errorf("%w (token source: %w)", err, c.transport.tokenErr)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return out, io, nil
}
