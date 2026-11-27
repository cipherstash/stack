package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/tetratelabs/wazero/api"
)

// Option configures Resolve and Open.
type Option func(*options)

type options struct {
	guest         []byte
	requireLocked bool
	transport     http.RoundTripper
}

// WithRoundTripper sends the guest's authentication requests through rt.
// The default is http.DefaultTransport.
func WithRoundTripper(rt http.RoundTripper) Option {
	return func(o *options) { o.transport = rt }
}

// WithGuest overrides the embedded wasm module.
func WithGuest(wasm []byte) Option {
	return func(o *options) { o.guest = wasm }
}

// RequireLockedMemory makes Open fail with ErrMemoryLock when the guest's
// memory cannot be locked in RAM or, on Linux, excluded from core dumps,
// instead of continuing with memory that may be swapped or dumped and
// reporting so through [ProfileStore.MemoryLocked]. It holds for the life
// of the store, as encrypt's WithRequireLockedMemory does for a
// client.
func RequireLockedMemory() Option {
	return func(o *options) { o.requireLocked = true }
}

// ProfileStore is a profile directory: the root [Resolve] or [Open] returns,
// or a workspace directory under it from [ProfileStore.WorkspaceStore]. All
// stores from one root share one guest instance over the one mounted
// directory; Close on any of them releases it. It is safe for concurrent
// use; calls are serialised, because a wasm instance is single-threaded.
//
// A call whose context ends fails with the context's error, and only that
// call: a request cancelled while its token is fetched or refreshed never
// closes the profile, or the strategies and encrypt clients that read
// tokens from it. A device session's refresh already sent finishes in the
// background, for up to 10 seconds, so a rotated refresh token is never
// lost (see refreshGrace). The profile closes itself, and every later call is
// [ErrState], only when the guest's state is unknown: it trapped, or it
// went on running long after its caller gave up, which is a bug.
type ProfileStore struct {
	root *root
	// dir is the store's directory as the guest sees it: guestRoot, or a
	// workspace directory the guest itself named under it.
	dir string
}

// root is the guest instance the stores of one profile share.
type root struct {
	mu      guest.Lock
	inst    *instance
	hostDir string
	// stuck is how long a call may run on after its context ends before
	// the guest is treated as stuck and closed. guest.StuckAfter; tests
	// shorten it.
	stuck  time.Duration
	closed bool
	// released is the runtime's own state, apart from closed: a stuck
	// call closes the module, and so the stores, while the runtime is
	// still allocated. Close frees it even then.
	released bool
	cleanup  runtime.Cleanup
	// open counts the token operations open in the guest. The step that
	// pauses an operation adds it, and its caller takes it off once it has
	// driven the operation to its end, both under mu. So open is never less
	// than the guest's own count, and a start the guest refuses as full
	// finds open at maxPaused or more. Guarded by mu.
	open int
	// freed is closed, and replaced, each time open goes down: a start the
	// guest refused as full waits on it. Guarded by mu.
	freed chan struct{}
	// parked is how a parked token operation is woken: closed when the
	// guest lists it as runnable, or when the profile closes. Guarded by
	// mu.
	parked map[uint64]chan struct{}
	// closing is set by Close, under mu, before it waits for ops: no token
	// operation starts after it, and a parked one is aborted.
	closing bool
	// ops counts the token operations running (run), each from its start
	// to its last step. Close waits for them.
	ops sync.WaitGroup
	// done is closed by Close, with closing set: the strategies' refresh
	// loops end.
	done chan struct{}
}

// Resolve opens the developer profile directory: CS_CONFIG_PATH when set
// and not blank, else ~/.cipherstash. The directory must exist;
// `stash auth login` creates it. A directory that cannot be found or
// opened, or is not a directory, is [ErrNoProfile]. So is a missing home
// directory when CS_CONFIG_PATH is unset.
func Resolve(ctx context.Context, opts ...Option) (*ProfileStore, error) {
	// Blankness is tested on the trimmed value and the value itself is
	// used, as ProfileStore::resolve does: a directory named with a space
	// in it is the directory it names.
	dir := os.Getenv("CS_CONFIG_PATH")
	if strings.TrimSpace(dir) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("%w: no home directory and CS_CONFIG_PATH is unset: %w", ErrNoProfile, err)
		}
		dir = filepath.Join(home, ".cipherstash")
	}
	return Open(ctx, dir, opts...)
}

// Open instantiates the guest over dir, an existing profile directory,
// mounted as the one directory the guest can see. Nothing is read until a
// method asks; nothing is written unless a method writes.
func Open(ctx context.Context, dir string, opts ...Option) (*ProfileStore, error) {
	info, err := os.Stat(dir) //nolint:gosec // the caller chooses the profile directory
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNoProfile, dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrNoProfile, dir)
	}
	return open(ctx, dir, opts)
}

// OpenWithoutProfile instantiates the guest with no directory mounted: no
// filesystem at all. It is for the strategies that need no profile —
// [ProfileStore.AccessKey] and [ProfileStore.OIDC] — where there is none to
// open: CI, a container, a server authenticating by federation. Every
// profile read on it fails with ErrNoProfile, and [ProfileStore.Auto] on it
// is the environment's access key or ErrNotAuthenticated. Auto returns
// ErrConfig for an access key without CS_WORKSPACE_CRN, or for a
// CS_WORKSPACE_CRN that is not a CRN.
func OpenWithoutProfile(ctx context.Context, opts ...Option) (*ProfileStore, error) {
	// Auto here behaves as stack-auth's AutoStrategy does with no profile
	// store.
	return open(ctx, "", opts)
}

// open instantiates the guest over hostDir — mounted as the one directory
// the guest can see, or, when empty, nothing — and arms its cleanup. Open
// and OpenWithoutProfile differ only in what they hand it.
func open(ctx context.Context, hostDir string, opts []Option) (*ProfileStore, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	wasm := o.guest
	if wasm == nil {
		var err error
		if wasm, err = embeddedGuest(); err != nil {
			return nil, err
		}
	}
	inst, err := newInstance(ctx, wasm, hostDir, guest.PolicyFor(o.requireLocked), o.transport)
	if err != nil {
		return nil, err
	}
	r := &root{
		inst: inst, hostDir: hostDir, stuck: guest.StuckAfter,
		freed: make(chan struct{}), parked: make(map[uint64]chan struct{}),
		done: make(chan struct{}),
	}
	// The cleanup takes the instance, not the root: a cleanup whose
	// argument reaches its object keeps that object alive forever.
	r.cleanup = runtime.AddCleanup(r, func(inst *instance) { _ = inst.release() }, inst)
	return &ProfileStore{root: r, dir: guestRoot}, nil
}

// Dir is the store's directory on the host: the profile root, or the
// workspace directory under it. Empty for a store from
// [OpenWithoutProfile].
func (s *ProfileStore) Dir() string { return s.hostPath(s.dir) }

// hostPath maps a guest path under the mount to the host path it names.
func (s *ProfileStore) hostPath(guestPath string) string {
	if s.root.hostDir == "" {
		return ""
	}
	rel := strings.TrimPrefix(guestPath, guestRoot)
	parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	return filepath.Join(append([]string{s.root.hostDir}, parts...)...)
}

// MemoryLocked reports whether the guest's memory — where the client key
// and the token pass through — is locked in RAM and, on Linux, excluded
// from core dumps. See encrypt's Client.MemoryLocked for what false
// means and what to do about it.
func (s *ProfileStore) MemoryLocked() bool { return s.root.inst.mem.LockError() == nil }

// MemoryLockError is why MemoryLocked is false: an error wrapping
// ErrMemoryLock that names what was refused and the limit that refused it.
// Nil while the memory is locked.
func (s *ProfileStore) MemoryLockError() error {
	if err := s.root.inst.mem.LockError(); err != nil {
		return guest.MemoryLockError(err)
	}
	return nil
}

// String prints the store's directory and memory state. Nothing secret.
func (s *ProfileStore) String() string {
	return fmt.Sprintf("auth.ProfileStore{dir: %s, memory: %s}", s.Dir(), s.root.inst.mem)
}

// LogValue implements slog.LogValuer: the directory, and the memory state.
func (s *ProfileStore) LogValue() slog.Value {
	return slog.GroupValue(slog.String("dir", s.Dir()), slog.Any("memory", s.root.inst.mem.LogValue()))
}

// Close releases the guest: its shutdown wipes every buffer it still
// holds, and the runtime close wipes and frees its memory. Idempotent, and
// safe to call at the same time as another Close, or a Strategy's Close.
// Every store of this profile is closed by it; a call on any of them after
// it fails with ErrState.
//
// Close first waits for the token requests already sent, so what the token
// service sends back is kept: a device session's refresh in flight saves
// the rotated refresh token before the profile closes. Token calls that
// are waiting for that request, or have not started, fail with ErrState.
// The wait lasts as long as the request does: until it is answered, or
// fails at its caller's deadline, or, for a device session's refresh, 10
// seconds after that deadline (30 seconds for a RoundTripper that ignores
// its context). A request whose caller's context never ends is waited for
// as long as the RoundTripper takes.
func (s *ProfileStore) Close() error {
	r := s.root
	r.mu.Lock()
	if r.released {
		r.mu.Unlock()
		return nil
	}
	if !r.closing {
		r.closing = true
		close(r.done)
		r.cleanup.Stop()
		// A parked token operation wakes and aborts, rather than waiting
		// for an exchange that may not finish before the profile closes.
		s.wakeAllLocked()
	}
	r.mu.Unlock()
	r.ops.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return nil
	}
	r.released = true
	r.closed = true
	return r.inst.release()
}

// export selects one of an instance's exports.
type export func(*instance) api.Function

// call runs one export under the profile's lock, closing the profile if
// the guest trapped or a stuck call took the module down.
func (s *ProfileStore) call(ctx context.Context, fn export, args ...string) ([]byte, error) {
	// Every profile export works on the mount; without one the guest would
	// report an I/O error that says less than this does.
	if s.root.hostDir == "" {
		return nil, ErrNoProfile
	}
	staged := make([]guest.Arg, 0, len(args)+1)
	staged = append(staged, guest.BufArg([]byte(s.dir)))
	for _, arg := range args {
		staged = append(staged, guest.BufArg([]byte(arg)))
	}
	return s.callArgs(ctx, fn, staged...)
}

// callArgs is the shared checked call path for profile exports and auth
// exports. The latter pass secret-bearing byte buffers and wipe host copies.
//
// The caller's context bounds the wait for the lock, as encrypt's
// Client.call does, and the guest runs under guest.Detach, so a caller
// that gives up never closes the profile.
func (s *ProfileStore) callArgs(ctx context.Context, fn export, args ...guest.Arg) ([]byte, error) {
	r := s.root
	if err := r.mu.Acquire(ctx); err != nil {
		return nil, err
	}
	defer r.mu.Unlock()
	return s.callLocked(ctx, fn, args...)
}

// closeLocked marks the profile closed and closes the guest's module: its
// state is unknown. Every parked token operation is woken, and finds the
// profile closed.
func (s *ProfileStore) closeLocked() {
	s.root.closed = true
	_ = s.root.inst.module.Close(context.Background())
	s.wakeAllLocked()
}

// callLocked is callArgs with the profile's lock already held. A token
// export that paused returns guest.ErrNeedsIO, whatever ctx did since: the
// step is the caller's to take (stepLocked).
func (s *ProfileStore) callLocked(ctx context.Context, fn export, args ...guest.Arg) ([]byte, error) {
	return s.callLockedAs(ctx, true, fn, args...)
}

// callDetachedLocked is callLocked for a call made on behalf of an
// operation whose caller may have gone: a resume, an abort, the runnable
// list. It does not fail, or wipe its output, because ctx has ended. ctx
// still arms the stuck-call backstop: the call is ended StuckAfter ctx
// does, or at once that long into the call if ctx has already ended.
func (s *ProfileStore) callDetachedLocked(ctx context.Context, fn export, args ...guest.Arg) ([]byte, error) {
	return s.callLockedAs(ctx, false, fn, args...)
}

// callLockedAs is callLocked, and, with caller false, callDetachedLocked.
func (s *ProfileStore) callLockedAs(ctx context.Context, caller bool, fn export, args ...guest.Arg) ([]byte, error) {
	r := s.root
	if r.closed || r.inst.module.IsClosed() {
		r.closed = true
		return nil, ErrState
	}
	growth := r.inst.mem.GrowthRefusal()
	ctx, panicked := withHostPanic(ctx)
	run, done := guest.Detach(ctx, r.stuck)
	out, err := guest.Call(run, r.inst.mem, r.inst.module, r.inst.exports, fn(r.inst), args...)
	done()
	switch {
	case r.inst.module.IsClosed():
		r.closed = true
		s.wakeAllLocked()
		if err == nil {
			err = ErrState
		}
		err = fmt.Errorf("%w: the guest ran on after its caller's context ended, and the profile is closed", err)
	case errors.Is(err, guest.ErrTrap):
		s.closeLocked()
		err = fmt.Errorf("%w; the profile is closed", err)
	}
	// Under RequireLockedMemory a growth that cannot be locked is refused,
	// and the guest sees only a failed allocation — or, for an allocation
	// of its own, aborts, and the trap closed the profile above. Name the
	// real cause either way, as encrypt's Client.call does. The
	// refusal is this call's, not the store's: the range went back unused,
	// so MemoryLocked still holds.
	if g := r.inst.mem.GrowthRefusal(); err != nil && g.Refused != growth.Refused {
		err = fmt.Errorf("%w (growth refused under RequireLockedMemory): %w", guest.MemoryLockError(g.Reason), err)
	}
	// A panic of the application's code in a host function reaches the
	// caller here, once the guest has failed the call as it fails a
	// transport failure, and the profile stays open. The guest can still
	// succeed (a refresh that failed falls back to a cached token), so what
	// it returned is wiped first.
	panicked.raise(func() { guest.Wipe(out) })
	if errors.Is(err, guest.ErrNeedsIO) {
		return nil, err
	}
	if err != nil {
		if ctxErr := ctx.Err(); caller && ctxErr != nil && !errors.Is(err, ctxErr) {
			err = fmt.Errorf("%w: %w", ctxErr, err)
		}
		return nil, err
	}
	// A call that succeeded after its context ended fails too, as in
	// encrypt's Client.call, and its output (a token, say) is wiped. What
	// the guest wrote stays written: a refresh that ran on keeps the
	// rotated token, and the next call reads it.
	if ctxErr := ctx.Err(); caller && ctxErr != nil {
		guest.Wipe(out)
		return nil, ctxErr
	}
	return out, nil
}

// CurrentWorkspace is the current workspace id, or ErrNoCurrentWorkspace.
func (s *ProfileStore) CurrentWorkspace(ctx context.Context) (string, error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.currentWorkspace })
	return string(out), err
}

// SetCurrentWorkspace makes id the current workspace. The workspace must
// already have profile data on this machine (ErrWorkspaceNotFound
// otherwise): a login creates it, this package never does.
func (s *ProfileStore) SetCurrentWorkspace(ctx context.Context, id string) error {
	_, err := s.call(ctx, func(i *instance) api.Function { return i.setCurrentWorkspace }, id)
	return err
}

// ClearCurrentWorkspace removes the current workspace selection. Nothing
// to remove is not an error.
func (s *ProfileStore) ClearCurrentWorkspace(ctx context.Context) error {
	_, err := s.call(ctx, func(i *instance) api.Function { return i.clearCurrentWorkspace })
	return err
}

// ListWorkspaces is the workspace ids with profile data on disk, sorted.
func (s *ProfileStore) ListWorkspaces(ctx context.Context) ([]string, error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.listWorkspaces })
	if err != nil {
		return nil, err
	}
	return workspaceIDs(out)
}

// workspaceIDs reads the answer of sa_list_workspaces. The answer is a
// list of workspace ids.
func workspaceIDs(out []byte) ([]string, error) {
	decoded, err := guest.DecodeAnswer("sa_list_workspaces", out)
	if err != nil {
		return nil, err
	}
	items, ok := decoded.([]any)
	if !ok {
		return nil, guest.BadAnswer("sa_list_workspaces", fmt.Errorf("it is %s, not a list", guest.KindOf(decoded)))
	}
	ids := make([]string, 0, len(items))
	for i, item := range items {
		id, ok := item.(string)
		if !ok {
			return nil, guest.BadAnswer("sa_list_workspaces", fmt.Errorf("workspace id %d is %s, not a string", i, guest.KindOf(item)))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// WorkspaceStore is the store scoped to workspace id: the directory
// workspaces/<id> under this store, as the guest names it after validating
// the id (ErrInvalidWorkspaceID otherwise). The directory need not exist
// yet; reads from it report ErrNotFound. It shares this store's guest and
// is closed with it.
func (s *ProfileStore) WorkspaceStore(ctx context.Context, id string) (*ProfileStore, error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.workspaceDir }, id)
	if err != nil {
		return nil, err
	}
	return &ProfileStore{root: s.root, dir: string(out)}, nil
}

// CurrentWorkspaceStore is [ProfileStore.WorkspaceStore] for the current
// workspace, or ErrNoCurrentWorkspace.
func (s *ProfileStore) CurrentWorkspaceStore(ctx context.Context) (*ProfileStore, error) {
	id, err := s.CurrentWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	return s.WorkspaceStore(ctx, id)
}

// LockPath is the host path of the lock file that guards filename in this
// store: a sibling `.<filename>.lock`. Nothing is created or locked.
// [ProfileStore.DeviceSession] holds this lock while it refreshes a token,
// and the CLI takes the same lock. A filename that is empty, "." or "..",
// or that contains `/` or `\`, is [ErrInvalidFilename], on every platform.
// So is a name whose lock file would not be directly in this store.
func (s *ProfileStore) LockPath(ctx context.Context, filename string) (string, error) {
	// The lock file is the one the stack-profile crate takes. Go holds the
	// lock across the guest's refresh call, because the guest cannot lock
	// under WASI. This package never composes a profile path itself.
	//
	// The guest validates the filename as the crate does, against the
	// guest's separator, which is `/`. The host's is checked here: on
	// Windows a backslash passes the guest and would become a separator
	// once the answer is mapped back. And the mapped answer is checked to
	// be a direct child of this store before it is returned, so the
	// sibling-lock contract holds whatever the guest said.
	if filename == "" || filename == "." || filename == ".." || strings.ContainsAny(filename, `/\`) {
		return "", fmt.Errorf("%w: %q", ErrInvalidFilename, filename)
	}
	out, err := s.call(ctx, func(i *instance) api.Function { return i.lockPath }, filename)
	if err != nil {
		return "", err
	}
	mapped := s.hostPath(string(out))
	if rel, err := filepath.Rel(s.Dir(), mapped); err != nil || filepath.Dir(rel) != "." || rel == "." || rel == ".." {
		return "", fmt.Errorf("%w: %q does not name a file beside %s", ErrInvalidFilename, filename, s.Dir())
	}
	return mapped, nil
}

// SecretKey reads secretkey.json in this store (a workspace store; the
// root holds none): the ZeroKMS client id and the client key, the latter as
// the opaque [ClientKey] encrypt.NewCredentials takes. The transport copy
// of the key is wiped once it is in the ClientKey; the key is then the
// caller's to consume.
func (s *ProfileStore) SecretKey(ctx context.Context) (clientID string, key *ClientKey, err error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.secretKey })
	if err != nil {
		return "", nil, err
	}
	defer guest.Wipe(out)
	fields, err := object("sa_secret_key", out)
	if err != nil {
		return "", nil, err
	}
	clientID, err = fields.text("client_id")
	if err != nil {
		return "", nil, err
	}
	// The key crosses as bytes, not text, so the decoder hands back a
	// slice this package owns: the ClientKey takes it, and wipes it when
	// it is consumed. No string copy of the material is ever made here.
	material, err := fields.bytes("client_key")
	if err != nil {
		return "", nil, err
	}
	return clientID, guest.NewClientKey(material), nil
}

// DeviceIdentity is the identity the CLI created for this machine, read
// from device.json in this store (the profile root). Read-only: creating
// one is the CLI's.
type DeviceIdentity struct {
	// DeviceInstanceID uniquely identifies this CLI installation.
	DeviceInstanceID string
	// DeviceName is a human-readable name, the hostname by default.
	DeviceName string
}

// DeviceIdentity reads device.json in this store.
func (s *ProfileStore) DeviceIdentity(ctx context.Context) (DeviceIdentity, error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.deviceIdentity })
	if err != nil {
		return DeviceIdentity{}, err
	}
	fields, err := object("sa_device_identity", out)
	if err != nil {
		return DeviceIdentity{}, err
	}
	var d DeviceIdentity
	if d.DeviceInstanceID, err = fields.text("device_instance_id"); err != nil {
		return DeviceIdentity{}, err
	}
	if d.DeviceName, err = fields.text("device_name"); err != nil {
		return DeviceIdentity{}, err
	}
	return d, nil
}

// fields is the decoded answer of one export: an object, and the name of
// the export. Every error about the answer names that export.
type fields struct {
	export string
	obj    value.Object
}

// object decodes the answer of export as an object. For an answer that is
// not an object, object returns an ErrInternal error. The error names the
// kind of value that the answer is. The error never contains the value,
// because an answer can contain a key or a token.
func object(export string, encoded []byte) (fields, error) {
	decoded, err := guest.DecodeAnswer(export, encoded)
	if err != nil {
		return fields{}, err
	}
	obj, ok := decoded.(value.Object)
	if !ok {
		return fields{}, guest.BadAnswer(export, fmt.Errorf("it is %s, not an object", guest.KindOf(decoded)))
	}
	return fields{export: export, obj: obj}, nil
}

func (f fields) get(key string) (any, bool) {
	for _, field := range f.obj {
		if field.Key == key {
			return field.Value, true
		}
	}
	return nil, false
}

// refuse returns the error for an answer that this package cannot read.
// The error is ErrInternal, and it names the export.
func (f fields) refuse(format string, args ...any) error {
	return guest.BadAnswer(f.export, fmt.Errorf(format, args...))
}

// text is a string field that must be present.
func (f fields) text(key string) (string, error) {
	v, ok := f.get(key)
	if !ok {
		return "", f.refuse("it has no %s", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", f.refuse("%s is %s, not a string", key, guest.KindOf(v))
	}
	return s, nil
}

// bytes is a bytes field that must be present. The decoder allocates the
// slice, so it is the caller's to keep or wipe.
func (f fields) bytes(key string) ([]byte, error) {
	v, ok := f.get(key)
	if !ok {
		return nil, f.refuse("it has no %s", key)
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, f.refuse("%s is %s, not bytes", key, guest.KindOf(v))
	}
	return b, nil
}

// optionalText is a string field that may be null or absent.
func (f fields) optionalText(key string) (string, error) {
	v, ok := f.get(key)
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", f.refuse("%s is %s, not a string", key, guest.KindOf(v))
	}
	return s, nil
}

// uint64Field is an unsigned integer field that must be present.
func (f fields) uint64Field(key string) (uint64, error) {
	v, ok := f.get(key)
	if !ok {
		return 0, f.refuse("it has no %s", key)
	}
	n, ok := v.(uint64)
	if !ok {
		return 0, f.refuse("%s is %s, not an unsigned integer", key, guest.KindOf(v))
	}
	return n, nil
}
