package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/tetratelabs/wazero/api"
)

// StrategyOption configures an auth strategy.
type StrategyOption func(*strategyOptions)

type strategyOptions struct {
	baseURL       string
	cacheCapacity *uint32
	refreshFloor  *time.Duration
}

// WithBaseURL overrides CTS service discovery for one strategy.
func WithBaseURL(url string) StrategyOption {
	return func(o *strategyOptions) { o.baseURL = url }
}

// WithCacheCapacity sets how many distinct IdP JWTs an OIDC strategy keeps
// a CTS token for (1024 unless set). When the cache is full the least
// recently used JWT's token is dropped and that user is exchanged again on
// their next call, so size it to the users one strategy serves within a CTS
// token's lifetime (about 15 minutes); each entry holds that user's JWT and
// CTS token. Zero caches nothing. Only [ProfileStore.OIDC] reads it.
func WithCacheCapacity(n uint32) StrategyOption {
	return func(o *strategyOptions) { o.cacheCapacity = &n }
}

// WithRefreshFloor sets the refresh floor of an access-key or
// device-session strategy, 30 seconds unless set. When a Token call's
// token has less than the floor left, the call refreshes it, or waits for
// the refresh already running. So it does not get back a token that may
// expire before the request using it is sent. Above the floor, Token
// returns the token at once while the strategy's goroutine refreshes it.
//
// The floor is whole seconds, rounded up. Zero turns it off: Token then
// never waits while the token still works. A floor longer than the
// 90-second refresh window acts as the window. A negative floor is
// [ErrConfig].
//
// For short-lived tokens, keep the floor at or below half the token's
// lifetime: such a token's background refresh is due half way through its
// life. [ProfileStore.OIDC] does not read the floor. An OIDC strategy
// refreshes on the calls inside the refresh window.
func WithRefreshFloor(floor time.Duration) StrategyOption {
	return func(o *strategyOptions) { o.refreshFloor = &floor }
}

// refreshFloorSecs is the floor the guest is given: nil for its default,
// else whole seconds, rounded up.
func (o strategyOptions) refreshFloorSecs() (*uint64, error) {
	if o.refreshFloor == nil {
		return nil, nil
	}
	if *o.refreshFloor < 0 {
		return nil, ErrConfig
	}
	secs := uint64(*o.refreshFloor / time.Second)
	if *o.refreshFloor%time.Second != 0 {
		secs++
	}
	return &secs, nil
}

func strategyConfig(opts []StrategyOption) strategyOptions {
	var o strategyOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.baseURL == "" {
		o.baseURL = os.Getenv("CS_CTS_HOST")
	}
	return o
}

// Strategy is a Rust stack-auth strategy retained inside the credential
// guest: the source of the bearer token encrypt.NewCredentials takes.
// Close drops its cached credential; closing the parent profile closes all
// its strategies. It is the caller's to close: an encrypt client that
// was given it asks it for tokens but never closes it, so it must stay open
// until the client is closed.
type Strategy struct {
	store      *ProfileStore
	handle     string
	providerID uint32
	device     bool
	// mu guards closed and the start of a Token call. It is never held
	// across one: callers share the strategy without waiting for each
	// other, and a caller whose token is being exchanged waits inside the
	// guest instead (see step.go).
	mu     sync.Mutex
	closed bool
	// closeDone is closed once the first Close has finished, with its
	// result in closeErr: a later Close waits for it and returns the same.
	closeDone chan struct{}
	closeErr  error
	// inflight counts Token calls still running, a device session's
	// refresh left running by a caller that gave up included. Close waits
	// for them.
	inflight sync.WaitGroup
	// refreshing takes a device session's refreshes in this process one at
	// a time, before the cross-process lock does across processes.
	refreshing guest.Lock
	// The refresh loop of an access-key or device-session strategy (see
	// background.go): stopLoop ends it, loopDone is closed when it has,
	// and used wakes it when it is idle. All nil for OIDC.
	stopLoop context.CancelFunc
	loopDone chan struct{}
	used     chan struct{}
}

func (s *ProfileStore) newStrategy(ctx context.Context, config any, device bool) (*Strategy, error) {
	data, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("auth: encode strategy: %w", err)
	}
	defer guest.Wipe(data)
	out, err := s.callArgs(ctx, func(i *instance) api.Function { return i.authNew }, guest.BufArg(data))
	if err != nil {
		return nil, err
	}
	if _, err := strconv.ParseUint(string(out), 10, 32); err != nil {
		return nil, fmt.Errorf("%w: invalid auth handle", ErrInternal)
	}
	return &Strategy{store: s, handle: string(out), device: device}, nil
}

// AccessKey constructs stack-auth's access-key strategy for crn. The key
// stays in the guest after construction; it is not sent on each Token call.
func (s *ProfileStore) AccessKey(ctx context.Context, crn, key string, opts ...StrategyOption) (*Strategy, error) {
	if crn == "" || key == "" {
		return nil, ErrConfig
	}
	o := strategyConfig(opts)
	floor, err := o.refreshFloorSecs()
	if err != nil {
		return nil, err
	}
	strategy, err := s.newStrategy(ctx, struct {
		Kind         string  `json:"kind"`
		CRN          string  `json:"crn"`
		Key          string  `json:"access_key"`
		BaseURL      string  `json:"base_url,omitempty"`
		RefreshAhead bool    `json:"refresh_ahead"`
		RefreshFloor *uint64 `json:"refresh_floor_secs,omitempty"`
	}{"access_key", crn, key, o.baseURL, true, floor}, false)
	if err != nil {
		return nil, err
	}
	strategy.startRefreshLoop()
	return strategy, nil
}

// OIDC constructs stack-auth's federation strategy. provider is called on
// every Token call for the IdP JWT of the user that call is for; the
// strategy keeps one CTS token per distinct JWT and mints a new one only
// for a JWT that has no unexpired token. [WithCacheCapacity] sets how many
// JWTs that cache holds. crn names the workspace, and an empty crn is
// [ErrConfig]; [ProfileStore.OIDCWithDetectedWorkspace] finds the workspace
// instead.
func (s *ProfileStore) OIDC(ctx context.Context, crn string, provider OIDCProvider, opts ...StrategyOption) (*Strategy, error) {
	if crn == "" || provider == nil {
		return nil, ErrConfig
	}
	o := strategyConfig(opts)
	id := s.root.inst.transport.register(provider)
	config := struct {
		Kind          string  `json:"kind"`
		CRN           string  `json:"crn"`
		Provider      uint32  `json:"provider"`
		BaseURL       string  `json:"base_url,omitempty"`
		CacheCapacity *uint32 `json:"cache_capacity,omitempty"`
	}{"oidc", crn, id, o.baseURL, o.cacheCapacity}
	strategy, err := s.newStrategy(ctx, config, false)
	if err != nil {
		s.root.inst.transport.unregister(id)
		return nil, err
	}
	strategy.providerID = id
	return strategy, nil
}

// OIDCWithDetectedWorkspace is [ProfileStore.OIDC] for a workspace the
// caller does not name. Use it when the workspace comes from the
// environment or from a CLI login. Use OIDC to name the workspace yourself.
//
// The workspace is CS_WORKSPACE_CRN if that variable is set. Otherwise it
// is the CLI's current workspace in this store, which needs a session saved
// by `stash auth login`. Only the workspace is read from that session:
// every token still comes from exchanging the JWT that provider returns.
//
// s must be the profile root that [Resolve] or [Open] returns: the CLI's
// current workspace is the root's, and a workspace store has none.
//
// The errors are:
//
//   - [ErrConfig] if s is a workspace store, from [ProfileStore.WorkspaceStore]
//     or [ProfileStore.CurrentWorkspaceStore]. Use OIDC with that
//     workspace's CRN instead.
//   - [ErrConfig] if CS_WORKSPACE_CRN is set to a value that is not a CRN.
//     The profile is not read in that case.
//   - [ErrNotAuthenticated] if CS_WORKSPACE_CRN is not set and there is no
//     saved session to read: no profile, no current workspace, no auth.json
//     in it, or a session that records no region. The error says to set
//     CS_WORKSPACE_CRN or run `stash auth login`.
//   - The profile's own error if the current workspace or its session cannot
//     be read: [ErrIO] for a file that cannot be read, [ErrInvalidWorkspaceID]
//     for a current workspace that is not a workspace id, and [ErrInvalid]
//     for a session that is not JSON, whose token is not a JWT naming a
//     workspace, or whose region is not a region. A broken profile is never
//     reported as not logged in.
//   - Any error OIDC returns.
func (s *ProfileStore) OIDCWithDetectedWorkspace(ctx context.Context, provider OIDCProvider, opts ...StrategyOption) (*Strategy, error) {
	if provider == nil || s.dir != guestRoot {
		return nil, ErrConfig
	}
	crn, err := s.detectWorkspaceCRN(ctx)
	if err != nil {
		return nil, err
	}
	return s.OIDC(ctx, crn, provider, opts...)
}

// The environment variables Auto and OIDCWithDetectedWorkspace read.
const (
	envAccessKey    = "CS_CLIENT_ACCESS_KEY"
	envWorkspaceCRN = "CS_WORKSPACE_CRN"
)

// detectWorkspaceCRN is the workspace a strategy takes when its caller names
// none, in stack-auth's order: CS_WORKSPACE_CRN, checked by the guest's CRN
// parser, else the CRN of the current workspace's saved session. The
// variable is read here because the guest has no environment. The session
// is read in the guest, which decides what counts as not logged in.
func (s *ProfileStore) detectWorkspaceCRN(ctx context.Context) (string, error) {
	if crn, ok := os.LookupEnv(envWorkspaceCRN); ok {
		if err := s.validateEnvCRN(ctx, crn); err != nil {
			return "", err
		}
		return crn, nil
	}
	out, err := s.call(ctx, func(i *instance) api.Function { return i.sessionCRN })
	const hint = "no workspace: set " + envWorkspaceCRN + ", or run `stash auth login`"
	switch {
	case errors.Is(err, ErrNotAuthenticated):
		return "", fmt.Errorf("auth: %s: %w", hint, err)
	case errors.Is(err, ErrNoProfile):
		// A store with nothing mounted has no session to read. The bare
		// ErrNoProfile it returns says no more than that.
		return "", fmt.Errorf("%w: %s", ErrNotAuthenticated, hint)
	case err != nil:
		return "", err
	}
	return string(out), nil
}

// validateEnvCRN checks crn, the value of CS_WORKSPACE_CRN, with the guest's
// CRN parser. Its error names the variable.
func (s *ProfileStore) validateEnvCRN(ctx context.Context, crn string) error {
	_, err := s.callArgs(ctx, func(i *instance) api.Function { return i.authValidateCRN }, guest.BufArg([]byte(crn)))
	if err != nil {
		return fmt.Errorf("auth: %s is not a workspace CRN: %w", envWorkspaceCRN, err)
	}
	return nil
}

// DeviceSession uses this workspace store's auth.json. Fresh tokens are read
// without a lock. A refresh takes the same cross-process lock as the Rust
// CLI, then the guest re-reads and saves before the lock is released.
func (s *ProfileStore) DeviceSession(ctx context.Context, opts ...StrategyOption) (*Strategy, error) {
	if s.dir == guestRoot {
		return nil, ErrConfig
	}
	o := strategyConfig(opts)
	floor, err := o.refreshFloorSecs()
	if err != nil {
		return nil, err
	}
	strategy, err := s.newStrategy(ctx, struct {
		Kind         string  `json:"kind"`
		Dir          string  `json:"workspace_dir"`
		BaseURL      string  `json:"base_url,omitempty"`
		RefreshAhead bool    `json:"refresh_ahead"`
		RefreshFloor *uint64 `json:"refresh_floor_secs,omitempty"`
	}{"device_session", s.dir, o.baseURL, true, floor}, true)
	if err != nil {
		return nil, err
	}
	strategy.startRefreshLoop()
	return strategy, nil
}

// Auto follows stack-auth's detection order against the Go host's
// environment: access key first, then the current workspace's device token.
// Each of these is [ErrConfig], with a message that names the variable at
// fault: CS_WORKSPACE_CRN set to a value that is not a CRN, empty included;
// CS_CLIENT_ACCESS_KEY set without CS_WORKSPACE_CRN; and CS_CLIENT_ACCESS_KEY
// set but empty.
func (s *ProfileStore) Auto(ctx context.Context, opts ...StrategyOption) (*Strategy, error) {
	crn, crnSet := os.LookupEnv(envWorkspaceCRN)
	if crnSet {
		if err := s.validateEnvCRN(ctx, crn); err != nil {
			return nil, err
		}
	}
	if key, keySet := os.LookupEnv(envAccessKey); keySet {
		if !crnSet {
			return nil, fmt.Errorf("%w: %s is set, but %s is not set", ErrConfig, envAccessKey, envWorkspaceCRN)
		}
		if key == "" {
			return nil, fmt.Errorf("%w: %s is set but empty", ErrConfig, envAccessKey)
		}
		return s.AccessKey(ctx, crn, key, opts...)
	}
	workspace, err := s.CurrentWorkspaceStore(ctx)
	if err != nil {
		if errors.Is(err, ErrNoCurrentWorkspace) || errors.Is(err, ErrNoProfile) {
			return nil, ErrNotAuthenticated
		}
		return nil, err
	}
	hasToken, err := workspace.hasToken(ctx)
	if err != nil {
		return nil, err
	}
	if !hasToken {
		return nil, ErrNotAuthenticated
	}
	return workspace.DeviceSession(ctx, opts...)
}

func (s *ProfileStore) hasToken(ctx context.Context) (bool, error) {
	out, err := s.call(ctx, func(i *instance) api.Function { return i.hasToken })
	if err != nil {
		return false, err
	}
	if len(out) != 1 || out[0] > 1 {
		return false, fmt.Errorf("%w: invalid has-token response", ErrInternal)
	}
	return out[0] == 1, nil
}

// Token gets the current CTS bearer credential. It is safe for concurrent
// use, and callers do not wait for each other: while one caller's token is
// exchanged or refreshed, another whose token still works gets it at once.
// A caller with no usable token waits for the exchange already in flight
// rather than starting a second one. Device sessions read a fresh token
// without a file lock; only a refresh takes the cross-process lock.
func (s *Strategy) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", ErrState
	}
	s.inflight.Add(1)
	s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		s.inflight.Done()
		return "", err
	}
	// The work runs on its own goroutine, so a caller that gives up
	// returns at once. A request to the token service already sent is
	// finished there, and the guest keeps what the service sends (see
	// step.go): a rotated refresh token is never lost. The token it brings
	// is dropped; the next Token reads it.
	//
	// A panic of the application's code in the call (its RoundTripper, an
	// OIDCProvider) is raised again on the caller's goroutine rather than
	// ending the process from this one. A caller that has left does not get
	// it.
	type result struct {
		token    string
		err      error
		panicked bool
		panic    any
	}
	done := make(chan result, 1)
	go func() {
		defer s.inflight.Done()
		var r result
		defer func() {
			if p := recover(); p != nil {
				r = result{panicked: true, panic: p}
			}
			done <- r
		}()
		// A panic of the RoundTripper, recovered where it ran and recorded
		// here, is raised again on this goroutine, then the caller's.
		ctx, panicked := withHostPanic(ctx)
		ctx, status := withAuthHTTPStatus(ctx)
		r.token, r.err = s.token(ctx)
		r.err = status.wrap(r.err)
		if s.used != nil && r.err == nil {
			// The token was used: its refresh ahead of expiry is due again.
			// Only after a success, when no exchange holds the strategy, so
			// the loop's question does not wait behind one.
			s.signalUse()
		}
		panicked.raise(nil)
	}()
	select {
	case r := <-done:
		if r.panicked {
			panic(r.panic)
		}
		return r.token, r.err
	case <-ctx.Done():
		// The caller sees its context's error, as when it waits anywhere
		// else, unless the work finished as the context ended.
		select {
		case r := <-done:
			if r.panicked {
				panic(r.panic)
			}
			return r.token, r.err
		default:
			return "", ctx.Err()
		}
	}
}

// token is Token's work: a read, after an exchange when there is no usable
// token, then, for a device session that needs one, a refresh under the
// cross-process lock. While one caller refreshes a device session's token
// that still works, the others get that token at once.
func (s *Strategy) token(ctx context.Context) (string, error) {
	run := func(ctx context.Context, export func(*instance) api.Function) ([]byte, error) {
		out, err := s.store.run(ctx, export, guest.BufArg([]byte(s.handle)))
		if err != nil {
			return nil, err
		}
		// A caller that has left gets no copy: a string cannot be wiped,
		// and the next Token reads the guest's.
		if err := ctx.Err(); err != nil {
			guest.Wipe(out)
			return nil, err
		}
		return out, nil
	}
	text := func(out []byte, err error) (string, error) {
		if err != nil {
			return "", err
		}
		defer guest.Wipe(out)
		return string(out), nil
	}
	if !s.device {
		return text(run(ctx, func(i *instance) api.Function { return i.authToken }))
	}
	out, err := run(ctx, func(i *instance) api.Function { return i.authToken })
	switch {
	case errors.Is(err, guest.ErrAuthRefreshRequired):
		// Past its expiry, or under the refresh floor: every caller waits
		// for the refresh.
		if err := s.refreshing.Acquire(ctx); err != nil {
			return "", err
		}
	case err != nil:
		return "", err
	default:
		token, refresh, err := decodeDeviceToken(out)
		guest.Wipe(out)
		if err != nil || !refresh {
			return token, err
		}
		// Still usable: refresh it unless another caller already is, and
		// hand out the current token meanwhile.
		if !s.refreshing.TryLock() {
			return token, nil
		}
	}
	defer s.refreshing.Unlock()
	// A refresh that waited for the lock behind another finds the token
	// that one saved: the guest re-reads auth.json before it asks the
	// service.
	var token string
	err = s.refreshDeviceSession(ctx, func(ctx context.Context) error {
		var err error
		token, err = text(run(ctx, func(i *instance) api.Function { return i.authRefresh }))
		return err
	})
	return token, err
}

// refreshDeviceSession runs refresh, a device session's refresh through
// the guest, holding the workspace's auth.json lock across every step of
// it. The caller holds s.refreshing. The context given to refresh marks
// the one request that rotates a credential. That request runs on after
// its caller leaves (see refreshGrace).
func (s *Strategy) refreshDeviceSession(ctx context.Context, refresh func(context.Context) error) error {
	path, err := s.store.LockPath(ctx, "auth.json")
	if err != nil {
		return err
	}
	return withRefreshLock(ctx, path, func() error { return refresh(withRefresh(ctx)) })
}

// decodeDeviceToken reads a device session's token read:
// `{"access_token": text, "refresh_required": bool}`. The error never
// quotes the frame: it carries the token.
func decodeDeviceToken(raw []byte) (token string, refresh bool, err error) {
	malformed := fmt.Errorf("%w: the guest's device session token is malformed", ErrInternal)
	decoded, err := frame.Unmarshal(raw)
	if err != nil {
		return "", false, malformed
	}
	obj, ok := decoded.(value.Object)
	if !ok {
		return "", false, malformed
	}
	var sawToken, sawRefresh bool
	for _, f := range obj {
		switch f.Key {
		case "access_token":
			token, ok = f.Value.(string)
			ok = ok && !sawToken
			sawToken = true
		case "refresh_required":
			refresh, ok = f.Value.(bool)
			ok = ok && !sawRefresh
			sawRefresh = true
		default:
			ok = false
		}
		if !ok {
			return "", false, malformed
		}
	}
	if !sawToken || !sawRefresh || token == "" {
		return "", false, malformed
	}
	return token, refresh, nil
}

// MemoryLockError is why the memory the strategy lives in is not locked in
// RAM: its ProfileStore's guest, where its token, its access key or refresh
// token, and any client key read through the same store are held. It is
// [ProfileStore.MemoryLockError] of that store, asked now rather than when
// the strategy was made: under best-effort locking the guest can commit
// unlocked memory later, on a growth for a token exchange or a refresh.
// Nil while the memory is locked. It can be asked after Close.
func (s *Strategy) MemoryLockError() error { return s.store.MemoryLockError() }

// Close drops the strategy's cached token and unregisters its provider.
// It waits for the Token calls in flight, including a device session's
// refresh that a cancelled Token left running: that refresh finishes, for
// up to 10 seconds, so the rotated refresh token it brings is saved rather
// than lost. A Close called while another is running waits for it, and
// returns what it returns: once any Close has returned, the strategy's
// OIDC provider is not called again.
func (s *Strategy) Close() error {
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		<-done
		return s.closeErr
	}
	s.closed = true
	s.closeDone = make(chan struct{})
	s.mu.Unlock()
	defer close(s.closeDone)
	if s.stopLoop != nil {
		// A device session refresh the loop has sent runs on for the
		// grace, as a cancelled Token's does.
		s.stopLoop()
		<-s.loopDone
	}
	s.inflight.Wait()
	if s.providerID != 0 {
		s.store.root.inst.transport.unregister(s.providerID)
	}
	_, err := s.store.callArgs(context.Background(), func(i *instance) api.Function { return i.authFree }, guest.BufArg([]byte(s.handle)))
	if !errors.Is(err, ErrState) {
		s.closeErr = err
	}
	return s.closeErr
}
