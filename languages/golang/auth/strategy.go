package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"

	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/tetratelabs/wazero/api"
)

// StrategyOption configures an auth strategy.
type StrategyOption func(*strategyOptions)

type strategyOptions struct {
	baseURL          string
	cacheCapacity    *uint32
	skipVerification bool
}

// WithBaseURL overrides CTS service discovery for one strategy. It changes
// where tokens are requested, not which are accepted: tokens from a CTS other
// than the one for the workspace's region are refused unless the strategy is
// also given [WithSkipTokenVerification].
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

// WithSkipTokenVerification hands tokens out without verifying them.
//
// By default every token is checked against the signing keys published by the
// CTS for the workspace's region, and one that fails is refused with
// [ErrConfig]. A local mock's tokens always fail, because they name
// another issuer.
//
// With verification skipped the strategy trusts whatever the auth URL returned.
// Whoever controls that URL, or the profile directory, can hand the client a
// token that sends its key requests to a ZeroKMS of their choosing. Use it
// only for a CTS you control. No environment variable has this effect.
func WithSkipTokenVerification() StrategyOption {
	return func(o *strategyOptions) { o.skipVerification = true }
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
	mu         sync.Mutex
	closed     bool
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
	return s.newStrategy(ctx, struct {
		Kind             string `json:"kind"`
		CRN              string `json:"crn"`
		Key              string `json:"access_key"`
		BaseURL          string `json:"base_url,omitempty"`
		SkipVerification bool   `json:"skip_token_verification,omitempty"`
	}{"access_key", crn, key, o.baseURL, o.skipVerification}, false)
}

// OIDC constructs stack-auth's federation strategy. provider is called on
// every Token call for the IdP JWT of the user that call is for; the
// strategy keeps one CTS token per distinct JWT and mints a new one only
// for a JWT that has no unexpired token. [WithCacheCapacity] sets how many
// JWTs that cache holds.
func (s *ProfileStore) OIDC(ctx context.Context, crn string, provider OIDCProvider, opts ...StrategyOption) (*Strategy, error) {
	if crn == "" || provider == nil {
		return nil, ErrConfig
	}
	o := strategyConfig(opts)
	id := s.root.inst.transport.register(provider)
	config := struct {
		Kind             string  `json:"kind"`
		CRN              string  `json:"crn"`
		Provider         uint32  `json:"provider"`
		BaseURL          string  `json:"base_url,omitempty"`
		CacheCapacity    *uint32 `json:"cache_capacity,omitempty"`
		SkipVerification bool    `json:"skip_token_verification,omitempty"`
	}{"oidc", crn, id, o.baseURL, o.cacheCapacity, o.skipVerification}
	strategy, err := s.newStrategy(ctx, config, false)
	if err != nil {
		s.root.inst.transport.unregister(id)
		return nil, err
	}
	strategy.providerID = id
	return strategy, nil
}

// DeviceSession uses this workspace store's auth.json. Fresh tokens are read
// without a lock. A refresh takes the same cross-process lock as the Rust
// CLI, then the guest re-reads and saves before the lock is released.
//
// Unless given [WithSkipTokenVerification], it returns tokens for this store's
// workspace only.
func (s *ProfileStore) DeviceSession(ctx context.Context, opts ...StrategyOption) (*Strategy, error) {
	return s.deviceSession(ctx, "", opts...)
}

// deviceSession is DeviceSession held to the region of crn as well, when it is
// not empty. crn must name this store's workspace.
func (s *ProfileStore) deviceSession(ctx context.Context, crn string, opts ...StrategyOption) (*Strategy, error) {
	if s.dir == guestRoot {
		return nil, ErrConfig
	}
	o := strategyConfig(opts)
	return s.newStrategy(ctx, struct {
		Kind             string `json:"kind"`
		Dir              string `json:"workspace_dir"`
		CRN              string `json:"crn,omitempty"`
		BaseURL          string `json:"base_url,omitempty"`
		SkipVerification bool   `json:"skip_token_verification,omitempty"`
	}{"device_session", s.dir, crn, o.baseURL, o.skipVerification}, true)
}

// Auto follows stack-auth's detection order against the Go host's
// environment: access key first, then a stored device session. The session is
// that of the workspace CS_WORKSPACE_CRN names, or of the current workspace when
// that variable is not set. With no session for it, the error is
// [ErrNotAuthenticated].
func (s *ProfileStore) Auto(ctx context.Context, opts ...StrategyOption) (*Strategy, error) {
	crn, crnSet := os.LookupEnv("CS_WORKSPACE_CRN")
	var crnWorkspace []byte
	if crnSet {
		var err error
		crnWorkspace, err = s.callArgs(ctx, func(i *instance) api.Function { return i.authValidateCRN }, guest.BufArg([]byte(crn)))
		if err != nil {
			return nil, err
		}
	}
	if key, keySet := os.LookupEnv("CS_CLIENT_ACCESS_KEY"); keySet {
		if !crnSet {
			return nil, ErrConfig
		}
		return s.AccessKey(ctx, crn, key, opts...)
	}
	var workspace *ProfileStore
	var err error
	if crnSet {
		workspace, err = s.WorkspaceStore(ctx, string(crnWorkspace))
	} else {
		workspace, err = s.CurrentWorkspaceStore(ctx)
	}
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
	return workspace.deviceSession(ctx, crn, opts...)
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

// Token gets the current CTS bearer credential. Device sessions read a fresh
// token without a file lock; only a refresh call takes the cross-process lock.
//
// Unless the strategy was given [WithSkipTokenVerification], the token is
// verified first. That fetches the region CTS's signing keys at most once an
// hour, or once a minute while a token does not verify, so even a fresh saved
// session can need the network and fail with [ErrTransport].
//
// A ctx that ends while a request is in progress closes the profile and
// every strategy opened from it: later calls return [ErrState]. Give ctx enough
// time for an HTTP request, and open the profile again after one is cut short.
func (s *Strategy) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrState
	}
	ctx, status := withAuthHTTPStatus(ctx)
	token, err := s.token(ctx)
	return token, status.wrap(err)
}

// token is Token under the strategy's lock: a read, then a locked refresh
// for a device session that needs one.
func (s *Strategy) token(ctx context.Context) (string, error) {
	call := func(export func(*instance) api.Function) (string, error) {
		out, err := s.store.callArgs(ctx, export, guest.BufArg([]byte(s.handle)))
		if err != nil {
			return "", err
		}
		defer guest.Wipe(out)
		return string(out), nil
	}
	token, err := call(func(i *instance) api.Function { return i.authToken })
	if !s.device || !errors.Is(err, guest.ErrAuthRefreshRequired) {
		return token, err
	}
	path, err := s.store.LockPath(ctx, "auth.json")
	if err != nil {
		return "", err
	}
	err = withRefreshLock(ctx, path, func() error {
		var err error
		token, err = call(func(i *instance) api.Function { return i.authRefresh })
		return err
	})
	return token, err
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
func (s *Strategy) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.providerID != 0 {
		s.store.root.inst.transport.unregister(s.providerID)
	}
	_, err := s.store.callArgs(context.Background(), func(i *instance) api.Function { return i.authFree }, guest.BufArg([]byte(s.handle)))
	if errors.Is(err, ErrState) {
		return nil
	}
	return err
}
