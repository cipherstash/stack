package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// trustedCTS is the CTS service discovery names for testCRN's region, the
// only issuer a strategy that verifies accepts.
const trustedCTS = "https://ap-southeast-2.aws.cts.cipherstashmanaged.net/"

func signingKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signedJWT is a token as the trusted CTS issues it, signed by key.
func signedJWT(t *testing.T, key *rsa.PrivateKey, sub, workspace string) string {
	t.Helper()
	return signedClaims(t, key, map[string]any{
		"iss": trustedCTS, "sub": sub, "workspace": workspace,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
}

func signedClaims(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(`{"alg":"RS256","kid":"key"}`)) + "." + enc.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + enc.EncodeToString(signature)
}

// fakeCTS answers as the trusted CTS: it publishes key and issues token from
// every token endpoint.
type fakeCTS struct {
	t          *testing.T
	key        *rsa.PrivateKey
	token      string
	keyFetches atomic.Int32
	refreshes  atomic.Int32
}

func (f *fakeCTS) RoundTrip(r *http.Request) (*http.Response, error) {
	var body string
	switch r.URL.Path {
	case "/.well-known/jwks.json":
		if got := "https://" + r.URL.Host + "/"; got != trustedCTS {
			f.t.Errorf("signing keys asked of %s, want %s", got, trustedCTS)
		}
		f.keyFetches.Add(1)
		enc := base64.RawURLEncoding
		body = fmt.Sprintf(`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"key","n":%q,"e":%q}]}`,
			enc.EncodeToString(f.key.N.Bytes()), enc.EncodeToString(big.NewInt(int64(f.key.E)).Bytes()))
	case "/api/authorise":
		body = fmt.Sprintf(`{"accessToken":%q,"expiry":%d}`, f.token, time.Now().Add(time.Hour).Unix())
	case "/oauth/token":
		f.refreshes.Add(1)
		body = fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}`, f.token)
	default:
		f.t.Errorf("unexpected request %s", r.URL)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

// saveSession writes a login's auth.json, holding token and saying it is good
// until expires, into workspaceDir, and returns the file's path.
func saveSession(t *testing.T, workspaceDir, token string, expires time.Time) string {
	t.Helper()
	authJSON := filepath.Join(workspaceDir, "auth.json")
	write(t, authJSON, fmt.Sprintf(
		`{"access_token":%q,"refresh_token":"refresh-1","token_type":"Bearer","expires_at":%d,"region":"ap-southeast-2.aws","client_id":"client-1"}`,
		token, expires.Unix()))
	return authJSON
}

// Every strategy verifies by default: it hands out a token signed by the
// trusted CTS, refuses one signed by anyone else, and accepts that one only
// when told to skip verification.
func TestStrategiesVerifyTokensUnlessToldNotTo(t *testing.T) {
	guestOrSkip(t)
	key, forger := signingKey(t), signingKey(t)
	deviceSession := func(ctx context.Context, p *ProfileStore, opts ...StrategyOption) (*Strategy, error) {
		ws, err := p.WorkspaceStore(ctx, wsA)
		if err != nil {
			return nil, err
		}
		return ws.DeviceSession(ctx, opts...)
	}
	for _, strategy := range []struct {
		name, sub, workspace string
		// save writes the session the strategy reads, if it reads one.
		save func(t *testing.T, dir, token string)
		open func(context.Context, *ProfileStore, ...StrategyOption) (*Strategy, error)
	}{
		{
			name: "access key", sub: "CS|CSAKtestKeyId", workspace: "ZVATKW3VHMFG27DY",
			open: func(ctx context.Context, p *ProfileStore, opts ...StrategyOption) (*Strategy, error) {
				return p.AccessKey(ctx, testCRN, "CSAKtestKeyId.testKeySecret", opts...)
			},
		},
		{
			name: "OIDC", sub: "CS|user", workspace: "ZVATKW3VHMFG27DY",
			open: func(ctx context.Context, p *ProfileStore, opts ...StrategyOption) (*Strategy, error) {
				idp := OIDCProviderFunc(func(context.Context) (string, error) { return "idp-token", nil })
				return p.OIDC(ctx, testCRN, idp, opts...)
			},
		},
		{
			name: "saved device session", sub: "CS|user", workspace: wsA,
			save: func(t *testing.T, dir, token string) {
				saveSession(t, dir, token, time.Now().Add(time.Hour))
			},
			open: deviceSession,
		},
		{
			// The expired session is genuine: the refreshed token is the
			// one under test.
			name: "refreshed device session", sub: "CS|user", workspace: wsA,
			save: func(t *testing.T, dir, _ string) {
				saveSession(t, dir, signedJWT(t, key, "CS|user", wsA), time.Now().Add(-time.Hour))
			},
			open: deviceSession,
		},
	} {
		for _, tc := range []struct {
			name    string
			signer  *rsa.PrivateKey
			opts    []StrategyOption
			refused bool
		}{
			{name: "genuine", signer: key},
			{name: "forged", signer: forger, refused: true},
			{name: "forged and skipped", signer: forger, opts: []StrategyOption{WithSkipTokenVerification()}},
		} {
			t.Run(strategy.name+"/"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				cts := &fakeCTS{t: t, key: key, token: signedJWT(t, tc.signer, strategy.sub, strategy.workspace)}
				dir, workspaceDir := expiredDeviceProfile(t)
				if strategy.save != nil {
					strategy.save(t, workspaceDir, cts.token)
				}
				profile, err := Open(ctx, dir, WithRoundTripper(cts))
				if err != nil {
					t.Fatal(err)
				}
				defer profile.Close()
				s, err := strategy.open(ctx, profile, tc.opts...)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				got, err := s.Token(ctx)
				if tc.refused {
					if !errors.Is(err, ErrConfig) || got != "" {
						t.Fatalf("Token = %q, %v, want ErrConfig", got, err)
					}
					wantCode(t, err, "stack_auth::invalid_token")
					return
				}
				if err != nil || got != cts.token {
					t.Fatalf("Token = %q, %v, want the issued token", got, err)
				}
				if len(tc.opts) > 0 && cts.keyFetches.Load() != 0 {
					t.Errorf("signing keys fetched %d times though verification is skipped", cts.keyFetches.Load())
				}
			})
		}
	}
}

// Reading a saved session again asks CTS for nothing more, and a refused one
// is never refreshed: only an expired session is, under the refresh lock.
func TestSavedDeviceSessionIsVerifiedWithoutRefreshing(t *testing.T) {
	guestOrSkip(t)
	key, forger := signingKey(t), signingKey(t)
	for _, tc := range []struct {
		name   string
		signer *rsa.PrivateKey
	}{{"genuine", key}, {"forged", forger}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cts := &fakeCTS{t: t, key: key, token: signedJWT(t, tc.signer, "CS|user", wsA)}
			dir, workspaceDir := expiredDeviceProfile(t)
			saveSession(t, workspaceDir, cts.token, time.Now().Add(time.Hour))
			profile, err := Open(ctx, dir, WithRoundTripper(cts))
			if err != nil {
				t.Fatal(err)
			}
			defer profile.Close()
			ws, err := profile.WorkspaceStore(ctx, wsA)
			if err != nil {
				t.Fatal(err)
			}
			s, err := ws.DeviceSession(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for range 3 {
				if _, err := s.Token(ctx); (err == nil) != (tc.signer == key) {
					t.Fatalf("Token error = %v", err)
				}
			}
			if cts.keyFetches.Load() != 1 {
				t.Errorf("signing keys fetched %d times, want 1", cts.keyFetches.Load())
			}
			if cts.refreshes.Load() != 0 {
				t.Errorf("refreshes = %d, want 0", cts.refreshes.Load())
			}
		})
	}
}

// savedSession opens a device session on wsA's store, whose auth.json holds
// token and says it is good until expires.
func savedSession(t *testing.T, cts *fakeCTS, token string, expires time.Time) (s *Strategy, authJSON string) {
	t.Helper()
	ctx := context.Background()
	dir, workspaceDir := expiredDeviceProfile(t)
	authJSON = saveSession(t, workspaceDir, token, expires)
	profile, err := Open(ctx, dir, WithRoundTripper(cts))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = profile.Close() })
	ws, err := profile.WorkspaceStore(ctx, wsA)
	if err != nil {
		t.Fatal(err)
	}
	s, err = ws.DeviceSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s, authJSON
}

// A genuine session for another workspace is refused, fresh or expired: the
// strategy is held to the store's workspace, not to the one its file names.
func TestDeviceSessionIsHeldToTheStoresWorkspace(t *testing.T) {
	guestOrSkip(t)
	key := signingKey(t)
	for name, expires := range map[string]time.Time{
		"fresh": time.Now().Add(time.Hour), "expired": time.Now().Add(-time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			other := signedJWT(t, key, "CS|user", "ZVATKW3VHMFG27DY")
			cts := &fakeCTS{t: t, key: key, token: other}
			s, _ := savedSession(t, cts, other, expires)
			got, err := s.Token(context.Background())
			if !errors.Is(err, ErrConfig) || got != "" {
				t.Fatalf("Token = %q, %v, want ErrConfig", got, err)
			}
			wantCode(t, err, "stack_auth::workspace_mismatch")
			if n := cts.refreshes.Load(); n != 0 {
				t.Errorf("refreshes = %d, want 0: it is not this workspace's credential to spend", n)
			}
		})
	}
}

// With no access key, Auto takes the session of the workspace CS_WORKSPACE_CRN
// names, as Rust's AutoStrategy does, and holds it to the CRN's region.
func TestAutoTakesTheSessionOfTheConfiguredWorkspace(t *testing.T) {
	guestOrSkip(t)
	key := signingKey(t)
	const wsCRN = "ZVATKW3VHMFG27DY"
	for _, tc := range []struct {
		name, crn, want string
		wantErr         error
		expired         bool
	}{
		{name: "no CRN", want: wsA},
		{name: "a CRN", crn: testCRN, want: wsCRN},
		{name: "a CRN with no session", crn: "crn:ap-southeast-2.aws:BBBBBBBBBBBBBBBB", wantErr: ErrNotAuthenticated},
		{name: "a CRN in another region", crn: "crn:us-east-1.aws:" + wsCRN, wantErr: ErrConfig},
		{name: "a CRN in another region, expired", crn: "crn:us-east-1.aws:" + wsCRN, wantErr: ErrConfig, expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			t.Setenv("CS_WORKSPACE_CRN", tc.crn)
			if tc.crn == "" {
				if err := os.Unsetenv("CS_WORKSPACE_CRN"); err != nil {
					t.Fatal(err)
				}
			}
			tokens := map[string]string{
				wsA: signedJWT(t, key, "CS|user", wsA), wsCRN: signedJWT(t, key, "CS|user", wsCRN),
			}
			cts := &fakeCTS{t: t, key: key, token: tokens[wsCRN]}
			dir := t.TempDir()
			expires := time.Now().Add(time.Hour)
			if tc.expired {
				expires = time.Now().Add(-time.Hour)
			}
			for workspace, token := range tokens {
				workspaceDir := filepath.Join(dir, "workspaces", workspace)
				if err := os.MkdirAll(workspaceDir, 0o700); err != nil {
					t.Fatal(err)
				}
				saveSession(t, workspaceDir, token, expires)
			}
			profile, err := Open(ctx, dir, WithRoundTripper(cts))
			if err != nil {
				t.Fatal(err)
			}
			defer profile.Close()
			if err := profile.SetCurrentWorkspace(ctx, wsA); err != nil {
				t.Fatal(err)
			}
			var got string
			s, err := profile.Auto(ctx)
			if err == nil {
				defer s.Close()
				got, err = s.Token(ctx)
			}
			if !errors.Is(err, tc.wantErr) || got != tokens[tc.want] {
				t.Fatalf("Token = %q, %v, want workspace %q's, %v", got, err, tc.want, tc.wantErr)
			}
			if n := cts.refreshes.Load(); n != 0 {
				t.Errorf("refreshes = %d, want 0", n)
			}
		})
	}
}

// A mock that answers a refresh does not replace the saved session, which
// still works once requests go to the trusted CTS again.
func TestRefusedRefreshLeavesTheSavedSession(t *testing.T) {
	guestOrSkip(t)
	key := signingKey(t)
	claims := map[string]any{
		"iss": "https://mock.example.com/", "sub": "CS|user", "workspace": wsA,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	cts := &fakeCTS{t: t, key: key, token: signedClaims(t, key, claims)}
	s, authJSON := savedSession(t, cts, signedJWT(t, key, "CS|user", wsA), time.Now().Add(-time.Hour))
	before, err := os.ReadFile(authJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Token(context.Background()); !errors.Is(err, ErrConfig) {
		t.Fatalf("Token error = %v, want ErrConfig", err)
	}
	after, err := os.ReadFile(authJSON)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("the refused refresh changed auth.json")
	}
	cts.token = signedJWT(t, key, "CS|user", wsA)
	if got, err := s.Token(context.Background()); err != nil || got != cts.token {
		t.Fatalf("Token = %q, %v, want the refreshed token", got, err)
	}
}

// With this machine's clock ahead of CTS's, a token's own expiry passes before
// the saved one does. The session is refreshed then, but not on every call.
func TestSessionWhoseJWTHasExpiredIsRefreshed(t *testing.T) {
	guestOrSkip(t)
	key := signingKey(t)
	lapsed := signedClaims(t, key, map[string]any{
		"iss": trustedCTS, "sub": "CS|user", "workspace": wsA,
		"iat": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-10 * time.Minute).Unix(),
	})
	for _, tc := range []struct {
		name, refreshed string
		refused         bool
	}{
		{name: "refreshed", refreshed: signedJWT(t, key, "CS|user", wsA)},
		{name: "refresh does not help", refreshed: lapsed, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cts := &fakeCTS{t: t, key: key, token: tc.refreshed}
			s, _ := savedSession(t, cts, lapsed, time.Now().Add(time.Hour))
			for range 3 {
				got, err := s.Token(context.Background())
				if tc.refused {
					if !errors.Is(err, ErrConfig) {
						t.Fatalf("Token error = %v, want ErrConfig", err)
					}
				} else if err != nil || got != tc.refreshed {
					t.Fatalf("Token = %q, %v, want the refreshed token", got, err)
				}
			}
			if n := cts.refreshes.Load(); n != 1 {
				t.Errorf("refreshes = %d, want 1", n)
			}
		})
	}
}

// A call whose ctx is already done does not start, so it cannot take the
// profile down with it.
func TestFinishedContextLeavesTheProfileOpen(t *testing.T) {
	guestOrSkip(t)
	key := signingKey(t)
	cts := &fakeCTS{t: t, key: key, token: signedJWT(t, key, "CS|user", wsA)}
	s, _ := savedSession(t, cts, cts.token, time.Now().Add(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Token(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Token error = %v, want context.Canceled", err)
	}
	if got, err := s.Token(context.Background()); err != nil || got != cts.token {
		t.Fatalf("Token = %q, %v, want the profile still open", got, err)
	}
}
