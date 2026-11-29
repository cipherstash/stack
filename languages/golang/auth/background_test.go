package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// A strategy's token is refreshed in the background, ahead of its expiry,
// so no caller with a token that still works waits for the token service.

// shortTokenServer answers access-key exchanges with tokens that last
// lifetime, named by the exchange's number ("1", "2", ...). Every exchange
// after the first is announced on refreshing and answered after delay.
func shortTokenServer(t *testing.T, lifetime, delay time.Duration) (server *httptest.Server, requests *atomic.Int32, refreshing chan struct{}) {
	t.Helper()
	requests = new(atomic.Int32)
	refreshing = make(chan struct{}, 64)
	var issuer string
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		n := requests.Add(1)
		if n > 1 {
			select {
			case refreshing <- struct{}{}:
			default:
			}
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"accessToken":%q,"expiry":%d}`, testJWTFor(t, issuer, fmt.Sprint(n)), time.Now().Add(lifetime).Unix())
	}))
	issuer = server.URL
	t.Cleanup(server.Close)
	return server, requests, refreshing
}

// A token inside the 90-second refresh window still works: the caller
// gets it at once, and neither starts nor waits for its refresh.
func TestACallerWithAValidTokenDoesNotWaitForItsRefresh(t *testing.T) {
	guestOrSkip(t)
	const delay = time.Second
	server, _, _ := shortTokenServer(t, 60*time.Second, delay)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	strategy, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer strategy.Close()

	if token, err := strategy.Token(context.Background()); err != nil || jwtSubject(t, token) != "1" {
		t.Fatalf("the first Token: %q, %v", token, err)
	}
	start := time.Now()
	token, err := strategy.Token(context.Background())
	if waited := time.Since(start); waited > delay/4 {
		t.Errorf("the caller waited %v for a refresh its valid token did not need", waited)
	}
	if err != nil || jwtSubject(t, token) != "1" {
		t.Errorf("got %q, %v, want the current token, %q", jwtSubject(t, token), err, "1")
	}
}

// A token in use is refreshed before it expires, with no caller asking.
func TestATokenInUseIsRefreshedBeforeItExpires(t *testing.T) {
	guestOrSkip(t)
	const lifetime = 4 * time.Second
	server, requests, refreshing := shortTokenServer(t, lifetime, 0)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	// The floor is off. The token lasts less than the default floor, and
	// this test is about the refresh no caller makes.
	strategy, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL), WithRefreshFloor(0))
	if err != nil {
		t.Fatal(err)
	}
	defer strategy.Close()

	// The first Token exchanges. The second uses the token, so it is due a
	// refresh ahead of its expiry, which no caller makes: the token still
	// works.
	if _, err := strategy.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if token, err := strategy.Token(context.Background()); err != nil || jwtSubject(t, token) != "1" {
		t.Fatalf("the second Token: %q, %v: a caller refreshed a token that still worked", jwtSubject(t, token), err)
	}
	select {
	case <-refreshing:
	case <-time.After(lifetime):
		t.Fatalf("no refresh before the token expired: %d exchanges", requests.Load())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		token, err := strategy.Token(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if jwtSubject(t, token) == "2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the refreshed token was never handed out: still %q", jwtSubject(t, token))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// loopEnded reports whether a refresh loop has returned.
func loopEnded(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// Close ends the strategy's refresh loop before it returns.
func TestClosingAStrategyEndsItsRefreshLoop(t *testing.T) {
	guestOrSkip(t)
	server, _, _ := shortTokenServer(t, time.Hour, 0)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	strategy, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	// Used twice, so the loop sleeps until the refresh ahead is due.
	for range 2 {
		if _, err := strategy.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	done := strategy.loopDone
	if err := strategy.Close(); err != nil {
		t.Fatal(err)
	}
	if !loopEnded(done) {
		t.Fatal("Close returned with the refresh loop still running")
	}
}

// Closing the profile ends the refresh loops of its strategies, which
// their own Close then finds ended.
func TestClosingTheProfileEndsItsStrategiesRefreshLoops(t *testing.T) {
	_, store := profile(t)
	server, _, _ := shortTokenServer(t, time.Hour, 0)
	key, err := store.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	ws, err := store.WorkspaceStore(context.Background(), wsA)
	if err != nil {
		t.Fatal(err)
	}
	device, err := ws.DeviceSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Strategy{key, device} {
		eventually(t, "the refresh loop ended", func() bool { return loopEnded(s.loopDone) })
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A strategy its application never closes is still collected: its refresh
// loop holds it only weakly, and ends when it goes.
func TestAForgottenStrategysRefreshLoopEnds(t *testing.T) {
	guestOrSkip(t)
	server, _, _ := shortTokenServer(t, time.Hour, 0)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	done := func() <-chan struct{} {
		strategy, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := strategy.Token(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		return strategy.loopDone
	}()
	eventually(t, "the forgotten strategy's loop ended", func() bool {
		runtime.GC()
		return loopEnded(done)
	})
}

// Every refresh loop a test started has ended once its strategies and
// profiles are closed.
func TestNoRefreshLoopOutlivesItsStrategies(t *testing.T) {
	guestOrSkip(t)
	server, _, _ := shortTokenServer(t, time.Hour, 0)
	before := refreshLoops.Load()
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var strategies []*Strategy
	for range 4 {
		s, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
		strategies = append(strategies, s)
	}
	if n := refreshLoops.Load() - before; n < 4 {
		t.Fatalf("%d refresh loops started for 4 strategies", n)
	}
	for _, s := range strategies {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := profile.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "every refresh loop this test started ended", func() bool { return refreshLoops.Load() <= before })
}

// deviceSessionWith opens a profile whose workspace holds the session in
// auth.json, and that workspace's device session strategy against
// baseURL.
func deviceSessionWith(t *testing.T, authJSON, baseURL string, opts ...StrategyOption) *Strategy {
	t.Helper()
	guestOrSkip(t)
	dir := t.TempDir()
	workspaceDir := filepath.Join(dir, "workspaces", wsA)
	if err := os.MkdirAll(workspaceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(workspaceDir, "auth.json"), authJSON)
	profile, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = profile.Close() })
	ws, err := profile.WorkspaceStore(context.Background(), wsA)
	if err != nil {
		t.Fatal(err)
	}
	strategy, err := ws.DeviceSession(context.Background(), append([]StrategyOption{WithBaseURL(baseURL)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = strategy.Close() })
	return strategy
}

// While a device session's failed refresh backs off, a caller with an
// expired token gets that refresh's error again. The status is the same:
// a transport failure is still ErrTransport.
func TestADeviceSessionsReplayedRefreshErrorKeepsItsKind(t *testing.T) {
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()
	strategy := deviceSessionWith(t, fmt.Sprintf(
		`{"access_token":"old","refresh_token":"refresh-1","token_type":"Bearer","expires_at":%d,"region":"ap-southeast-2.aws","client_id":"client-1"}`,
		time.Now().Add(-time.Minute).Unix()), unreachable.URL)

	// The first call refreshes and fails; the calls after it, during the
	// backoff, get that failure again.
	for i := range 10 {
		if _, err := strategy.Token(context.Background()); !errors.Is(err, ErrTransport) {
			t.Fatalf("call %d: %v, want ErrTransport", i, err)
		}
	}
}

// A device session token with no refresh token cannot be refreshed, so no
// refresh is ever due for it. The refresh loop never takes the auth.json
// lock for a refresh that cannot happen.
func TestADeviceSessionWithNoRefreshTokenIsNeverDueARefresh(t *testing.T) {
	strategy := deviceSessionWith(t, fmt.Sprintf(
		`{"access_token":"only","token_type":"Bearer","expires_at":%d,"region":"ap-southeast-2.aws","client_id":"client-1"}`,
		time.Now().Add(time.Hour).Unix()), "https://cts.invalid/")

	if token, err := strategy.Token(context.Background()); err != nil || token != "only" {
		t.Fatalf("Token: %q, %v", token, err)
	}
	if _, idle, err := strategy.nextRefresh(context.Background()); err != nil || !idle {
		t.Fatalf("a refresh is due (idle %v, %v): the token has no refresh token", idle, err)
	}
}

// refreshingServer answers a device session's refresh with a fresh token
// and counts the refreshes.
func refreshingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests.Add(1)
		fmt.Fprint(w, `{"access_token":"fresh","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}`)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

// deviceSessionExpiringIn is auth.json for a device session whose token
// expires in left.
func deviceSessionExpiringIn(left time.Duration) string {
	return fmt.Sprintf(
		`{"access_token":"old","refresh_token":"refresh-1","token_type":"Bearer","expires_at":%d,"region":"ap-southeast-2.aws","client_id":"client-1"}`,
		time.Now().Add(left).Unix())
}

// A device session token with less than the refresh floor left is
// refreshed before the caller gets a token. Above the floor the caller
// gets the token at once.
func TestADeviceSessionTokenUnderTheFloorIsRefreshedFirst(t *testing.T) {
	server, requests := refreshingServer(t)
	under := deviceSessionWith(t, deviceSessionExpiringIn(15*time.Second), server.URL)
	if token, err := under.Token(context.Background()); err != nil || token != "fresh" {
		t.Fatalf("under the default floor: %q, %v, want the refreshed token", token, err)
	}

	above := deviceSessionWith(t, deviceSessionExpiringIn(60*time.Second), server.URL)
	before := requests.Load()
	if token, err := above.Token(context.Background()); err != nil || token != "old" {
		t.Fatalf("above the floor: %q, %v, want the current token", token, err)
	}
	if requests.Load() != before {
		t.Fatal("a caller above the floor refreshed")
	}
}

// WithRefreshFloor sets the floor. Under a 5-second floor, a token with 15
// seconds left is handed out at once. Under a 70-second floor, a token
// with 60 seconds left is refreshed first. A negative floor is ErrConfig.
func TestWithRefreshFloorSetsTheFloor(t *testing.T) {
	server, _ := refreshingServer(t)
	lower := deviceSessionWith(t, deviceSessionExpiringIn(15*time.Second), server.URL, WithRefreshFloor(5*time.Second))
	if token, err := lower.Token(context.Background()); err != nil || token != "old" {
		t.Fatalf("under a 5 s floor: %q, %v, want the current token", token, err)
	}
	higher := deviceSessionWith(t, deviceSessionExpiringIn(60*time.Second), server.URL, WithRefreshFloor(70*time.Second))
	if token, err := higher.Token(context.Background()); err != nil || token != "fresh" {
		t.Fatalf("under a 70 s floor: %q, %v, want the refreshed token", token, err)
	}

	tokens, _, _ := shortTokenServer(t, time.Hour, 0)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	if _, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(tokens.URL), WithRefreshFloor(-time.Second)); !errors.Is(err, ErrConfig) {
		t.Fatalf("a negative floor: %v, want ErrConfig", err)
	}
}

// An access key's token with less than the floor left is refreshed by the
// call that gets it.
func TestAnAccessKeyTokenUnderTheFloorIsRefreshedFirst(t *testing.T) {
	guestOrSkip(t)
	server, _, _ := shortTokenServer(t, 60*time.Second, 0)
	profile, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	strategy, err := profile.AccessKey(context.Background(), testCRN, "CSAKtestKeyId.testKeySecret", WithBaseURL(server.URL), WithRefreshFloor(70*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer strategy.Close()
	if _, err := strategy.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if token, err := strategy.Token(context.Background()); err != nil || jwtSubject(t, token) != "2" {
		t.Fatalf("the second Token: %q, %v, want the refreshed token", jwtSubject(t, token), err)
	}
}

func TestRefreshFloorSecsRoundsUp(t *testing.T) {
	for _, c := range []struct {
		floor time.Duration
		want  uint64
	}{{0, 0}, {time.Millisecond, 1}, {30 * time.Second, 30}, {30*time.Second + 1, 31}, {math.MaxInt64, uint64(math.MaxInt64/time.Second) + 1}} {
		floor := c.floor
		got, err := strategyOptions{refreshFloor: &floor}.refreshFloorSecs()
		if err != nil || got == nil || *got != c.want {
			t.Errorf("%v: %v, %v, want %d", c.floor, got, err, c.want)
		}
	}
}
