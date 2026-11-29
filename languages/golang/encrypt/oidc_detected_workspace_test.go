package encrypt

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/auth"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
)

var idpToken = auth.OIDCProviderFunc(func(context.Context) (string, error) { return "idp-token", nil })

func resolveDetected(t *testing.T) (*resolvedCredentials, error) {
	t.Helper()
	return resolveDetectedWith(t, OIDCFederationWithDetectedWorkspace(idpToken))
}

func resolveDetectedWith(t *testing.T, creds Credentials) (*resolvedCredentials, error) {
	t.Helper()
	resolved, err := creds.resolve(context.Background(), resolveOptions{Transport: http.DefaultTransport})
	if err == nil {
		t.Cleanup(func() { _ = resolved.Close() })
	}
	return resolved, err
}

// With CS_WORKSPACE_CRN set and no profile at all, the variable names the
// workspace the token is federated into. The key comes from the
// environment only because the caller chose ClientKeyFromEnv.
func TestOIDCFederationWithDetectedWorkspaceTakesTheVariable(t *testing.T) {
	authGuestOrSkip(t)
	cleanEnv(t, filepath.Join(t.TempDir(), "absent"))
	cts := newAuthServer(t)
	t.Setenv(envWorkspaceCRN, testCRN)
	t.Setenv(envClientID, testClientID)
	t.Setenv(envClientKey, testClientKey)
	resolved, err := resolveDetectedWith(t, OIDCFederationWithDetectedWorkspace(idpToken).WithClientKey(ClientKeyFromEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ClientID != testClientID {
		t.Errorf("ClientID = %q, want the environment's", resolved.ClientID)
	}
	resolved.ClientKey.Wipe()
	if got := token(t, resolved); got != cts.jwt {
		t.Fatalf("token = %q, want the federated one", got)
	}
}

// With no variable, the workspace is the one the CLI's saved session names,
// and the client key is that workspace's key in the same profile.
func TestOIDCFederationWithDetectedWorkspaceTakesTheCLISession(t *testing.T) {
	authGuestOrSkip(t)
	// The session's token names testCRN's workspace, which is the one the
	// test CTS mints tokens for. A token for any other workspace is refused.
	// The session is saved under testWorkspace, which also has a key: the
	// key must be the detected workspace's, not that one.
	cts := newAuthServer(t)
	dir := newProfile(t, loggedIn(cts.jwt))
	addWorkspaceKey(t, dir, testCRNWorkspace, namedClientID)
	cleanEnv(t, dir)
	t.Setenv("CS_CTS_HOST", cts.URL)
	resolved, err := resolveDetected(t)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ClientID != namedClientID || guest.KeyBytes(resolved.ClientKey) == nil {
		t.Errorf("ClientID = %q, want the detected workspace's %q", resolved.ClientID, namedClientID)
	}
	resolved.ClientKey.Wipe()
	if got := token(t, resolved); got != cts.jwt {
		t.Fatalf("token = %q, want the federated one", got)
	}
}

func TestOIDCFederationWithDetectedWorkspaceWithNeitherIsNoCredentials(t *testing.T) {
	authGuestOrSkip(t)
	cleanEnv(t, filepath.Join(t.TempDir(), "absent"))
	t.Setenv(envClientID, testClientID)
	t.Setenv(envClientKey, testClientKey)
	_, err := resolveDetected(t)
	if !errors.Is(err, ErrNoCredentials) || !errors.Is(err, auth.ErrNotAuthenticated) {
		t.Fatalf("error = %v, want ErrNoCredentials and auth.ErrNotAuthenticated", err)
	}
	// What to do, and why the profile was not read.
	for _, want := range []string{envWorkspaceCRN, "stash auth login", "absent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

// A CS_WORKSPACE_CRN that is not a CRN is a configuration error, never a
// reason to use the profile's workspace.
func TestOIDCFederationWithDetectedWorkspaceRefusesAnInvalidVariable(t *testing.T) {
	authGuestOrSkip(t)
	cts := newAuthServer(t)
	cleanEnv(t, newProfile(t, loggedIn(cts.jwt)))
	t.Setenv(envWorkspaceCRN, "not-a-crn")
	_, err := resolveDetected(t)
	if !errors.Is(err, auth.ErrConfig) || errors.Is(err, ErrNoCredentials) {
		t.Fatalf("error = %v, want auth.ErrConfig", err)
	}
	if cts.calls.Load() != 0 {
		t.Fatalf("exchanges: %d, want none", cts.calls.Load())
	}
}

func TestOIDCFederationWithDetectedWorkspaceIsComparableAndPrintable(t *testing.T) {
	a := OIDCFederationWithDetectedWorkspace(nil)
	b := OIDCFederationWithDetectedWorkspace(nil)
	if a == b {
		t.Fatal("two credentials compare equal")
	}
	_ = map[Credentials]bool{a: true, b: true}
	if got := a.String(); got != "encrypt.OIDCFederationWithDetectedWorkspace" {
		t.Fatalf("String() = %q", got)
	}
	if got := a.WithClientKey(ClientKeyFromEnv()).String(); got != "encrypt.OIDCFederationWithDetectedWorkspace{client_key: encrypt.ClientKeyFromEnv}" {
		t.Fatalf("String() with a source = %q", got)
	}
}

// The default client key is the detected workspace's, from the profile. With
// CS_WORKSPACE_CRN naming one workspace and the CLI on another, the key is
// the named workspace's, or there is none. It is never the CLI's current
// workspace's, and never the environment's.
func TestOIDCFederationWithDetectedWorkspaceReadsTheKeyOfTheDetectedWorkspace(t *testing.T) {
	authGuestOrSkip(t)
	t.Run("the variable's workspace has a key", func(t *testing.T) {
		dir := newProfile(t, loggedIn("profile-token"))
		addWorkspaceKey(t, dir, testCRNWorkspace, namedClientID)
		cleanEnv(t, dir)
		t.Setenv(envWorkspaceCRN, testCRN)
		setUnusableKeyVariables(t)
		resolved, err := resolveDetected(t)
		if err != nil {
			t.Fatalf("resolve: %v (the environment was read, or the key was not found)", err)
		}
		if resolved.ClientID != namedClientID {
			t.Errorf("ClientID = %q, want the detected workspace's %q", resolved.ClientID, namedClientID)
		}
	})
	t.Run("the variable's workspace has no key", func(t *testing.T) {
		// The CLI's current workspace has a key, and so does the
		// environment. Neither is read.
		cleanEnv(t, newProfile(t, loggedIn("profile-token")))
		t.Setenv(envWorkspaceCRN, testCRN)
		t.Setenv(envClientID, testClientID)
		t.Setenv(envClientKey, testClientKey)
		resolved, err := resolveDetected(t)
		if err == nil {
			t.Fatalf("resolved with ClientID %q, want no key", resolved.ClientID)
		}
		for _, want := range []error{ErrNoCredentials, auth.ErrNotFound} {
			if !errors.Is(err, want) {
				t.Errorf("error %v, want %v", err, want)
			}
		}
		if !strings.Contains(err.Error(), testCRN) {
			t.Errorf("error %q does not name the detected workspace", err)
		}
	})
	t.Run("the environment is not read with no profile", func(t *testing.T) {
		cleanEnv(t, filepath.Join(t.TempDir(), "absent"))
		t.Setenv(envWorkspaceCRN, testCRN)
		t.Setenv(envClientID, testClientID)
		t.Setenv(envClientKey, testClientKey)
		resolved, err := resolveDetected(t)
		if err == nil {
			t.Fatalf("resolved with ClientID %q, want no key", resolved.ClientID)
		}
		if !errors.Is(err, ErrNoCredentials) || !errors.Is(err, auth.ErrNoProfile) {
			t.Errorf("error %v, want ErrNoCredentials and auth.ErrNoProfile", err)
		}
	})
}

// WithClientKey on the detected form is honoured as it is on
// OIDCFederation: the source is the only place the key comes from, a
// profile source for another workspace is refused, and a key the source
// holds is wiped when NewClient refuses its config.
func TestOIDCFederationWithDetectedWorkspaceTakesWithClientKey(t *testing.T) {
	authGuestOrSkip(t)
	detected := OIDCFederationWithDetectedWorkspace(idpToken)
	t.Run("values", func(t *testing.T) {
		dir := newProfile(t, loggedIn("profile-token"))
		addWorkspaceKey(t, dir, testCRNWorkspace, namedClientID)
		cleanEnv(t, dir)
		t.Setenv(envWorkspaceCRN, testCRN)
		resolved, err := resolveDetectedWith(t, detected.WithClientKey(ClientKeyFromValues(testClientID, NewClientKey([]byte(testClientKey)))))
		if err != nil {
			t.Fatal(err)
		}
		if resolved.ClientID != testClientID || string(guest.KeyBytes(resolved.ClientKey)) != testClientKey {
			t.Error("the client key is not the one given")
		}
	})
	t.Run("the environment, with the workspace from the CLI session", func(t *testing.T) {
		// Detecting from the session needs the profile, even though the
		// chosen source does not read it.
		cts := newAuthServer(t)
		cleanEnv(t, newProfile(t, loggedIn(cts.jwt)))
		t.Setenv("CS_CTS_HOST", cts.URL)
		t.Setenv(envClientID, testClientID)
		t.Setenv(envClientKey, testClientKey)
		resolved, err := resolveDetectedWith(t, detected.WithClientKey(ClientKeyFromEnv()))
		if err != nil {
			t.Fatal(err)
		}
		if resolved.ClientID != testClientID {
			t.Errorf("ClientID = %q, want the environment's", resolved.ClientID)
		}
		resolved.ClientKey.Wipe()
		if got := token(t, resolved); got != cts.jwt {
			t.Fatalf("token = %q, want the federated one", got)
		}
	})
	t.Run("a profile source for another workspace", func(t *testing.T) {
		dir := newProfile(t, loggedIn("profile-token"))
		addWorkspaceKey(t, dir, testWorkspace, namedClientID)
		cleanEnv(t, dir)
		t.Setenv(envWorkspaceCRN, testCRN)
		_, err := resolveDetectedWith(t, detected.WithClientKey(ClientKeyFromProfile("crn:ap-southeast-2.aws:"+testWorkspace)))
		if !errors.Is(err, auth.ErrConfig) || !strings.Contains(err.Error(), testWorkspace) {
			t.Fatalf("error %v, want auth.ErrConfig naming %s", err, testWorkspace)
		}
	})
	t.Run("wiped on a refused config", func(t *testing.T) {
		cleanEnv(t, t.TempDir())
		key := NewClientKey([]byte(testClientKey))
		creds := detected.WithClientKey(ClientKeyFromValues(testClientID, key))
		if _, err := NewClient(context.Background(), WithCredentials(creds), WithKeysetCacheSize(-1)); !errors.Is(err, ErrEncoding) {
			t.Fatalf("NewClient: %v, want ErrEncoding", err)
		}
		if !key.IsZero() {
			t.Error("the key was handed back live with the refused config")
		}
		if _, err := NewClient(context.Background(), WithCredentials(creds)); !errors.Is(err, ErrCredentialsConsumed) {
			t.Fatalf("retry: %v, want ErrCredentialsConsumed", err)
		}
	})
	t.Run("wiped when detection fails", func(t *testing.T) {
		cleanEnv(t, newProfile(t, loggedIn("profile-token")))
		t.Setenv(envWorkspaceCRN, "not-a-crn")
		key := NewClientKey([]byte(testClientKey))
		if _, err := resolveDetectedWith(t, detected.WithClientKey(ClientKeyFromValues(testClientID, key))); !errors.Is(err, auth.ErrConfig) {
			t.Fatalf("resolve: %v, want auth.ErrConfig", err)
		}
		if !key.IsZero() {
			t.Error("the key still holds material after detection failed")
		}
	})
}
