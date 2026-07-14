package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/clawvisor/clawvisor/internal/adapters/google/credential"
	"github.com/clawvisor/clawvisor/pkg/adapters"
	"github.com/clawvisor/clawvisor/pkg/vault"
)

// recordingVault captures Set calls so tests can assert the refreshed
// credential was persisted back.
type recordingVault struct {
	mu   sync.Mutex
	sets map[string][]byte // "userID/key" → credential bytes
}

func newRecordingVault() *recordingVault {
	return &recordingVault{sets: make(map[string][]byte)}
}

func (v *recordingVault) Set(_ context.Context, userID, key string, cred []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sets[userID+"/"+key] = cred
	return nil
}
func (v *recordingVault) Get(_ context.Context, _, _ string) ([]byte, error) {
	return nil, vault.ErrNotFound
}
func (v *recordingVault) Delete(_ context.Context, _, _ string) error        { return nil }
func (v *recordingVault) List(_ context.Context, _ string) ([]string, error) { return nil, nil }

// stubOAuthAdapter is a minimal Adapter whose OAuthConfig points at a test
// token endpoint. Its config carries the PRIMARY client credentials, like
// real Google adapters do — the refresh helper must swap in the named client.
type stubOAuthAdapter struct {
	tokenURL string
}

func (a *stubOAuthAdapter) ServiceID() string          { return "test.google" }
func (a *stubOAuthAdapter) SupportedActions() []string { return nil }
func (a *stubOAuthAdapter) Execute(context.Context, adapters.Request) (*adapters.Result, error) {
	return nil, nil
}
func (a *stubOAuthAdapter) OAuthConfig() *oauth2.Config {
	return &oauth2.Config{
		ClientID:     "primary-id",
		ClientSecret: "primary-secret",
		Endpoint:     oauth2.Endpoint{TokenURL: a.tokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
}
func (a *stubOAuthAdapter) CredentialFromToken(*oauth2.Token) ([]byte, error) { return nil, nil }
func (a *stubOAuthAdapter) ValidateCredential([]byte) error                   { return nil }
func (a *stubOAuthAdapter) RequiredScopes() []string                          { return nil }

func testCredBytes(t *testing.T, c credential.Stored) []byte {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}
	return b
}

func TestEnsureIssuingOAuthClient_PassthroughWithoutKey(t *testing.T) {
	// Old credentials (no oauth_client field) must flow through byte-identical:
	// the adapter keeps refreshing them with the primary client as before.
	in := testCredBytes(t, credential.Stored{
		Type:        "oauth2",
		AccessToken: "at",
		Expiry:      time.Now().Add(-time.Hour), // expired — still no refresh here
	})
	out, err := ensureIssuingOAuthClient(context.Background(), newRecordingVault(), &stubOAuthAdapter{}, "u1", "google", in)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != string(in) {
		t.Fatalf("credential without oauth_client must pass through unchanged")
	}

	// Nil credential (credential-free services) also passes through.
	if out, err := ensureIssuingOAuthClient(context.Background(), newRecordingVault(), &stubOAuthAdapter{}, "u1", "google", nil); err != nil || out != nil {
		t.Fatalf("nil credential must pass through, got (%v, %v)", out, err)
	}
}

func TestEnsureIssuingOAuthClient_UnknownKeyFailsLoudly(t *testing.T) {
	in := testCredBytes(t, credential.Stored{
		Type:        "oauth2",
		AccessToken: "at",
		OAuthClient: "gone",
	})
	_, err := ensureIssuingOAuthClient(context.Background(), newRecordingVault(), &stubOAuthAdapter{}, "u1", "google", in)
	if err == nil {
		t.Fatal("expected error for unconfigured named client, got nil")
	}
	// The operator needs to know exactly which env vars to restore.
	if !strings.Contains(err.Error(), "GOOGLE_CLIENT_ID__GONE") {
		t.Fatalf("error should name the missing env var, got: %v", err)
	}
}

func TestEnsureIssuingOAuthClient_ValidTokenSkipsRefresh(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID__EC", "ec-id")
	t.Setenv("GOOGLE_CLIENT_SECRET__EC", "ec-secret")

	in := testCredBytes(t, credential.Stored{
		Type:        "oauth2",
		AccessToken: "still-good",
		Expiry:      time.Now().Add(30 * time.Minute), // beyond the refresh margin
		OAuthClient: "ec",
	})
	out, err := ensureIssuingOAuthClient(context.Background(), newRecordingVault(), &stubOAuthAdapter{}, "u1", "google", in)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != string(in) {
		t.Fatal("still-valid named-client credential must pass through unchanged")
	}
}

func TestEnsureIssuingOAuthClient_RefreshesWithIssuingClient(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID__EC", "ec-id")
	t.Setenv("GOOGLE_CLIENT_SECRET__EC", "ec-secret")

	var gotClientID, gotClientSecret, gotRefreshToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotClientID = r.FormValue("client_id")
		gotClientSecret = r.FormValue("client_secret")
		gotRefreshToken = r.FormValue("refresh_token")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"fresh-at","token_type":"Bearer","expires_in":3600}`)
	}))
	defer srv.Close()

	v := newRecordingVault()
	in := testCredBytes(t, credential.Stored{
		Type:         "oauth2",
		AccessToken:  "stale-at",
		RefreshToken: "ec-rt",
		Expiry:       time.Now().Add(-time.Minute), // expired → must refresh
		Scopes:       []string{"scope-a"},
		OAuthClient:  "ec",
	})

	out, err := ensureIssuingOAuthClient(context.Background(), v, &stubOAuthAdapter{tokenURL: srv.URL}, "u1", "google:vijay@eightcapital.com", in)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	// The refresh must use the ISSUING client, not the adapter's primary one.
	if gotClientID != "ec-id" || gotClientSecret != "ec-secret" {
		t.Fatalf("refresh used client (%q, %q), want the named ec client", gotClientID, gotClientSecret)
	}
	if gotRefreshToken != "ec-rt" {
		t.Fatalf("refresh sent refresh_token %q, want ec-rt", gotRefreshToken)
	}

	stored, err := credential.Parse(out)
	if err != nil {
		t.Fatalf("parse refreshed credential: %v", err)
	}
	if stored.AccessToken != "fresh-at" {
		t.Fatalf("expected fresh access token, got %q", stored.AccessToken)
	}
	if stored.RefreshToken != "ec-rt" {
		t.Fatalf("refresh token must survive when the provider doesn't rotate it, got %q", stored.RefreshToken)
	}
	if stored.OAuthClient != "ec" {
		t.Fatalf("issuing client key must survive the refresh, got %q", stored.OAuthClient)
	}
	if len(stored.Scopes) != 1 || stored.Scopes[0] != "scope-a" {
		t.Fatalf("scopes must survive the refresh, got %v", stored.Scopes)
	}

	// The refreshed credential is persisted so later calls skip the refresh.
	persisted, ok := v.sets["u1/google:vijay@eightcapital.com"]
	if !ok {
		t.Fatal("refreshed credential was not persisted to the vault")
	}
	if string(persisted) != string(out) {
		t.Fatal("persisted credential differs from the returned one")
	}
}

func TestOAuthStateRoundTrip_PreservesOAuthClient(t *testing.T) {
	entry := oauthStateEntry{
		UserID:      "u1",
		ServiceID:   "google.gmail",
		Alias:       "default",
		Scopes:      []string{"scope-a"},
		OAuthClient: "ec",
		ExpiresAt:   time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC),
	}
	data, err := marshalOAuthState(entry)
	if err != nil {
		t.Fatalf("marshalOAuthState failed: %v", err)
	}
	got, err := unmarshalOAuthState(data)
	if err != nil {
		t.Fatalf("unmarshalOAuthState failed: %v", err)
	}
	// The Redis round trip must carry the client key — the callback exchanges
	// the code with the same client that built the consent URL.
	if got.OAuthClient != "ec" {
		t.Fatalf("OAuthClient lost in round trip, got %q", got.OAuthClient)
	}
	if got.UserID != entry.UserID || got.ServiceID != entry.ServiceID || got.Alias != entry.Alias {
		t.Fatalf("round trip mangled entry: %+v", got)
	}
}
