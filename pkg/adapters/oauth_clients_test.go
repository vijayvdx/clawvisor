package adapters

import (
	"strings"
	"testing"
)

func TestNamedGoogleOAuthClient_ResolvesConfiguredPair(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID__EC", "ec-id.apps.googleusercontent.com")
	t.Setenv("GOOGLE_CLIENT_SECRET__EC", "ec-secret")

	// Lookup is case-insensitive: both the canonical lowercase key and the
	// uppercase env-style spelling resolve to the same client.
	for _, key := range []string{"ec", "EC"} {
		id, secret, err := NamedGoogleOAuthClient(key)
		if err != nil {
			t.Fatalf("NamedGoogleOAuthClient(%q) failed: %v", key, err)
		}
		if id != "ec-id.apps.googleusercontent.com" || secret != "ec-secret" {
			t.Fatalf("NamedGoogleOAuthClient(%q) = (%q, %q), want configured pair", key, id, secret)
		}
	}
}

func TestNamedGoogleOAuthClient_MissingSecret(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID__HALF", "half-id")
	// GOOGLE_CLIENT_SECRET__HALF deliberately unset.

	_, _, err := NamedGoogleOAuthClient("half")
	if err == nil {
		t.Fatal("expected error for half-configured client, got nil")
	}
	// The error must name the exact env vars so the operator knows what to fix.
	if !strings.Contains(err.Error(), "GOOGLE_CLIENT_SECRET__HALF") {
		t.Fatalf("error should name the missing env var, got: %v", err)
	}
}

func TestNamedGoogleOAuthClient_UnknownKey(t *testing.T) {
	_, _, err := NamedGoogleOAuthClient("nosuchclient0")
	if err == nil {
		t.Fatal("expected error for unknown client key, got nil")
	}
	if !strings.Contains(err.Error(), "GOOGLE_CLIENT_ID__NOSUCHCLIENT0") {
		t.Fatalf("error should name the missing env var, got: %v", err)
	}
}

func TestNamedGoogleOAuthClient_InvalidKey(t *testing.T) {
	for _, key := range []string{"", "e-c", "e c", "ec!", "__"} {
		if _, _, err := NamedGoogleOAuthClient(key); err == nil {
			t.Fatalf("expected error for invalid key %q, got nil", key)
		}
	}
}

func TestNamedGoogleOAuthClientKeys(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_ID__ZZTESTB", "b-id")
	t.Setenv("GOOGLE_CLIENT_SECRET__ZZTESTB", "b-secret")
	t.Setenv("GOOGLE_CLIENT_ID__ZZTESTA", "a-id")
	t.Setenv("GOOGLE_CLIENT_SECRET__ZZTESTA", "a-secret")
	// Incomplete pair (no secret) must not be offered.
	t.Setenv("GOOGLE_CLIENT_ID__ZZTESTHALF", "half-id")
	// Empty ID value must not be offered.
	t.Setenv("GOOGLE_CLIENT_ID__ZZTESTEMPTY", "")
	t.Setenv("GOOGLE_CLIENT_SECRET__ZZTESTEMPTY", "empty-secret")

	keys := NamedGoogleOAuthClientKeys()
	got := make(map[string]bool, len(keys))
	for _, k := range keys {
		got[k] = true
	}
	if !got["zztesta"] || !got["zztestb"] {
		t.Fatalf("expected zztesta and zztestb in keys, got %v", keys)
	}
	if got["zztesthalf"] {
		t.Fatalf("half-configured client must be excluded, got %v", keys)
	}
	if got["zztestempty"] {
		t.Fatalf("client with empty ID must be excluded, got %v", keys)
	}

	// Sorted output keeps error messages and API responses stable.
	for i := 1; i < len(keys); i++ {
		if keys[i-1] > keys[i] {
			t.Fatalf("keys not sorted: %v", keys)
		}
	}
}
