package credential

import (
	"encoding/json"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestMissingScopes(t *testing.T) {
	tests := []struct {
		name     string
		existing []string
		required []string
		want     []string
	}{
		{
			name:     "all present",
			existing: []string{"a", "b", "c"},
			required: []string{"a", "b"},
			want:     nil,
		},
		{
			name:     "some missing",
			existing: []string{"a"},
			required: []string{"a", "b", "c"},
			want:     []string{"b", "c"},
		},
		{
			name:     "all missing",
			existing: nil,
			required: []string{"a", "b"},
			want:     []string{"a", "b"},
		},
		{
			name:     "no required",
			existing: []string{"a"},
			required: nil,
			want:     nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := MissingScopes(tc.existing, tc.required)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got[%d]=%q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestHasAllScopes(t *testing.T) {
	if !HasAllScopes([]string{"a", "b", "c"}, []string{"a", "b"}) {
		t.Fatal("expected true when all required present")
	}
	if HasAllScopes([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("expected false when scope missing")
	}
}

func TestSetOAuthClient_StampAndProbe(t *testing.T) {
	credBytes, err := FromToken(&oauth2.Token{
		AccessToken:  "at",
		RefreshToken: "rt",
		Expiry:       time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC),
	}, []string{"scope-a"}, true)
	if err != nil {
		t.Fatalf("FromToken failed: %v", err)
	}

	// Credentials from the primary client carry no key.
	if got := OAuthClientKey(credBytes); got != "" {
		t.Fatalf("fresh credential should have no oauth_client, got %q", got)
	}

	stamped, err := SetOAuthClient(credBytes, "ec")
	if err != nil {
		t.Fatalf("SetOAuthClient failed: %v", err)
	}
	if got := OAuthClientKey(stamped); got != "ec" {
		t.Fatalf("OAuthClientKey = %q, want ec", got)
	}

	// The stamp must not disturb the rest of the credential.
	stored, err := Parse(stamped)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if stored.AccessToken != "at" || stored.RefreshToken != "rt" || !stored.ScopesGranted {
		t.Fatalf("stamp corrupted credential: %+v", stored)
	}
	if stored.OAuthClient != "ec" {
		t.Fatalf("Stored.OAuthClient = %q, want ec", stored.OAuthClient)
	}
}

func TestSetOAuthClient_PreservesUnknownFields(t *testing.T) {
	// token_path credentials (non-Google providers) carry fields outside the
	// Stored schema — the stamp must not drop them.
	in := []byte(`{"type":"oauth2","access_token":"at","team_id":"T123"}`)
	out, err := SetOAuthClient(in, "ec")
	if err != nil {
		t.Fatalf("SetOAuthClient failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal stamped credential: %v", err)
	}
	if m["team_id"] != "T123" {
		t.Fatalf("unknown field dropped by SetOAuthClient: %v", m)
	}
	if m["oauth_client"] != "ec" {
		t.Fatalf("oauth_client not set: %v", m)
	}
}

func TestOAuthClientKey_BackwardCompat(t *testing.T) {
	// Pre-named-client credentials and garbage both resolve to the primary client.
	if got := OAuthClientKey([]byte(`{"type":"oauth2","access_token":"at"}`)); got != "" {
		t.Fatalf("legacy credential should map to primary client, got %q", got)
	}
	if got := OAuthClientKey([]byte("not-json")); got != "" {
		t.Fatalf("invalid JSON should map to primary client, got %q", got)
	}
}
