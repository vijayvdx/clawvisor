package adapters

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Named Google OAuth clients let one deployment offer multiple OAuth apps.
//
// WHY: a Google consent screen belongs to a single GCP project, and an
// org_internal consent screen only admits members of that Workspace org.
// Users from a different org get "Error 403: org_internal" — the only fix
// is a second OAuth client in a project they can consent to. Refresh tokens
// are bound to the client that issued them, so the issuing client's key is
// recorded on the stored credential and reused for every refresh.
//
// Env contract:
//
//	GOOGLE_CLIENT_ID__<KEY>     — OAuth client ID
//	GOOGLE_CLIENT_SECRET__<KEY> — OAuth client secret
//
// <KEY> is uppercase alphanumeric (e.g. GOOGLE_CLIENT_ID__EC). The client is
// addressed by the lowercase key ("ec") in API params and stored credentials.
// The primary client (GOOGLE_CLIENT_ID / vault, as before) is the empty key.
const (
	namedGoogleClientIDPrefix     = "GOOGLE_CLIENT_ID__"
	namedGoogleClientSecretPrefix = "GOOGLE_CLIENT_SECRET__"
)

// namedClientKeyRe matches valid named-client keys in their canonical
// (lowercase) form. Keys are kept alphanumeric so they embed safely in env
// var names, query params, and credential JSON.
var namedClientKeyRe = regexp.MustCompile(`^[a-z0-9]+$`)

// envSuffixRe matches valid env var suffixes (the uppercase form of a key).
var envSuffixRe = regexp.MustCompile(`^[A-Z0-9]+$`)

// NamedGoogleOAuthClient resolves a named Google OAuth client by its
// lowercase key. Key lookup is case-insensitive ("EC" and "ec" both map to
// GOOGLE_CLIENT_ID__EC). Returns a descriptive error naming the exact env
// vars when the client is not configured — callers must surface this rather
// than fall back to another client, because a refresh token issued by one
// client is useless with any other.
func NamedGoogleOAuthClient(key string) (clientID, clientSecret string, err error) {
	k := strings.ToLower(key)
	if !namedClientKeyRe.MatchString(k) {
		return "", "", fmt.Errorf("invalid OAuth client key %q (must be alphanumeric)", key)
	}
	suffix := strings.ToUpper(k)
	idVar := namedGoogleClientIDPrefix + suffix
	secretVar := namedGoogleClientSecretPrefix + suffix
	clientID = os.Getenv(idVar)
	clientSecret = os.Getenv(secretVar)
	if clientID == "" || clientSecret == "" {
		return "", "", fmt.Errorf("OAuth client %q is not configured: set %s and %s", k, idVar, secretVar)
	}
	return clientID, clientSecret, nil
}

// NamedGoogleOAuthClientKeys returns the lowercase keys of every fully
// configured named client (both the ID and secret env vars set, non-empty).
// Incomplete pairs are skipped — a client we can't complete a token exchange
// with should not be offered at activation time. Sorted for stable output
// in error messages and API responses.
func NamedGoogleOAuthClientKeys() []string {
	var keys []string
	for _, kv := range os.Environ() {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || val == "" {
			continue
		}
		suffix, found := strings.CutPrefix(name, namedGoogleClientIDPrefix)
		if !found || !envSuffixRe.MatchString(suffix) {
			continue
		}
		if os.Getenv(namedGoogleClientSecretPrefix+suffix) == "" {
			continue
		}
		keys = append(keys, strings.ToLower(suffix))
	}
	sort.Strings(keys)
	return keys
}
