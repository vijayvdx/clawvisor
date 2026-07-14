package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/clawvisor/clawvisor/internal/adapters/google/credential"
	"github.com/clawvisor/clawvisor/pkg/adapters"
	"github.com/clawvisor/clawvisor/pkg/vault"
)

// namedClientRefreshMargin is how much access-token lifetime must remain for
// a named-client credential to be handed to the adapter as-is. Adapters build
// their own token source from the PRIMARY client, which cannot refresh a
// token issued by a named client — so the credential must arrive with enough
// validity to cover the whole adapter call. Google access tokens live 1h;
// adapter calls take seconds, so 5 minutes is a comfortable margin.
const namedClientRefreshMargin = 5 * time.Minute

// ensureIssuingOAuthClient makes a credential issued by a named OAuth client
// safe to pass to an adapter. Google binds refresh tokens to the client that
// issued them, but adapters refresh with the primary client (their token
// source comes from OAuthConfig(), which they build themselves). So for
// credentials stamped with a named client key, the refresh happens HERE, in
// the credential-injection layer, using the issuing client — and the token
// the adapter receives is always fresh enough that its own (wrong-client)
// refresh never triggers.
//
// Credentials without a client key (everything stored before named clients
// existed, plus all primary-client credentials) pass through untouched.
// A credential whose named client is no longer configured fails loudly,
// naming the missing env vars — refreshing with any other client can't work.
func ensureIssuingOAuthClient(
	ctx context.Context,
	v vault.Vault,
	adapter adapters.Adapter,
	userID, vKey string,
	credBytes []byte,
) ([]byte, error) {
	if len(credBytes) == 0 {
		return credBytes, nil
	}
	key := credential.OAuthClientKey(credBytes)
	if key == "" {
		return credBytes, nil
	}

	clientID, clientSecret, err := adapters.NamedGoogleOAuthClient(key)
	if err != nil {
		return nil, fmt.Errorf("credential for %q was issued by a named OAuth client: %w", vKey, err)
	}

	stored, err := credential.Parse(credBytes)
	if err != nil {
		return nil, fmt.Errorf("credential for %q: %w", vKey, err)
	}
	token := stored.ToOAuth2Token()

	// Still valid long enough for this call — no refresh needed. A zero
	// expiry means "never expires" to the oauth2 package (the adapter's
	// token source won't refresh either), so pass that through too.
	if token.AccessToken != "" && (token.Expiry.IsZero() || time.Until(token.Expiry) > namedClientRefreshMargin) {
		return credBytes, nil
	}

	// Build a refresh config with the issuing client's credentials. Start
	// from the adapter's config when available (custom endpoints), falling
	// back to the Google endpoint — named clients are Google-only, and the
	// adapter's config is nil when the primary client isn't configured.
	cfg := adapter.OAuthConfig()
	if cfg == nil {
		cfg = &oauth2.Config{Endpoint: google.Endpoint}
	}
	cfg.ClientID = clientID
	cfg.ClientSecret = clientSecret

	fresh, err := cfg.TokenSource(ctx, token).Token()
	if err != nil {
		return nil, fmt.Errorf("token refresh with OAuth client %q failed: %w", key, err)
	}

	stored.AccessToken = fresh.AccessToken
	stored.Expiry = fresh.Expiry
	if fresh.RefreshToken != "" {
		// Google occasionally rotates refresh tokens — keep the newest.
		stored.RefreshToken = fresh.RefreshToken
	}
	out, err := json.Marshal(stored)
	if err != nil {
		return nil, fmt.Errorf("credential for %q: re-encode after refresh: %w", vKey, err)
	}

	// Persist best-effort so subsequent calls reuse the fresh access token
	// instead of refreshing every time. Execution proceeds even if the
	// write fails — the refreshed bytes below are what matters now.
	_ = v.Set(ctx, userID, vKey, out)

	return out, nil
}
