package wave4auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchAuthoritativeSources(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		source    string
		generated map[string]any
	}{
		{
			name:   "email magic link",
			source: "email-magic-link-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                         EmailMagicLinkV1FormatVersion,
				"canonicalEmailAddressUtf8Bytes":        EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes,
				"canonicalEmailLocalPartUtf8Bytes":      EmailMagicLinkV1CanonicalEmailLocalPartUTF8Bytes,
				"canonicalEmailDomainUtf8Bytes":         EmailMagicLinkV1CanonicalEmailDomainUTF8Bytes,
				"canonicalEmailDomainLabelUtf8Bytes":    EmailMagicLinkV1CanonicalEmailDomainLabelUTF8Bytes,
				"bearerTokenBytes":                      EmailMagicLinkV1BearerTokenBytes,
				"bearerTokenLifetimeSeconds":            EmailMagicLinkV1BearerTokenLifetimeSeconds,
				"correlationLifetimeSeconds":            EmailMagicLinkV1CorrelationLifetimeSeconds,
				"requestGlobalBurst":                    EmailMagicLinkV1RequestGlobalBurst,
				"requestGlobalRefillSeconds":            EmailMagicLinkV1RequestGlobalRefillSeconds,
				"requestIdentityBurst":                  EmailMagicLinkV1RequestIdentityBurst,
				"requestIdentityRefillSeconds":          EmailMagicLinkV1RequestIdentityRefillSeconds,
				"requestIdentityCooldownSeconds":        EmailMagicLinkV1RequestIdentityCooldownSeconds,
				"confirmationBurst":                     EmailMagicLinkV1ConfirmationBurst,
				"confirmationRefillSeconds":             EmailMagicLinkV1ConfirmationRefillSeconds,
				"deliveryLeaseSeconds":                  EmailMagicLinkV1DeliveryLeaseSeconds,
				"deliveryMaximumAttempts":               EmailMagicLinkV1DeliveryMaximumAttempts,
				"deliveryRetryDelaysSeconds":            EmailMagicLinkV1DeliveryRetryDelaysSeconds,
				"terminalPayloadPurgeSeconds":           EmailMagicLinkV1TerminalPayloadPurgeSeconds,
			},
		},
		{
			name:   "invitation",
			source: "invitation-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                   InvitationV1FormatVersion,
				"tokenBytes":                      InvitationV1TokenBytes,
				"lifetimeSeconds":                 InvitationV1LifetimeSeconds,
				"idempotencyKeyMinimumAsciiBytes": InvitationV1IdempotencyKeyMinimumAsciiBytes,
				"idempotencyKeyMaximumAsciiBytes": InvitationV1IdempotencyKeyMaximumAsciiBytes,
			},
		},
		{
			name:   "oidc",
			source: "oidc-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                       OIDCV1FormatVersion,
				"stateBytes":                          OIDCV1StateBytes,
				"nonceBytes":                          OIDCV1NonceBytes,
				"pkceS256VerifierMinimumAsciiBytes":   OIDCV1PkceS256VerifierMinimumAsciiBytes,
				"pkceS256VerifierMaximumAsciiBytes":   OIDCV1PkceS256VerifierMaximumAsciiBytes,
				"authorizationAttemptLifetimeSeconds": OIDCV1AuthorizationAttemptLifetimeSeconds,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "schema", test.source))
			if err != nil {
				t.Fatal(err)
			}
			var source map[string]any
			if err := json.Unmarshal(raw, &source); err != nil {
				t.Fatal(err)
			}
			sourceJSON, err := json.Marshal(source)
			if err != nil {
				t.Fatal(err)
			}
			generatedJSON, err := json.Marshal(test.generated)
			if err != nil {
				t.Fatal(err)
			}
			if string(generatedJSON) != string(sourceJSON) {
				t.Fatalf("generated binding differs from %s\n got: %s\nwant: %s", test.source, generatedJSON, sourceJSON)
			}
		})
	}
}
