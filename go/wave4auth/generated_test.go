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
				"formatVersion":                      EmailMagicLinkV1FormatVersion,
				"canonicalEmailAddressUtf8Bytes":     EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes,
				"canonicalEmailLocalPartUtf8Bytes":   EmailMagicLinkV1CanonicalEmailLocalPartUTF8Bytes,
				"canonicalEmailDomainUtf8Bytes":      EmailMagicLinkV1CanonicalEmailDomainUTF8Bytes,
				"canonicalEmailDomainLabelUtf8Bytes": EmailMagicLinkV1CanonicalEmailDomainLabelUTF8Bytes,
				"bearerTokenBytes":                   EmailMagicLinkV1BearerTokenBytes,
				"bearerTokenLifetimeSeconds":         EmailMagicLinkV1BearerTokenLifetimeSeconds,
				"correlationLifetimeSeconds":         EmailMagicLinkV1CorrelationLifetimeSeconds,
				"requestGlobalBurst":                 EmailMagicLinkV1RequestGlobalBurst,
				"requestGlobalRefillSeconds":         EmailMagicLinkV1RequestGlobalRefillSeconds,
				"requestIdentityBurst":               EmailMagicLinkV1RequestIdentityBurst,
				"requestIdentityRefillSeconds":       EmailMagicLinkV1RequestIdentityRefillSeconds,
				"requestIdentityCooldownSeconds":     EmailMagicLinkV1RequestIdentityCooldownSeconds,
				"confirmationBurst":                  EmailMagicLinkV1ConfirmationBurst,
				"confirmationRefillSeconds":          EmailMagicLinkV1ConfirmationRefillSeconds,
				"deliveryLeaseSeconds":               EmailMagicLinkV1DeliveryLeaseSeconds,
				"deliveryMaximumAttempts":            EmailMagicLinkV1DeliveryMaximumAttempts,
				"deliveryRetryDelaysSeconds":         EmailMagicLinkV1DeliveryRetryDelaysSeconds,
				"terminalPayloadPurgeSeconds":        EmailMagicLinkV1TerminalPayloadPurgeSeconds,
			},
		},
		{
			name:   "email magic link v2",
			source: "email-magic-link-v2-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                                   EmailMagicLinkV2V1FormatVersion,
				"requestIngressBytes":                             EmailMagicLinkV2V1RequestIngressBytes,
				"confirmationIngressBytes":                        EmailMagicLinkV2V1ConfirmationIngressBytes,
				"correlationBytes":                                EmailMagicLinkV2V1CorrelationBytes,
				"correlationPresentationBase64urlCharacters":      EmailMagicLinkV2V1CorrelationPresentationBase64urlCharacters,
				"correlationLifetimeSeconds":                      EmailMagicLinkV2V1CorrelationLifetimeSeconds,
				"confirmationCsrfTokenBytes":                      EmailMagicLinkV2V1ConfirmationCsrfTokenBytes,
				"confirmationCsrfPresentationBase64urlCharacters": EmailMagicLinkV2V1ConfirmationCsrfPresentationBase64urlCharacters,
				"confirmationCsrfLifetimeSeconds":                 EmailMagicLinkV2V1ConfirmationCsrfLifetimeSeconds,
			},
		},
		{
			name:   "invitation",
			source: "invitation-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                          InvitationV1FormatVersion,
				"tokenBytes":                             InvitationV1TokenBytes,
				"lifetimeSeconds":                        InvitationV1LifetimeSeconds,
				"idempotencyKeyMinimumAsciiBytes":        InvitationV1IdempotencyKeyMinimumAsciiBytes,
				"idempotencyKeyMaximumAsciiBytes":        InvitationV1IdempotencyKeyMaximumAsciiBytes,
				"outerIngressBytes":                      InvitationV1OuterIngressBytes,
				"admissionGlobalBurst":                   InvitationV1AdmissionGlobalBurst,
				"admissionGlobalRefillSeconds":           InvitationV1AdmissionGlobalRefillSeconds,
				"admissionGlobalCooldownSeconds":         InvitationV1AdmissionGlobalCooldownSeconds,
				"admissionPreResolutionBurst":            InvitationV1AdmissionPreResolutionBurst,
				"admissionPreResolutionRefillSeconds":    InvitationV1AdmissionPreResolutionRefillSeconds,
				"admissionPreResolutionCooldownSeconds":  InvitationV1AdmissionPreResolutionCooldownSeconds,
				"admissionPostResolutionBurst":           InvitationV1AdmissionPostResolutionBurst,
				"admissionPostResolutionRefillSeconds":   InvitationV1AdmissionPostResolutionRefillSeconds,
				"admissionPostResolutionCooldownSeconds": InvitationV1AdmissionPostResolutionCooldownSeconds,
				"admissionSpendPersistenceSeconds":       InvitationV1AdmissionSpendPersistenceSeconds,
				"admissionPruneCadenceSeconds":           InvitationV1AdmissionPruneCadenceSeconds,
				"admissionPruneBatchSize":                InvitationV1AdmissionPruneBatchSize,
			},
		},
		{
			name:   "oidc",
			source: "oidc-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                              OIDCV1FormatVersion,
				"stateBytes":                                 OIDCV1StateBytes,
				"nonceBytes":                                 OIDCV1NonceBytes,
				"pkceS256VerifierMinimumAsciiBytes":          OIDCV1PkceS256VerifierMinimumAsciiBytes,
				"pkceS256VerifierMaximumAsciiBytes":          OIDCV1PkceS256VerifierMaximumAsciiBytes,
				"authorizationAttemptLifetimeSeconds":        OIDCV1AuthorizationAttemptLifetimeSeconds,
				"authorizationStartGlobalBurst":              OIDCV1AuthorizationStartGlobalBurst,
				"authorizationStartGlobalRefillMilliseconds": OIDCV1AuthorizationStartGlobalRefillMilliseconds,
				"authorizationCallbackIngressBytes":          OIDCV1AuthorizationCallbackIngressBytes,
				"issuerUtf8Bytes":                            OIDCV1IssuerUTF8Bytes,
				"clientIdentifierUtf8Bytes":                  OIDCV1ClientIdentifierUTF8Bytes,
				"immutableSecretReferenceUtf8Bytes":          OIDCV1ImmutableSecretReferenceUTF8Bytes,
				"immutableSecretVersionLocatorUtf8Bytes":     OIDCV1ImmutableSecretVersionLocatorUTF8Bytes,
				"authorizationAttemptKeyBytes":               OIDCV1AuthorizationAttemptKeyBytes,
				"authorizationAttemptKeyReferenceUtf8Bytes":  OIDCV1AuthorizationAttemptKeyReferenceUTF8Bytes,
				"discoveryResponseIngressBytes":              OIDCV1DiscoveryResponseIngressBytes,
				"tokenResponseIngressBytes":                  OIDCV1TokenResponseIngressBytes,
				"jwksResponseIngressBytes":                   OIDCV1JwksResponseIngressBytes,
				"jwksMaximumKeys":                            OIDCV1JwksMaximumKeys,
				"providerRequestTimeoutSeconds":              OIDCV1ProviderRequestTimeoutSeconds,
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
