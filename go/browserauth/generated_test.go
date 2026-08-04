package browserauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchBrowserAuthLimitsSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "browser-auth-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var limits map[string]uint64
	if err := json.Unmarshal(raw, &limits); err != nil {
		t.Fatal(err)
	}
	generated := map[string]uint64{
		"formatVersion":                          BrowserAuthFormatVersion,
		"outerIngressBytes":                      BrowserAuthOuterIngressBytes,
		"credentialIdBytes":                      BrowserAuthCredentialIDBytes,
		"credentialIdBase64urlCharacters":        BrowserAuthCredentialIDBase64urlCharacters,
		"clientDataJsonBytes":                    BrowserAuthClientDataJsonBytes,
		"clientDataJsonBase64urlCharacters":      BrowserAuthClientDataJsonBase64urlCharacters,
		"attestationObjectBytes":                 BrowserAuthAttestationObjectBytes,
		"attestationObjectBase64urlCharacters":   BrowserAuthAttestationObjectBase64urlCharacters,
		"authenticatorDataBytes":                 BrowserAuthAuthenticatorDataBytes,
		"authenticatorDataBase64urlCharacters":   BrowserAuthAuthenticatorDataBase64urlCharacters,
		"signatureBytes":                         BrowserAuthSignatureBytes,
		"signatureBase64urlCharacters":           BrowserAuthSignatureBase64urlCharacters,
		"userHandleBytes":                        BrowserAuthUserHandleBytes,
		"userHandleBase64urlCharacters":          BrowserAuthUserHandleBase64urlCharacters,
		"challengeBytes":                         BrowserAuthChallengeBytes,
		"passkeyTransportEntries":                BrowserAuthPasskeyTransportEntries,
		"clientDataNestingDepth":                 BrowserAuthClientDataNestingDepth,
		"webauthnChallengeLifetimeSeconds":       BrowserAuthWebauthnChallengeLifetimeSeconds,
		"generalSessionIdleLifetimeSeconds":      BrowserAuthGeneralSessionIdleLifetimeSeconds,
		"generalSessionAbsoluteLifetimeSeconds":  BrowserAuthGeneralSessionAbsoluteLifetimeSeconds,
		"recoverySessionIdleLifetimeSeconds":     BrowserAuthRecoverySessionIdleLifetimeSeconds,
		"recoverySessionAbsoluteLifetimeSeconds": BrowserAuthRecoverySessionAbsoluteLifetimeSeconds,
		"freshAuthenticationLifetimeSeconds":     BrowserAuthFreshAuthenticationLifetimeSeconds,
		"bootstrapTokenBytes":                    BrowserAuthBootstrapTokenBytes,
		"generalSessionTokenBytes":               BrowserAuthGeneralSessionTokenBytes,
		"generalSessionCsrfTokenBytes":           BrowserAuthGeneralSessionCsrfTokenBytes,
		"recoverySessionTokenBytes":              BrowserAuthRecoverySessionTokenBytes,
		"recoverySessionCsrfTokenBytes":          BrowserAuthRecoverySessionCsrfTokenBytes,
		"recoveryCodeBytes":                      BrowserAuthRecoveryCodeBytes,
		"recoveryCodeCount":                      BrowserAuthRecoveryCodeCount,
		"recoveryCodeMaximumDraws":               BrowserAuthRecoveryCodeMaximumDraws,
	}
	if len(limits) != len(generated) {
		t.Fatalf("generated binding key count differs from source")
	}
	for name, got := range generated {
		if limits[name] != got {
			t.Fatalf("generated %s differs from source", name)
		}
	}
}
