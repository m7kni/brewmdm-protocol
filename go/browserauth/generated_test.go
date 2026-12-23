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
		"webauthnChallengeLifetimeSeconds":       BrowserAuthWebauthnChallengeLifetimeSeconds,
		"generalSessionIdleLifetimeSeconds":      BrowserAuthGeneralSessionIdleLifetimeSeconds,
		"generalSessionAbsoluteLifetimeSeconds":  BrowserAuthGeneralSessionAbsoluteLifetimeSeconds,
		"recoverySessionIdleLifetimeSeconds":     BrowserAuthRecoverySessionIdleLifetimeSeconds,
		"recoverySessionAbsoluteLifetimeSeconds": BrowserAuthRecoverySessionAbsoluteLifetimeSeconds,
		"freshAuthenticationLifetimeSeconds":     BrowserAuthFreshAuthenticationLifetimeSeconds,
		"generalSessionTokenBytes":               BrowserAuthGeneralSessionTokenBytes,
		"generalSessionCsrfTokenBytes":           BrowserAuthGeneralSessionCsrfTokenBytes,
		"recoverySessionTokenBytes":              BrowserAuthRecoverySessionTokenBytes,
		"recoverySessionCsrfTokenBytes":          BrowserAuthRecoverySessionCsrfTokenBytes,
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
