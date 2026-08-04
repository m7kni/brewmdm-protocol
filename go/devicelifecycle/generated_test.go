package devicelifecycle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-lifecycle-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]uint64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	generated := map[string]uint64{
		"formatVersion":                    DeviceLifecycleV1FormatVersion,
		"signedEnvelopeFrames":             DeviceLifecycleV1SignedEnvelopeFrames,
		"frameLengthBytes":                 DeviceLifecycleV1FrameLengthBytes,
		"protocolVersionBytes":             DeviceLifecycleV1ProtocolVersionBytes,
		"uuidBytes":                        DeviceLifecycleV1UuidBytes,
		"publicKeyBytes":                   DeviceLifecycleV1PublicKeyBytes,
		"signatureBytes":                   DeviceLifecycleV1SignatureBytes,
		"challengeBytes":                   DeviceLifecycleV1ChallengeBytes,
		"credentialBytes":                  DeviceLifecycleV1CredentialBytes,
		"digestBytes":                      DeviceLifecycleV1DigestBytes,
		"registeredRouteUtf8Bytes":         DeviceLifecycleV1RegisteredRouteUTF8Bytes,
		"methodAsciiBytes":                 DeviceLifecycleV1MethodAsciiBytes,
		"rotationIngressBytes":             DeviceLifecycleV1RotationIngressBytes,
		"reEnrollmentIngressBytes":         DeviceLifecycleV1ReEnrollmentIngressBytes,
		"nestingDepth":                     DeviceLifecycleV1NestingDepth,
		"aggregateJsonNodes":               DeviceLifecycleV1AggregateJsonNodes,
		"maximumSafeInteger":               DeviceLifecycleV1MaximumSafeInteger,
		"challengeLifetimeSeconds":         DeviceLifecycleV1ChallengeLifetimeSeconds,
		"terminalReplayRetentionSeconds":   DeviceLifecycleV1TerminalReplayRetentionSeconds,
		"reEnrollmentClaimLifetimeSeconds": DeviceLifecycleV1ReEnrollmentClaimLifetimeSeconds,
	}
	if len(source) != len(generated) {
		t.Fatalf("generated limit count = %d, source count = %d", len(generated), len(source))
	}
	for name, got := range generated {
		if source[name] != got {
			t.Fatalf("generated %s differs from its source", name)
		}
	}

	raw, err = os.ReadFile(filepath.Join("..", "..", "schema", "device-lifecycle.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Definitions struct {
			ProtocolVersion struct {
				Const uint64 `json:"const"`
			} `json:"protocolVersion"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if schema.Definitions.ProtocolVersion.Const != DeviceLifecycleV1ProtocolVersion {
		t.Fatal("generated lifecycle protocol version differs from its schema")
	}
}
