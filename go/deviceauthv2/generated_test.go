package deviceauthv2

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-authentication-limits.v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]uint64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]uint64{
		"formatVersion":                              DeviceAuthenticationV2FormatVersion,
		"deviceNameUtf8Bytes":                        DeviceAuthenticationV2DeviceNameUTF8Bytes,
		"placementUtf8Bytes":                         DeviceAuthenticationV2PlacementUTF8Bytes,
		"protocolVersion":                            DeviceAuthenticationV2ProtocolVersion,
		"verificationUriUtf8Bytes":                   DeviceAuthenticationV2VerificationUriUTF8Bytes,
		"registeredRouteUtf8Bytes":                   DeviceAuthenticationV2RegisteredRouteUTF8Bytes,
		"methodAsciiBytes":                           DeviceAuthenticationV2MethodAsciiBytes,
		"uuidBytes":                                  DeviceAuthenticationV2UuidBytes,
		"unsignedIntegerFrameBytes":                  DeviceAuthenticationV2UnsignedIntegerFrameBytes,
		"frameLengthBytes":                           DeviceAuthenticationV2FrameLengthBytes,
		"publicKeyBytes":                             DeviceAuthenticationV2PublicKeyBytes,
		"signatureBytes":                             DeviceAuthenticationV2SignatureBytes,
		"credentialBytes":                            DeviceAuthenticationV2CredentialBytes,
		"challengeBytes":                             DeviceAuthenticationV2ChallengeBytes,
		"digestBytes":                                DeviceAuthenticationV2DigestBytes,
		"locatorCodeCharacters":                      DeviceAuthenticationV2LocatorCodeCharacters,
		"maximumSafeInteger":                         DeviceAuthenticationV2MaximumSafeInteger,
		"maximumUnixSeconds":                         DeviceAuthenticationV2MaximumUnixSeconds,
		"unsignedRequestBodyBytes":                   DeviceAuthenticationV2UnsignedRequestBodyBytes,
		"enrollmentIngressBytes":                     DeviceAuthenticationV2EnrollmentIngressBytes,
		"authenticationIngressBytes":                 DeviceAuthenticationV2AuthenticationIngressBytes,
		"nestingDepth":                               DeviceAuthenticationV2NestingDepth,
		"aggregateJsonNodes":                         DeviceAuthenticationV2AggregateJsonNodes,
		"signedFrames":                               DeviceAuthenticationV2SignedFrames,
		"interactiveClaimLifetimeSeconds":            DeviceAuthenticationV2InteractiveClaimLifetimeSeconds,
		"preApprovalChallengeLifetimeSeconds":        DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds,
		"claimConsumptionChallengeLifetimeSeconds":   DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds,
		"authenticationChallengeLifetimeSeconds":     DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds,
		"deviceSessionIdleLifetimeSeconds":           DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds,
		"deviceSessionAbsoluteLifetimeSeconds":       DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds,
		"deviceSessionIdleTouchIntervalSeconds":      DeviceAuthenticationV2DeviceSessionIdleTouchIntervalSeconds,
		"maximumReaderCapabilities":                  DeviceAuthenticationV2MaximumReaderCapabilities,
		"maximumPreauthorizationMintBatch":           DeviceAuthenticationV2MaximumPreauthorizationMintBatch,
		"maximumPreauthorizationUses":                DeviceAuthenticationV2MaximumPreauthorizationUses,
		"preauthorizationLifetimeSeconds":            DeviceAuthenticationV2PreauthorizationLifetimeSeconds,
		"preauthorizationReservationLifetimeSeconds": DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds,
		"maximumReusableEnrollmentTokenUses":         DeviceAuthenticationV2MaximumReusableEnrollmentTokenUses,
		"reusableEnrollmentTokenLifetimeSeconds":     DeviceAuthenticationV2ReusableEnrollmentTokenLifetimeSeconds,
		"enrollmentPresenterSerialNumberUtf8Bytes":   DeviceAuthenticationV2EnrollmentPresenterSerialNumberUTF8Bytes,
	} {
		if want, ok := source[name]; !ok || want != got {
			t.Fatalf("generated %s differs from its source", name)
		}
	}
}
