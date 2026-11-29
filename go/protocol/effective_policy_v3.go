package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"

	versionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

const EffectivePolicySchemaIDV3 = "urn:brewmdm:protocol:effective-policy:v3"
const VisibilityCapabilityV1 = "version-locking-visibility/v1"

type VersionLockAssignmentV1 struct {
	SchemaID                   string `json:"schemaId"`
	SchemaVersion              uint64 `json:"schemaVersion"`
	Semantic                   string `json:"semantic"`
	RequiredConsumerCapability string `json:"requiredConsumerCapability"`
	EffectiveRevision          uint64 `json:"effectiveRevision"`
	ManifestDigest             string `json:"manifestDigest"`
	SnapshotID                 string `json:"snapshotId"`
	IssuedAt                   string `json:"issuedAt"`
}
type EffectivePolicyPayloadV3 struct {
	SchemaRevision        string                                       `json:"schemaRevision"`
	Formulae              EffectivePolicySectionV2                     `json:"formulae"`
	Casks                 EffectivePolicySectionV2                     `json:"casks"`
	ForbiddenLicences     []string                                     `json:"forbiddenLicences,omitempty"`
	ForbiddenPackages     []EffectivePolicyBundleV2PackageReference    `json:"forbiddenPackages,omitempty"`
	AllowedTaps           []string                                     `json:"allowedTaps,omitempty"`
	AdministratorContact  *EffectivePolicyBundleV2AdministratorContact `json:"administratorContact,omitempty"`
	UpgradeSafety         *EffectivePolicyBundleV2UpgradeSafety        `json:"upgradeSafety,omitempty"`
	VersionLockAssignment *VersionLockAssignmentV1                     `json:"versionLockAssignment,omitempty"`
}
type EffectivePolicyBundleV3 struct {
	SchemaID               string                       `json:"schemaId"`
	ProtocolVersion        uint64                       `json:"protocolVersion"`
	InstanceID             string                       `json:"instanceId"`
	DeviceID               string                       `json:"deviceId"`
	BaselineRevision       uint64                       `json:"baselineRevision"`
	EffectiveRevision      uint64                       `json:"effectiveRevision"`
	SigningKeyEpoch        uint64                       `json:"signingKeyEpoch"`
	IssuedAt               uint64                       `json:"issuedAt"`
	Payload                EffectivePolicyPayloadV3     `json:"payload"`
	CanonicalPayloadSHA256 string                       `json:"canonicalPayloadSha256"`
	CanonicalPayloadLength uint64                       `json:"canonicalPayloadLength"`
	Signatures             []EffectivePolicySignatureV2 `json:"signatures"`
}

func DecodeEffectivePolicyTransportV3(raw []byte, capabilities []string) (EffectivePolicyBundleV3, error) {
	var v EffectivePolicyBundleV3
	if err := decodeStrictJSON(raw, &v); err != nil || !validBundleV3(v, capabilities) {
		return v, ErrInvalidProtocol
	}
	return v, nil
}

func BuildEffectivePolicySignedBytesV3(value EffectivePolicyBundleV3, capabilities []string) ([]byte, error) {
	if !validBundleV3(value, capabilities) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{[]byte(effectivePolicyDomainV2), {3}, instance, device, unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision), unsigned64(value.SigningKeyEpoch), unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength)})
}

func VerifyEffectivePolicySignatureV3(publicKey, signature string, value EffectivePolicyBundleV3, capabilities []string) (bool, error) {
	signed, err := BuildEffectivePolicySignedBytesV3(value, capabilities)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(publicKey, signature, signed)
}

func CanonicalizeEffectivePolicyPayloadV3(payload EffectivePolicyPayloadV3) ([]byte, error) {
	if !validPayloadV3(payload) {
		return nil, ErrInvalidProtocol
	}
	fields := make([]string, 0, 9)
	if payload.AdministratorContact != nil {
		fields = append(fields, "\"administratorContact\":"+canonicalAdministratorContact(*payload.AdministratorContact))
	}
	if payload.AllowedTaps != nil {
		fields = append(fields, "\"allowedTaps\":"+canonicalStrings(payload.AllowedTaps))
	}
	fields = append(fields, "\"casks\":"+canonicalSection(payload.Casks))
	if payload.ForbiddenLicences != nil {
		fields = append(fields, "\"forbiddenLicences\":"+canonicalStrings(payload.ForbiddenLicences))
	}
	if payload.ForbiddenPackages != nil {
		fields = append(fields, "\"forbiddenPackages\":"+canonicalPackageReferences(payload.ForbiddenPackages))
	}
	fields = append(fields, "\"formulae\":"+canonicalSection(payload.Formulae), "\"schemaRevision\":"+quoteJSON(payload.SchemaRevision))
	if payload.UpgradeSafety != nil {
		fields = append(fields, "\"upgradeSafety\":"+canonicalUpgradeSafety(*payload.UpgradeSafety))
	}
	if assignment := payload.VersionLockAssignment; assignment != nil {
		fields = append(fields, "\"versionLockAssignment\":"+canonicalVersionLockAssignmentV1(*assignment))
	}
	encoded := "{" + strings.Join(fields, ",") + "}"
	if uint64(len(encoded)) > effectivePolicyCanonicalPayloadBytes || !utf8.ValidString(encoded) {
		return nil, ErrInvalidProtocol
	}
	return []byte(encoded), nil
}

func canonicalVersionLockAssignmentV1(value VersionLockAssignmentV1) string {
	return "{\"effectiveRevision\":" + strconv.FormatUint(value.EffectiveRevision, 10) +
		",\"issuedAt\":" + quoteJSON(value.IssuedAt) +
		",\"manifestDigest\":" + quoteJSON(value.ManifestDigest) +
		",\"requiredConsumerCapability\":" + quoteJSON(value.RequiredConsumerCapability) +
		",\"schemaId\":" + quoteJSON(value.SchemaID) +
		",\"schemaVersion\":" + strconv.FormatUint(value.SchemaVersion, 10) +
		",\"semantic\":" + quoteJSON(value.Semantic) +
		",\"snapshotId\":" + quoteJSON(value.SnapshotID) + "}"
}

func validBundleV3(value EffectivePolicyBundleV3, capabilities []string) bool {
	envelope := EffectivePolicySignedEnvelopeV2{InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision, EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt, CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength}
	if value.SchemaID != EffectivePolicySchemaIDV3 || value.ProtocolVersion != 3 || !validSignedEnvelope(envelope) || !validPayloadV3(value.Payload) || !supportsAssignment(value.Payload.VersionLockAssignment, capabilities, value.EffectiveRevision) {
		return false
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV3(value.Payload)
	if err != nil || uint64(len(payload)) != value.CanonicalPayloadLength {
		return false
	}
	digest := sha256.Sum256(payload)
	return value.CanonicalPayloadSHA256 == encodeBase64URL(digest[:]) && validSignatures(value.Signatures, value.SigningKeyEpoch)
}

func validPayloadV3(value EffectivePolicyPayloadV3) bool {
	v2 := EffectivePolicyPayloadV2{SchemaRevision: effectivePolicyPayloadSchemaRevisionV2, Formulae: value.Formulae, Casks: value.Casks, AdministratorContact: value.AdministratorContact, UpgradeSafety: value.UpgradeSafety}
	if value.ForbiddenLicences != nil {
		v2.ForbiddenLicences = &value.ForbiddenLicences
	}
	if value.ForbiddenPackages != nil {
		v2.ForbiddenPackages = &value.ForbiddenPackages
	}
	if value.AllowedTaps != nil {
		v2.AllowedTaps = &value.AllowedTaps
	}
	return value.SchemaRevision == "brewmdm.effective-policy/v3" && validPayload(v2) && (value.VersionLockAssignment == nil || validVersionLockAssignmentV1(*value.VersionLockAssignment))
}

func supportsAssignment(value *VersionLockAssignmentV1, capabilities []string, revision uint64) bool {
	if value == nil {
		return true
	}
	if value.EffectiveRevision != revision {
		return false
	}
	for _, capability := range capabilities {
		if capability == VisibilityCapabilityV1 {
			return true
		}
	}
	return false
}

func validVersionLockAssignmentV1(value VersionLockAssignmentV1) bool {
	digestBytes, digestErr := hex.DecodeString(value.ManifestDigest)
	_, validTime := timestamp(value.IssuedAt)
	return value.SchemaID == "urn:brewmdm:protocol:version-lock-assignment:v1" && value.SchemaVersion == versionlock.FormatVersionV1 && value.Semantic == "advisory-desired-state" && value.RequiredConsumerCapability == VisibilityCapabilityV1 && value.EffectiveRevision > 0 && value.EffectiveRevision <= effectivePolicyMaximumSafeInteger && uint64(len(digestBytes)) == versionlock.DigestBytesV1 && digestErr == nil && hex.EncodeToString(digestBytes) == value.ManifestDigest && validPrintableASCII(value.SnapshotID, versionlock.TextUTF8BytesV1) && validTime
}

func validPrintableASCII(value string, maximum uint64) bool {
	if len(value) == 0 || uint64(len([]byte(value))) > maximum {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}
