package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// LocalHomebrewWritesV1 is deny-only. Absence leaves existing package admission unchanged.
type LocalHomebrewWritesV1 string

// EffectivePolicyPayloadV9 carries the ordinary negotiated policy and an optional local write deny.
type EffectivePolicyPayloadV9 struct {
	SchemaRevision        string                                       `json:"schemaRevision"`
	Formulae              EffectivePolicySectionV2                     `json:"formulae"`
	Casks                 EffectivePolicySectionV2                     `json:"casks"`
	ForbiddenLicences     []string                                     `json:"forbiddenLicences,omitempty"`
	ForbiddenPackages     []EffectivePolicyBundleV2PackageReference    `json:"forbiddenPackages,omitempty"`
	AllowedTaps           []string                                     `json:"allowedTaps,omitempty"`
	AdministratorContact  *EffectivePolicyBundleV2AdministratorContact `json:"administratorContact,omitempty"`
	UpgradeSafety         *EffectivePolicyBundleV2UpgradeSafety        `json:"upgradeSafety,omitempty"`
	VersionLockAssignment *VersionLockAssignmentV1                     `json:"versionLockAssignment,omitempty"`
	VersionCeilings       []VersionCeilingV1                           `json:"versionCeilings,omitempty"`
	ManagedScripts        []ManagedScriptV2                            `json:"managedScripts,omitempty"`
	LocalHomebrewWrites   *LocalHomebrewWritesV1                       `json:"localHomebrewWrites,omitempty"`
}

// EffectivePolicyBundleV9 is a device-bound signed projection; use the strict codecs at ingress.
type EffectivePolicyBundleV9 struct {
	SchemaID               string                       `json:"schemaId"`
	ProtocolVersion        uint64                       `json:"protocolVersion"`
	InstanceID             string                       `json:"instanceId"`
	DeviceID               string                       `json:"deviceId"`
	BaselineRevision       uint64                       `json:"baselineRevision"`
	EffectiveRevision      uint64                       `json:"effectiveRevision"`
	SigningKeyEpoch        uint64                       `json:"signingKeyEpoch"`
	IssuedAt               uint64                       `json:"issuedAt"`
	Payload                EffectivePolicyPayloadV9     `json:"payload"`
	CanonicalPayloadSHA256 string                       `json:"canonicalPayloadSha256"`
	CanonicalPayloadLength uint64                       `json:"canonicalPayloadLength"`
	Signatures             []EffectivePolicySignatureV2 `json:"signatures"`
}

// CanonicalizeEffectivePolicyPayloadV9 renders the whole payload, including the deny when present.
func CanonicalizeEffectivePolicyPayloadV9(payload EffectivePolicyPayloadV9) ([]byte, error) {
	if payload.SchemaRevision != EffectivePolicyPayloadSchemaRevisionV9 ||
		(payload.LocalHomebrewWrites != nil && *payload.LocalHomebrewWrites != LocalHomebrewWritesDenyV1) {
		return nil, ErrInvalidProtocol
	}
	// Reuse data validation only, never sign or dispatch this reduced view.
	inherited := EffectivePolicyPayloadV6{
		SchemaRevision: EffectivePolicyV6PayloadSchemaRevision, Formulae: payload.Formulae, Casks: payload.Casks,
		ForbiddenLicences: payload.ForbiddenLicences, ForbiddenPackages: payload.ForbiddenPackages,
		AllowedTaps: payload.AllowedTaps, AdministratorContact: payload.AdministratorContact,
		UpgradeSafety: payload.UpgradeSafety, VersionLockAssignment: payload.VersionLockAssignment,
		VersionCeilings: payload.VersionCeilings, ManagedScripts: payload.ManagedScripts,
	}
	var output strings.Builder
	if !validPayloadV6(inherited) || !appendCanonicalPolicyValueV4(&output, reflect.ValueOf(payload)) ||
		uint64(output.Len()) > effectivePolicyCanonicalPayloadBytes {
		return nil, ErrInvalidProtocol
	}
	return []byte(output.String()), nil
}

// DecodeEffectivePolicyTransportV9 checks original bytes, the payload commitment and the
// authenticated reader's projection. It does not select trust or verify a signature.
func DecodeEffectivePolicyTransportV9(raw []byte, capabilities []string) (EffectivePolicyBundleV9, error) {
	var value EffectivePolicyBundleV9
	if err := decodeStrictJSON(raw, &value); err != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) {
		return EffectivePolicyBundleV9{}, ErrInvalidProtocol
	}
	if _, err := EncodeEffectivePolicyTransportV9(value, capabilities); err != nil {
		return EffectivePolicyBundleV9{}, err
	}
	return value, nil
}

// BuildEffectivePolicySignedBytesV9 builds the preimage, also for a producer before signatures
// exist. EncodeEffectivePolicyTransportV9 validates the final signatures and wire budget.
func BuildEffectivePolicySignedBytesV9(value EffectivePolicyBundleV9, capabilities []string) ([]byte, error) {
	if _, err := boundPayloadV9(value, capabilities); err != nil {
		return nil, err
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{
		[]byte(effectivePolicyDomainV2), {byte(EffectivePolicyProtocolVersionV9)}, instance, device,
		unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision),
		unsigned64(value.SigningKeyEpoch), unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength),
	})
}

// EncodeEffectivePolicyTransportV9 keeps the exact payload, including present empty inherited arrays.
func EncodeEffectivePolicyTransportV9(value EffectivePolicyBundleV9, capabilities []string) ([]byte, error) {
	payload, err := boundPayloadV9(value, capabilities)
	if err != nil || !validSignatures(value.Signatures, value.SigningKeyEpoch) {
		return nil, ErrInvalidProtocol
	}
	type bundle EffectivePolicyBundleV9
	wire := struct {
		Payload json.RawMessage `json:"payload"`
		*bundle
	}{Payload: payload, bundle: (*bundle)(&value)}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(wire) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := output.Bytes()[:output.Len()-1]
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes || (&jsonPreflight{raw: raw}).run() != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// VerifyEffectivePolicySignatureV9 verifies the active signature with the supplied trusted key.
// The caller still owns instance/device matching, key selection and revision floors.
func VerifyEffectivePolicySignatureV9(publicKey, signature string, value EffectivePolicyBundleV9, capabilities []string) (bool, error) {
	if _, err := EncodeEffectivePolicyTransportV9(value, capabilities); err != nil ||
		value.Signatures[len(value.Signatures)-1].Signature != signature {
		return false, ErrInvalidProtocol
	}
	signed, err := BuildEffectivePolicySignedBytesV9(value, capabilities)
	if err != nil {
		return false, err
	}
	return verifySignature(publicKey, signature, signed)
}

func boundPayloadV9(value EffectivePolicyBundleV9, capabilities []string) ([]byte, error) {
	envelope := EffectivePolicySignedEnvelopeV2{
		InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision,
		EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt,
		CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength,
	}
	p := value.Payload
	if value.SchemaID != EffectivePolicySchemaIDV9 || value.ProtocolVersion != EffectivePolicyProtocolVersionV9 ||
		!validSignedEnvelope(envelope) || !slices.Contains(capabilities, deviceauthv2.LocalHomebrewWritesReaderCapabilityV1) ||
		(p.UpgradeSafety != nil && !slices.Contains(capabilities, deviceauthv2.UpgradeSafetyReaderCapabilityV1)) ||
		!supportsAssignment(p.VersionLockAssignment, capabilities, value.EffectiveRevision) ||
		(p.VersionCeilings != nil && !slices.Contains(capabilities, deviceauthv2.VersionCeilingsEnforcementCapabilityV1)) ||
		(p.ManagedScripts != nil && !slices.Contains(capabilities, deviceauthv2.ManagedScriptsReaderCapabilityV2)) {
		return nil, ErrInvalidProtocol
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV9(p)
	if err != nil || uint64(len(payload)) != value.CanonicalPayloadLength {
		return nil, ErrInvalidProtocol
	}
	digest := sha256.Sum256(payload)
	if value.CanonicalPayloadSHA256 != encodeBase64URL(digest[:]) {
		return nil, ErrInvalidProtocol
	}
	return payload, nil
}
