package deviceauthv2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// EncodeReaderCapabilityCandidateV2 emits the explicit candidate identity, omitting
// an empty capability set. This data codec does not establish authentication.
func EncodeReaderCapabilityCandidateV2(value ReaderCapabilityCandidateV2) ([]byte, error) {
	return encodeTaggedReaderCandidate(value, ReaderCapabilityCandidateSchemaIDV2)
}

func encodeTaggedReaderCandidate(value ReaderCapabilityCandidateV2, schemaID string) ([]byte, error) {
	if value.SchemaID != schemaID || !validTaggedReaderCandidateSet(value.ReaderCapabilities, schemaID) {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.DeviceID); err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.KeyID); err != nil {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if usesPlainReaderCandidateNames(schemaID) {
		if uint64(len(raw)) > DeviceAuthenticationV2AuthenticationIngressBytes || (&deviceJSONPreflightV2{raw: raw, plainMemberNames: true}).run() != nil {
			return nil, ErrInvalidProtocol
		}
	}
	return raw, nil
}

func DecodeReaderCapabilityCandidateV2(raw []byte) (ReaderCapabilityCandidateV2, error) {
	return decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV2)
}

func decodeTaggedReaderCandidate(raw []byte, schemaID string) (ReaderCapabilityCandidateV2, error) {
	var v ReaderCapabilityCandidateV2
	object, err := decodeTransportJSONV2WithMemberRules(raw, DeviceAuthenticationV2AuthenticationIngressBytes, usesPlainReaderCandidateNames(schemaID))
	if err != nil || (!exactKeysV2(object, "schemaId", "deviceId", "keyId") && !exactKeysV2(object, "schemaId", "deviceId", "keyId", "readerCapabilities")) ||
		object["schemaId"] != schemaID || !validUUIDFieldV2(object, "deviceId") || !validUUIDFieldV2(object, "keyId") {
		return v, ErrInvalidProtocol
	}
	v.SchemaID = schemaID
	v.DeviceID = object["deviceId"].(string)
	v.KeyID = object["keyId"].(string)
	if rawSet, present := object["readerCapabilities"]; present {
		set, ok := rawSet.([]any)
		if !ok || len(set) == 0 || uint64(len(set)) > DeviceAuthenticationV2MaximumReaderCapabilities {
			return ReaderCapabilityCandidateV2{}, ErrInvalidProtocol
		}
		v.ReaderCapabilities = make([]string, len(set))
		for i, item := range set {
			text, ok := item.(string)
			if !ok {
				return ReaderCapabilityCandidateV2{}, ErrInvalidProtocol
			}
			v.ReaderCapabilities[i] = text
		}
	}
	if !validTaggedReaderCandidateSet(v.ReaderCapabilities, schemaID) {
		return ReaderCapabilityCandidateV2{}, ErrInvalidProtocol
	}
	return v, nil
}

func usesPlainReaderCandidateNames(schemaID string) bool {
	return schemaID == ReaderCapabilityCandidateSchemaIDV7 || schemaID == ReaderCapabilityCandidateSchemaIDV8 || schemaID == ReaderCapabilityCandidateSchemaIDV9 ||
		schemaID == ReaderCapabilityCandidateSchemaIDV10 || schemaID == ReaderCapabilityCandidateSchemaIDV11
}

func validTaggedReaderCandidateSet(capabilities []string, schemaID string) bool {
	switch schemaID {
	case ReaderCapabilityCandidateSchemaIDV7:
		return validReaderCandidateSetV7(capabilities)
	case ReaderCapabilityCandidateSchemaIDV8:
		return ValidGroupProjectionReaderSetV8(capabilities)
	case ReaderCapabilityCandidateSchemaIDV9:
		return ValidScriptReaderSetV9(capabilities)
	case ReaderCapabilityCandidateSchemaIDV10:
		return ValidCombinedReaderSetV10(capabilities)
	case ReaderCapabilityCandidateSchemaIDV11:
		return ValidLinuxFormulaReaderSetV11(capabilities)
	}
	return validTaggedReaderCapabilitySet(capabilities, schemaID) &&
		(schemaID != ReaderCapabilityCandidateSchemaIDV5 || slices.Contains(capabilities, versionlock.VisibilityCapabilityV1)) &&
		(schemaID != ReaderCapabilityCandidateSchemaIDV6 || slices.Contains(capabilities, LocalHomebrewWritesReaderCapabilityV1))
}

func validTaggedReaderCapabilitySet(capabilities []string, schemaID string) bool {
	if uint64(len(capabilities)) > DeviceAuthenticationV2MaximumReaderCapabilities {
		return false
	}
	for i, capability := range capabilities {
		switch capability {
		case UpgradeSafetyReaderCapabilityV1, VersionCeilingsEnforcementCapabilityV1:
		case ManagedTapTrustReaderCapabilityV1:
			if schemaID != ReaderCapabilityCandidateSchemaIDV3 && schemaID != ReaderCapabilityCandidateSchemaIDV4 && schemaID != ReaderCapabilityCandidateSchemaIDV5 && schemaID != ReaderCapabilityCandidateSchemaIDV6 {
				return false
			}
		case ManagedScriptsReaderCapabilityV2:
			if schemaID != ReaderCapabilityCandidateSchemaIDV4 && schemaID != ReaderCapabilityCandidateSchemaIDV5 && schemaID != ReaderCapabilityCandidateSchemaIDV6 {
				return false
			}
		case versionlock.VisibilityCapabilityV1:
			if schemaID != ReaderCapabilityCandidateSchemaIDV5 && schemaID != ReaderCapabilityCandidateSchemaIDV6 {
				return false
			}
		case LocalHomebrewWritesReaderCapabilityV1:
			if schemaID != ReaderCapabilityCandidateSchemaIDV6 {
				return false
			}
		default:
			return false
		}
		if i > 0 && capabilities[i-1] >= capability {
			return false
		}
	}
	return true
}

// ReaderCapabilitySetDigestV2 retains the v1 cache domain and framing, but uses
// the new closed vocabulary. A cache digest is not schema or actor authority.
func ReaderCapabilitySetDigestV2(capabilities []string) (string, error) {
	return taggedReaderCapabilitySetDigest(capabilities, ReaderCapabilityCandidateSchemaIDV2)
}

func taggedReaderCapabilitySetDigest(capabilities []string, schemaID string) (string, error) {
	if !validTaggedReaderCapabilitySet(capabilities, schemaID) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// Call only after applying the reader version's set rules. The frame does not include a tag.
func digestValidatedReaderCapabilitySet(capabilities []string) (string, error) {
	frames := [][]byte{[]byte(readerCapabilitiesDomainV1)}
	for _, capability := range capabilities {
		frames = append(frames, []byte(capability))
	}
	encoded, err := concatenateFrames(frames)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// ReaderCapabilityCandidateBodyDigestV2 validates before hashing the exact
// received bytes, including whitespace, key order and the required schema tag.
func ReaderCapabilityCandidateBodyDigestV2(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV2)
}

func taggedReaderCandidateBodyDigest(raw []byte, schemaID string) (string, error) {
	if _, err := decodeTaggedReaderCandidate(raw, schemaID); err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
