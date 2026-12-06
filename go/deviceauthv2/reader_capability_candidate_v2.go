package deviceauthv2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

// EncodeReaderCapabilityCandidateV2 emits the explicit candidate identity, omitting
// an empty capability set. This data codec does not establish authentication.
func EncodeReaderCapabilityCandidateV2(value ReaderCapabilityCandidateV2) ([]byte, error) {
	if value.SchemaID != ReaderCapabilityCandidateSchemaIDV2 || !validReaderCapabilitySetV2(value.ReaderCapabilities) {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.DeviceID); err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.KeyID); err != nil {
		return nil, ErrInvalidProtocol
	}
	return json.Marshal(value)
}

func DecodeReaderCapabilityCandidateV2(raw []byte) (ReaderCapabilityCandidateV2, error) {
	var v ReaderCapabilityCandidateV2
	object, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2AuthenticationIngressBytes)
	if err != nil || (!exactKeysV2(object, "schemaId", "deviceId", "keyId") && !exactKeysV2(object, "schemaId", "deviceId", "keyId", "readerCapabilities")) ||
		object["schemaId"] != ReaderCapabilityCandidateSchemaIDV2 || !validUUIDFieldV2(object, "deviceId") || !validUUIDFieldV2(object, "keyId") {
		return v, ErrInvalidProtocol
	}
	v.SchemaID = ReaderCapabilityCandidateSchemaIDV2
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
		if !validReaderCapabilitySetV2(v.ReaderCapabilities) {
			return ReaderCapabilityCandidateV2{}, ErrInvalidProtocol
		}
	}
	return v, nil
}

func validReaderCapabilitySetV2(capabilities []string) bool {
	if uint64(len(capabilities)) > DeviceAuthenticationV2MaximumReaderCapabilities {
		return false
	}
	for i, capability := range capabilities {
		switch capability {
		case UpgradeSafetyReaderCapabilityV1, VersionCeilingsEnforcementCapabilityV1, AdminScriptPolicyCapabilityV1:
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
	if !validReaderCapabilitySetV2(capabilities) {
		return "", ErrInvalidProtocol
	}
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
	if _, err := DecodeReaderCapabilityCandidateV2(raw); err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
