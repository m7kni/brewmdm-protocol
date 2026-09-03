package deviceauthv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const UpgradeSafetyReaderCapabilityV1 = "upgrade-safety-reader/v1"
const readerCapabilitiesDomainV1 = "brewmdm.reader-capabilities/v1"

type ReaderCapabilityCandidateV1 struct {
	DeviceID           string   `json:"deviceId"`
	KeyID              string   `json:"keyId"`
	ReaderCapabilities []string `json:"readerCapabilities,omitempty"`
}

func EncodeReaderCapabilityCandidateV1(value ReaderCapabilityCandidateV1) ([]byte, error) {
	if _, err := ReaderCapabilitySetDigestV1(value.ReaderCapabilities); err != nil {
		return nil, err
	}
	if _, err := decodeUUID(value.DeviceID); err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.KeyID); err != nil {
		return nil, ErrInvalidProtocol
	}
	return json.Marshal(value)
}

func DecodeReaderCapabilityCandidateV1(raw []byte) (ReaderCapabilityCandidateV1, error) {
	var v ReaderCapabilityCandidateV1
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2AuthenticationIngressBytes)
	if err != nil || (!exactKeysV2(value, "deviceId", "keyId") && !exactKeysV2(value, "deviceId", "keyId", "readerCapabilities")) ||
		!validUUIDFieldV2(value, "deviceId") || !validUUIDFieldV2(value, "keyId") {
		return v, ErrInvalidProtocol
	}
	v.DeviceID = value["deviceId"].(string)
	v.KeyID = value["keyId"].(string)
	if rawCapabilities, present := value["readerCapabilities"]; present {
		values, ok := rawCapabilities.([]any)
		if !ok || len(values) == 0 || len(values) > int(DeviceAuthenticationV2MaximumReaderCapabilities) {
			return v, ErrInvalidProtocol
		}
		v.ReaderCapabilities = make([]string, len(values))
		for i, value := range values {
			capability, ok := value.(string)
			if !ok {
				return ReaderCapabilityCandidateV1{}, ErrInvalidProtocol
			}
			v.ReaderCapabilities[i] = capability
		}
		if !validReaderCapabilitySetV1(v.ReaderCapabilities) {
			return ReaderCapabilityCandidateV1{}, ErrInvalidProtocol
		}
	}
	return v, nil
}

func ReaderCapabilitySetDigestV1(capabilities []string) (string, error) {
	if !validReaderCapabilitySetV1(capabilities) {
		return "", ErrInvalidProtocol
	}
	frames := [][]byte{[]byte(readerCapabilitiesDomainV1)}
	for _, c := range capabilities {
		frames = append(frames, []byte(c))
	}
	encoded, err := concatenateFrames(frames)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func validReaderCapabilitySetV1(capabilities []string) bool {
	if len(capabilities) > int(DeviceAuthenticationV2MaximumReaderCapabilities) {
		return false
	}
	for i, capability := range capabilities {
		if capability != UpgradeSafetyReaderCapabilityV1 || (i > 0 && capabilities[i-1] >= capability) {
			return false
		}
	}
	return true
}
