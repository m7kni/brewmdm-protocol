package deviceauthv2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
)

// PreauthorisedClaimProofProjectionDomain separates the proof projection, for a
// v2 and a v3 claim alike.
const PreauthorisedClaimProofProjectionDomain = "brewmdm.pre-authorisation-proof-projection.v1"

// PreauthorisedClaimCoordinatesV3 holds the identifiers the server reserves for
// a claim and returns in preauthorized-claim-created.
type PreauthorisedClaimCoordinatesV3 struct {
	AuthorizationUseID string
	ClaimID            string
	ChallengeID        string
	DeviceID           string
	KeyID              string
}

// DecodePreauthorisedClaimInitiationV3 validates only initiation v3. Select it
// from protocolVersion, never after v2 refused the bytes. It neither checks the
// token nor attests to the declared custody.
func DecodePreauthorisedClaimInitiationV3(raw []byte) (PreauthorisedClaimInitiationV3, error) {
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2EnrollmentIngressBytes)
	if err != nil {
		return PreauthorisedClaimInitiationV3{}, ErrInvalidProtocol
	}
	version, ok := unixFieldV2(value, "protocolVersion")
	platform, _ := value["platform"].(string)
	custody, _ := value["deviceIdentityCustody"].(string)
	if !ok || version != PreauthorisedClaimInitiationV3ProtocolVersion ||
		value["messageType"] != PreauthorisedClaimInitiationV3MessageType ||
		!validPreauthorisedClaimInitiationMembersV2(value, "platform", "deviceIdentityCustody") ||
		!matchesDeviceIdentityCustodyV2(platform, custody) {
		return PreauthorisedClaimInitiationV3{}, ErrInvalidProtocol
	}
	optional := func(key string) *string {
		if text, ok := value[key].(string); ok {
			return &text
		}
		return nil
	}
	return PreauthorisedClaimInitiationV3{
		MessageType:           PreauthorisedClaimInitiationV3MessageType,
		ProtocolVersion:       PreauthorisedClaimInitiationV3ProtocolVersion,
		EndpointUpdateVariant: EndpointUpdateVariantV1(value["endpointUpdateVariant"].(string)),
		ProposedDeviceName:    value["proposedDeviceName"].(string),
		PublicKey:             value["publicKey"].(string),
		PreAuthorization:      value["preAuthorization"].(string),
		Platform:              platform,
		DeviceIdentityCustody: custody,
		SerialNumber:          optional("serialNumber"),
		HardwareUUID:          optional("hardwareUuid"),
	}, nil
}

// PreauthorisedClaimProofDigestV3 returns the bodyDigest of the created message
// for a v3 claim. It covers the platform and custody. A device refuses a created
// message whose digest differs from this one.
func PreauthorisedClaimProofDigestV3(initiation PreauthorisedClaimInitiationV3, coordinates PreauthorisedClaimCoordinatesV3) (string, error) {
	// A caller can fill the struct without the decoder, so put it through the decoder here.
	raw, err := json.Marshal(initiation)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	if decoded, err := DecodePreauthorisedClaimInitiationV3(raw); err != nil || !reflect.DeepEqual(decoded, initiation) {
		return "", ErrInvalidProtocol
	}
	projection := map[string]any{
		"authorizationUseId": coordinates.AuthorizationUseID, "claimId": coordinates.ClaimID,
		"challengeId": coordinates.ChallengeID, "deviceId": coordinates.DeviceID, "keyId": coordinates.KeyID,
	}
	for key := range projection {
		if !validUUIDFieldV2(projection, key) {
			return "", ErrInvalidProtocol
		}
	}
	projection["endpointUpdateVariant"] = string(initiation.EndpointUpdateVariant)
	projection["proposedDeviceName"] = initiation.ProposedDeviceName
	projection["publicKey"] = initiation.PublicKey
	projection["platform"] = initiation.Platform
	projection["deviceIdentityCustody"] = initiation.DeviceIdentityCustody
	if initiation.SerialNumber != nil {
		projection["serialNumber"], projection["hardwareUuid"] = *initiation.SerialNumber, *initiation.HardwareUUID
	}
	canonical, err := canonicalJSONV2(projection)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(PreauthorisedClaimProofProjectionDomain+"\x00"), canonical...))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
