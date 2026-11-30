package deviceauthv2

import (
	"crypto/sha256"
	"encoding/base64"
)

// DecodeInteractiveClaimInitiationV3 validates only initiation v3. It does not
// approve a claim or verify the declared custody mechanism.
func DecodeInteractiveClaimInitiationV3(raw []byte) (InteractiveClaimInitiationV3, error) {
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2EnrollmentIngressBytes)
	if err != nil || !exactKeysV2(value, "messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName", "proposedPlacement", "publicKey", "platform", "deviceIdentityCustody") {
		return InteractiveClaimInitiationV3{}, ErrInvalidProtocol
	}
	version, ok := unixFieldV2(value, "protocolVersion")
	platform, _ := value["platform"].(string)
	custody, _ := value["deviceIdentityCustody"].(string)
	if !ok || version != DeviceEnrollmentV3ProtocolVersion || value["messageType"] != DeviceEnrollmentV3InteractiveClaimInitiation ||
		!matchesDeviceIdentityCustodyV2(platform, custody) ||
		!validEndpointUpdateVariantV2(value["endpointUpdateVariant"]) ||
		!validTextKeyV2(value, "proposedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes) ||
		!validNullableTextKeyV2(value, "proposedPlacement", DeviceAuthenticationV2PlacementUTF8Bytes) ||
		!validPublicKeyFieldV2(value, "publicKey") {
		return InteractiveClaimInitiationV3{}, ErrInvalidProtocol
	}
	var placement *string
	if text, ok := value["proposedPlacement"].(string); ok {
		placement = &text
	}
	return InteractiveClaimInitiationV3{
		MessageType:           DeviceEnrollmentV3InteractiveClaimInitiation,
		ProtocolVersion:       DeviceEnrollmentV3ProtocolVersion,
		EndpointUpdateVariant: EndpointUpdateVariantV1(value["endpointUpdateVariant"].(string)),
		ProposedDeviceName:    value["proposedDeviceName"].(string),
		ProposedPlacement:     placement,
		PublicKey:             value["publicKey"].(string),
		Platform:              platform,
		DeviceIdentityCustody: custody,
	}, nil
}

// InteractiveClaimInitiationBodyDigestV3 validates v3 and hashes the original
// JSON bytes for the existing preapproval proof, without re-encoding them.
func InteractiveClaimInitiationBodyDigestV3(raw []byte) (string, error) {
	if _, err := DecodeInteractiveClaimInitiationV3(raw); err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
