package enrollmentcommitment

import (
	"crypto/sha256"
	"encoding/base64"
)

// DecodePlatformPrefixProposalV2 validates only proposal v2. Select the
// revision using the held claim context, not the shape of the request.
func DecodePlatformPrefixProposalV2(raw []byte) (PlatformPrefixProposalV2, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "platform", "deviceIdentityCustody", "homebrewPrefix") {
		return PlatformPrefixProposalV2{}, ErrInvalidProtocol
	}
	platform, _ := object["platform"].(string)
	custody, _ := object["deviceIdentityCustody"].(string)
	prefix, _ := object["homebrewPrefix"].(string)
	if !validTripleV2(platform, custody, prefix) {
		return PlatformPrefixProposalV2{}, ErrInvalidProtocol
	}
	return PlatformPrefixProposalV2{Platform: platform, DeviceIdentityCustody: custody, HomebrewPrefix: prefix}, nil
}

// PlatformPrefixProposalBodyDigestV2 validates v2 and binds the original JSON
// bytes to a commitment. Whitespace and field order are significant to this digest.
func PlatformPrefixProposalBodyDigestV2(raw []byte) (string, error) {
	if _, err := DecodePlatformPrefixProposalV2(raw); err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
