package deviceauthv2

import "slices"

// ValidCombinedReaderSetV10 requires the entire ordered set, even for withdrawal.
func ValidCombinedReaderSetV10(capabilities []string) bool {
	return uint64(len(capabilities)) <= DeviceAuthenticationV2MaximumReaderCapabilities && slices.Equal(capabilities, combinedReaderSetV10[:])
}

// EncodeReaderCapabilityCandidateV10 encodes a claim, not session authority.
func EncodeReaderCapabilityCandidateV10(value ReaderCapabilityCandidateV10) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV10)
}

// DecodeReaderCapabilityCandidateV10 checks the exact original claim.
func DecodeReaderCapabilityCandidateV10(raw []byte) (ReaderCapabilityCandidateV10, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV10)
	if err != nil {
		return ReaderCapabilityCandidateV10{}, err
	}
	return ReaderCapabilityCandidateV10(value), nil
}

// ReaderCapabilitySetDigestV10 returns a cache key, not proof of authentication.
func ReaderCapabilitySetDigestV10(capabilities []string) (string, error) {
	if !ValidCombinedReaderSetV10(capabilities) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// ReaderCapabilityCandidateBodyDigestV10 binds the original claim bytes to proof v2.
func ReaderCapabilityCandidateBodyDigestV10(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV10)
}
