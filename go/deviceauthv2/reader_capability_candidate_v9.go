package deviceauthv2

import "slices"

// ValidScriptReaderSetV9 requires the entire ordered set, even for withdrawal.
func ValidScriptReaderSetV9(capabilities []string) bool {
	return uint64(len(capabilities)) <= DeviceAuthenticationV2MaximumReaderCapabilities && slices.Equal(capabilities, scriptReaderSetV9[:])
}

// EncodeReaderCapabilityCandidateV9 encodes a claim, not session authority.
func EncodeReaderCapabilityCandidateV9(value ReaderCapabilityCandidateV9) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV9)
}

// DecodeReaderCapabilityCandidateV9 checks the exact original claim.
func DecodeReaderCapabilityCandidateV9(raw []byte) (ReaderCapabilityCandidateV9, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV9)
	if err != nil {
		return ReaderCapabilityCandidateV9{}, err
	}
	return ReaderCapabilityCandidateV9(value), nil
}

// ReaderCapabilitySetDigestV9 returns a cache key, not proof of authentication.
func ReaderCapabilitySetDigestV9(capabilities []string) (string, error) {
	if !ValidScriptReaderSetV9(capabilities) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// ReaderCapabilityCandidateBodyDigestV9 binds the original claim bytes to proof v2.
func ReaderCapabilityCandidateBodyDigestV9(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV9)
}
