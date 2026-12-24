package deviceauthv2

import "slices"

// ValidLinuxFormulaReaderSetV11 requires only the Linux formula executor claim.
func ValidLinuxFormulaReaderSetV11(capabilities []string) bool {
	return uint64(len(capabilities)) <= DeviceAuthenticationV2MaximumReaderCapabilities && slices.Equal(capabilities, linuxFormulaReaderSetV11[:])
}

// EncodeReaderCapabilityCandidateV11 encodes a claim, not session authority.
func EncodeReaderCapabilityCandidateV11(value ReaderCapabilityCandidateV11) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV11)
}

// DecodeReaderCapabilityCandidateV11 checks the exact original claim.
func DecodeReaderCapabilityCandidateV11(raw []byte) (ReaderCapabilityCandidateV11, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV11)
	if err != nil {
		return ReaderCapabilityCandidateV11{}, err
	}
	return ReaderCapabilityCandidateV11(value), nil
}

// ReaderCapabilitySetDigestV11 returns a cache key, not proof of authentication.
func ReaderCapabilitySetDigestV11(capabilities []string) (string, error) {
	if !ValidLinuxFormulaReaderSetV11(capabilities) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// ReaderCapabilityCandidateBodyDigestV11 binds the original claim bytes to proof v2.
func ReaderCapabilityCandidateBodyDigestV11(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV11)
}
