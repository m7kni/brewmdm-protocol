package deviceauthv2

// EncodeReaderCapabilityCandidateV6 encodes the tagged local Homebrew writes reader claim.
func EncodeReaderCapabilityCandidateV6(value ReaderCapabilityCandidateV6) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV6)
}

// DecodeReaderCapabilityCandidateV6 validates the claim without authenticating it.
func DecodeReaderCapabilityCandidateV6(raw []byte) (ReaderCapabilityCandidateV6, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV6)
	return ReaderCapabilityCandidateV6(value), err
}

// ReaderCapabilitySetDigestV6 retains the cache framing for this and earlier compatible sets.
func ReaderCapabilitySetDigestV6(capabilities []string) (string, error) {
	return taggedReaderCapabilitySetDigest(capabilities, ReaderCapabilityCandidateSchemaIDV6)
}

// ReaderCapabilityCandidateBodyDigestV6 validates then hashes the exact tagged request bytes.
func ReaderCapabilityCandidateBodyDigestV6(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV6)
}
