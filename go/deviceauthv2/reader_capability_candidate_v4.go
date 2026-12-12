package deviceauthv2

// EncodeReaderCapabilityCandidateV4 encodes a v4 challenge candidate and omits an empty set.
func EncodeReaderCapabilityCandidateV4(value ReaderCapabilityCandidateV4) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV4)
}

// DecodeReaderCapabilityCandidateV4 accepts only the tagged v4 wire contract,
// whose vocabulary adds the managed scripts (effective-policy v6) reader to v3.
// Validation alone does not authenticate the advertised capabilities.
func DecodeReaderCapabilityCandidateV4(raw []byte) (ReaderCapabilityCandidateV4, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV4)
	return ReaderCapabilityCandidateV4(value), err
}

// ReaderCapabilitySetDigestV4 validates the v4 set and keeps the existing cache framing.
func ReaderCapabilitySetDigestV4(capabilities []string) (string, error) {
	return taggedReaderCapabilitySetDigest(capabilities, ReaderCapabilityCandidateSchemaIDV4)
}

// ReaderCapabilityCandidateBodyDigestV4 validates and hashes the original request bytes.
func ReaderCapabilityCandidateBodyDigestV4(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV4)
}
