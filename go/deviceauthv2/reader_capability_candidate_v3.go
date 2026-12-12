package deviceauthv2

// EncodeReaderCapabilityCandidateV3 encodes a v3 challenge candidate and omits an empty set.
func EncodeReaderCapabilityCandidateV3(value ReaderCapabilityCandidateV3) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV3)
}

// DecodeReaderCapabilityCandidateV3 accepts only the tagged v3 wire contract,
// whose vocabulary adds the managed tap trust (effective-policy v8) reader.
// Validation alone does not authenticate the advertised capabilities.
func DecodeReaderCapabilityCandidateV3(raw []byte) (ReaderCapabilityCandidateV3, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV3)
	return ReaderCapabilityCandidateV3(value), err
}

// ReaderCapabilitySetDigestV3 validates the v3 set and keeps the existing cache framing.
func ReaderCapabilitySetDigestV3(capabilities []string) (string, error) {
	return taggedReaderCapabilitySetDigest(capabilities, ReaderCapabilityCandidateSchemaIDV3)
}

// ReaderCapabilityCandidateBodyDigestV3 validates and hashes the original request bytes.
func ReaderCapabilityCandidateBodyDigestV3(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV3)
}
