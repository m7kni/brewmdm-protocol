package deviceauthv2

// EncodeReaderCapabilityCandidateV5 encodes a tagged candidate carrying the lock reader.
func EncodeReaderCapabilityCandidateV5(value ReaderCapabilityCandidateV5) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV5)
}

// DecodeReaderCapabilityCandidateV5 requires the lock reader alongside any prior
// vocabulary. Validation does not make the advertised set authenticated.
func DecodeReaderCapabilityCandidateV5(raw []byte) (ReaderCapabilityCandidateV5, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV5)
	return ReaderCapabilityCandidateV5(value), err
}

// ReaderCapabilitySetDigestV5 validates the shared vocabulary and keeps the cache
// framing, including for sets from earlier candidates that do not contain the lock reader.
func ReaderCapabilitySetDigestV5(capabilities []string) (string, error) {
	return taggedReaderCapabilitySetDigest(capabilities, ReaderCapabilityCandidateSchemaIDV5)
}

// ReaderCapabilityCandidateBodyDigestV5 validates and hashes the original request bytes.
func ReaderCapabilityCandidateBodyDigestV5(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV5)
}
