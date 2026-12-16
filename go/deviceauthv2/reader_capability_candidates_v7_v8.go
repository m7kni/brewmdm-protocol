package deviceauthv2

import "slices"

// EncodeReaderCapabilityCandidateV7 validates and encodes a tagged private tap reader claim.
func EncodeReaderCapabilityCandidateV7(value ReaderCapabilityCandidateV7) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV7)
}

// DecodeReaderCapabilityCandidateV7 validates a claim, not a session. Admission also
// requires ValidPrivateTapReaderSetV7 and independent platform and binding checks.
func DecodeReaderCapabilityCandidateV7(raw []byte) (ReaderCapabilityCandidateV7, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV7)
	if err != nil {
		return ReaderCapabilityCandidateV7{}, err
	}
	return ReaderCapabilityCandidateV7(value), nil
}

// ReaderCapabilitySetDigestV7 hashes a valid claim's set for caching, not authority.
func ReaderCapabilitySetDigestV7(capabilities []string) (string, error) {
	if !validReaderCandidateSetV7(capabilities) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// ReaderCapabilityCandidateBodyDigestV7 validates and hashes the exact received bytes.
func ReaderCapabilityCandidateBodyDigestV7(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV7)
}

// ValidPrivateTapReaderSetV7 checks the set required for private tap session admission.
// It does not prove that the set was authenticated or that the device is eligible.
func ValidPrivateTapReaderSetV7(capabilities []string) bool {
	return validReaderCandidateSetV7(capabilities) && slices.Contains(capabilities, ManagedScriptsReaderCapabilityV2)
}

func validReaderCandidateSetV7(capabilities []string) bool {
	if uint64(len(capabilities)) > DeviceAuthenticationV2MaximumReaderCapabilities ||
		!slices.Contains(capabilities, ManagedTapTrustReaderCapabilityV2) {
		return false
	}
	for i, capability := range capabilities {
		if !slices.Contains(privateTapCandidateVocabularyV7[:], capability) || (i > 0 && capabilities[i-1] >= capability) {
			return false
		}
	}
	return true
}

// EncodeReaderCapabilityCandidateV8 validates and encodes a tagged group projection reader claim.
func EncodeReaderCapabilityCandidateV8(value ReaderCapabilityCandidateV8) ([]byte, error) {
	return encodeTaggedReaderCandidate(ReaderCapabilityCandidateV2(value), ReaderCapabilityCandidateSchemaIDV8)
}

// DecodeReaderCapabilityCandidateV8 validates the exact ordered set without authenticating it.
func DecodeReaderCapabilityCandidateV8(raw []byte) (ReaderCapabilityCandidateV8, error) {
	value, err := decodeTaggedReaderCandidate(raw, ReaderCapabilityCandidateSchemaIDV8)
	if err != nil {
		return ReaderCapabilityCandidateV8{}, err
	}
	return ReaderCapabilityCandidateV8(value), nil
}

// ReaderCapabilitySetDigestV8 hashes the exact set for caching, not authority.
func ReaderCapabilitySetDigestV8(capabilities []string) (string, error) {
	if !ValidGroupProjectionReaderSetV8(capabilities) {
		return "", ErrInvalidProtocol
	}
	return digestValidatedReaderCapabilitySet(capabilities)
}

// ReaderCapabilityCandidateBodyDigestV8 validates and hashes the exact received bytes.
func ReaderCapabilityCandidateBodyDigestV8(raw []byte) (string, error) {
	return taggedReaderCandidateBodyDigest(raw, ReaderCapabilityCandidateSchemaIDV8)
}

// ValidGroupProjectionReaderSetV8 checks the exact group projection set, not session authority.
func ValidGroupProjectionReaderSetV8(capabilities []string) bool {
	return uint64(len(capabilities)) <= DeviceAuthenticationV2MaximumReaderCapabilities &&
		slices.Equal(capabilities, groupProjectionCandidateSetV8[:])
}
