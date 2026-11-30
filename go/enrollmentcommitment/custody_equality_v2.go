package enrollmentcommitment

// CustodyTripleV2 is the platform, custody and prefix that a proposal v2, a
// commitment v2 or a completion receipt repeats.
type CustodyTripleV2 struct {
	Platform              string
	DeviceIdentityCustody string
	HomebrewPrefix        string
}

// RequireEqualCustodyV2 refuses unless every triple is exactly one row of the
// pair table and repeats the retained claim's platform and custody. Run it
// before consuming a challenge, writing a receipt or changing endpoint state.
// It cannot see a missing record: the caller must pass a triple for every
// record its boundary requires. Equality binds a declaration; it does not
// verify where the key lives.
func RequireEqualCustodyV2(claimPlatform, claimCustody string, triples ...CustodyTripleV2) error {
	if len(triples) == 0 {
		return ErrInvalidProtocol
	}
	for _, triple := range triples {
		if triple.Platform != claimPlatform || triple.DeviceIdentityCustody != claimCustody ||
			!validTripleV2(triple.Platform, triple.DeviceIdentityCustody, triple.HomebrewPrefix) {
			return ErrInvalidProtocol
		}
	}
	return nil
}
