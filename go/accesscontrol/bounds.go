// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0

// Package accesscontrol supplies custom-role and sensitive-reveal bounds, not authorisation or alarms.
package accesscontrol

import "errors"

// ValidateBoundV1 checks a measured value against an inclusive ceiling from the generated authority.
// The role name length is in Unicode scalar values after NFKC normalisation and must be positive;
// the live custom role count includes the role being created; the window value is a reveal's age in
// seconds. The burst threshold is not a ceiling and is refused here; use SensitiveRevealBurstReachedV1.
func ValidateBoundV1(key string, value int64) error {
	var limit uint64
	switch key {
	case "customRoleNameMaximumCodePoints":
		limit = AccessControlV1CustomRoleNameMaximumCodePoints
	case "liveCustomRolesMaximum":
		limit = AccessControlV1LiveCustomRolesMaximum
	case "sensitiveRevealBurstWindowSeconds":
		limit = AccessControlV1SensitiveRevealBurstWindowSeconds
	default:
		return errors.New("invalid access-control bound")
	}
	if value < 0 || (key == "customRoleNameMaximumCodePoints" && value == 0) {
		return errors.New("invalid access-control measurement")
	}
	if uint64(value) > limit {
		return errors.New("access-control bound exceeded")
	}
	return nil
}

// SensitiveRevealBurstReachedV1 reports whether one actor's reveals within the window, counting the
// current reveal, reach the burst alarm threshold.
func SensitiveRevealBurstReachedV1(revealsInWindow int64) (bool, error) {
	if revealsInWindow < 0 {
		return false, errors.New("invalid sensitive reveal count")
	}
	return uint64(revealsInWindow) >= AccessControlV1SensitiveRevealBurstThreshold, nil
}
