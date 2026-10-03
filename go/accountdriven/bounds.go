// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0

// Package accountdriven supplies policy bounds, not device authentication or admission.
package accountdriven

import "errors"

// ValidateBoundV1 checks a measurement or proposed policy against the generated authority.
// Refill intervals are minima; token bytes are exact; other bounds are inclusive maxima.
func ValidateBoundV1(key string, value int64) error {
	var limit uint64
	switch key {
	case "tokenBytes":
		limit = AccountDrivenV1TokenBytes
	case "tokenLifetimeSeconds":
		limit = AccountDrivenV1TokenLifetimeSeconds
	case "ceremonyLifetimeSeconds":
		limit = AccountDrivenV1CeremonyLifetimeSeconds
	case "requestBodyBytes":
		limit = AccountDrivenV1RequestBodyBytes
	case "signatureBytes":
		limit = AccountDrivenV1SignatureBytes
	case "redirectLocationBytes":
		limit = AccountDrivenV1RedirectLocationBytes
	case "maximumSigners":
		limit = AccountDrivenV1MaximumSigners
	case "maximumCertificates":
		limit = AccountDrivenV1MaximumCertificates
	case "globalActiveCeremonies":
		limit = AccountDrivenV1GlobalActiveCeremonies
	case "accountActiveCeremonies":
		limit = AccountDrivenV1AccountActiveCeremonies
	case "authenticationStartGlobalBurst":
		limit = AccountDrivenV1AuthenticationStartGlobalBurst
	case "authenticationStartGlobalRefillSeconds":
		limit = AccountDrivenV1AuthenticationStartGlobalRefillSeconds
	case "authenticationStartAccountBurst":
		limit = AccountDrivenV1AuthenticationStartAccountBurst
	case "authenticationStartAccountRefillSeconds":
		limit = AccountDrivenV1AuthenticationStartAccountRefillSeconds
	default:
		return errors.New("invalid account-driven bound")
	}
	zeroAllowed := key == "globalActiveCeremonies" || key == "accountActiveCeremonies"
	if value < 0 || (!zeroAllowed && value == 0) {
		return errors.New("invalid account-driven measurement")
	}
	actual := uint64(value)
	minimum := key == "authenticationStartGlobalRefillSeconds" || key == "authenticationStartAccountRefillSeconds"
	if (key == "tokenBytes" && actual != limit) || (minimum && actual < limit) || (key != "tokenBytes" && !minimum && actual > limit) {
		return errors.New("account-driven bound exceeded")
	}
	return nil
}
