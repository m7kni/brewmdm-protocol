// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import Foundation

public enum AccountDrivenBoundErrorV1: Error {
    case invalidBound
    case exceeded
}

/// Checks a measurement or proposed policy, not authentication or atomic admission.
public func validateAccountDrivenBoundV1(_ key: String, _ value: Int) throws {
    let limit: Int
    switch key {
    case "tokenBytes": limit = AccountDrivenLimitsV1.tokenBytes
    case "tokenLifetimeSeconds": limit = AccountDrivenLimitsV1.tokenLifetimeSeconds
    case "ceremonyLifetimeSeconds": limit = AccountDrivenLimitsV1.ceremonyLifetimeSeconds
    case "requestBodyBytes": limit = AccountDrivenLimitsV1.requestBodyBytes
    case "signatureBytes": limit = AccountDrivenLimitsV1.signatureBytes
    case "redirectLocationBytes": limit = AccountDrivenLimitsV1.redirectLocationBytes
    case "maximumSigners": limit = AccountDrivenLimitsV1.maximumSigners
    case "maximumCertificates": limit = AccountDrivenLimitsV1.maximumCertificates
    case "globalActiveCeremonies": limit = AccountDrivenLimitsV1.globalActiveCeremonies
    case "accountActiveCeremonies": limit = AccountDrivenLimitsV1.accountActiveCeremonies
    case "authenticationStartGlobalBurst": limit = AccountDrivenLimitsV1.authenticationStartGlobalBurst
    case "authenticationStartGlobalRefillSeconds": limit = AccountDrivenLimitsV1.authenticationStartGlobalRefillSeconds
    case "authenticationStartAccountBurst": limit = AccountDrivenLimitsV1.authenticationStartAccountBurst
    case "authenticationStartAccountRefillSeconds": limit = AccountDrivenLimitsV1.authenticationStartAccountRefillSeconds
    default: throw AccountDrivenBoundErrorV1.invalidBound
    }
    let zeroAllowed = key == "globalActiveCeremonies" || key == "accountActiveCeremonies"
    guard value >= 0, zeroAllowed || value > 0 else { throw AccountDrivenBoundErrorV1.invalidBound }
    let minimum = key == "authenticationStartGlobalRefillSeconds" || key == "authenticationStartAccountRefillSeconds"
    let valid = key == "tokenBytes" ? value == limit : (minimum ? value >= limit : value <= limit)
    guard valid else { throw AccountDrivenBoundErrorV1.exceeded }
}
