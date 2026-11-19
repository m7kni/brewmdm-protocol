// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import Foundation

public enum AccessControlBoundErrorV1: Error { case invalidBound; case exceeded }

/// Checks a measured value against an inclusive ceiling. The burst threshold is not a ceiling and is
/// refused here; use `sensitiveRevealBurstReachedV1`.
public func validateAccessControlBoundV1(_ key: String, _ value: Int) throws {
    let limit: Int
    switch key {
    case "customRoleNameMaximumCodePoints": limit = AccessControlLimitsV1.customRoleNameMaximumCodePoints
    case "liveCustomRolesMaximum": limit = AccessControlLimitsV1.liveCustomRolesMaximum
    case "sensitiveRevealBurstWindowSeconds": limit = AccessControlLimitsV1.sensitiveRevealBurstWindowSeconds
    default: throw AccessControlBoundErrorV1.invalidBound
    }
    guard value >= 0, key != "customRoleNameMaximumCodePoints" || value > 0 else {
        throw AccessControlBoundErrorV1.invalidBound
    }
    guard value <= limit else { throw AccessControlBoundErrorV1.exceeded }
}

/// Reports whether one actor's reveals within the window, counting the current one, reach the threshold.
public func sensitiveRevealBurstReachedV1(_ revealsInWindow: Int) throws -> Bool {
    guard revealsInWindow >= 0 else { throw AccessControlBoundErrorV1.invalidBound }
    return revealsInWindow >= AccessControlLimitsV1.sensitiveRevealBurstThreshold
}

#error("disposable proof: the required check must fail when Swift fails")
