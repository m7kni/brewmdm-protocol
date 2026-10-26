// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import { accessControlLimitsV1 } from "./access-control-limits-v1-generated.js";

const ceilings = [
  "customRoleNameMaximumCodePoints",
  "liveCustomRolesMaximum",
  "sensitiveRevealBurstWindowSeconds",
] as const;

export type AccessControlBoundV1 = (typeof ceilings)[number];

/**
 * Check a measured value against an inclusive ceiling. The burst threshold is not a ceiling and is
 * refused here; use `sensitiveRevealBurstReachedV1`.
 */
export function validateAccessControlBoundV1(key: string, value: number): void {
  if (
    !(ceilings as readonly string[]).includes(key) ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    (key === "customRoleNameMaximumCodePoints" && value === 0)
  ) {
    throw new Error("Invalid access-control bound");
  }
  if (value > accessControlLimitsV1[key as AccessControlBoundV1]) {
    throw new Error("Access-control bound exceeded");
  }
}

/** Whether one actor's reveals within the window, counting the current one, reach the threshold. */
export function sensitiveRevealBurstReachedV1(revealsInWindow: number): boolean {
  if (!Number.isSafeInteger(revealsInWindow) || revealsInWindow < 0) {
    throw new Error("Invalid sensitive reveal count");
  }
  return revealsInWindow >= accessControlLimitsV1.sensitiveRevealBurstThreshold;
}
