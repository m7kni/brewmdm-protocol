// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import { accountDrivenLimitsV1 } from "./account-driven-limits-v1-generated.js";

export type AccountDrivenBoundV1 = Exclude<keyof typeof accountDrivenLimitsV1, "formatVersion">;

/** Check a measured value or proposed policy. This does not perform authentication or admission. */
export function validateAccountDrivenBoundV1(key: string, value: number): void {
  if (
    key === "formatVersion" ||
    !Object.hasOwn(accountDrivenLimitsV1, key) ||
    !Number.isSafeInteger(value) ||
    value < 0
  ) {
    throw new Error("Invalid account-driven bound");
  }
  const bound = key as AccountDrivenBoundV1;
  const limit = accountDrivenLimitsV1[bound];
  const zeroAllowed = bound === "globalActiveCeremonies" || bound === "accountActiveCeremonies";
  const minimum =
    bound === "authenticationStartGlobalRefillSeconds" ||
    bound === "authenticationStartAccountRefillSeconds";
  if (
    (!zeroAllowed && value === 0) ||
    (bound === "tokenBytes" ? value !== limit : minimum ? value < limit : value > limit)
  ) {
    throw new Error("Account-driven bound exceeded");
  }
}
