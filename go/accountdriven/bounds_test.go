// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
package accountdriven_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

func TestLimitsSourceEnforced(t *testing.T) {
	raw, err := os.ReadFile("../../schema/account-driven-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]int64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	if uint64(source["formatVersion"]) != accountdriven.AccountDrivenV1FormatVersion {
		t.Fatal("format version differs")
	}
	for key, limit := range source {
		if key == "formatVersion" {
			continue
		}
		t.Run(key, func(t *testing.T) {
			check := func(value int64, wantValid bool) {
				t.Helper()
				err := accountdriven.ValidateBoundV1(key, value)
				if (err == nil) != wantValid {
					t.Fatalf("%s=%d: error=%v; valid=%v", key, value, err, wantValid)
				}
			}
			check(limit, true)
			check(-1, false)
			minimum := key == "authenticationStartGlobalRefillSeconds" || key == "authenticationStartAccountRefillSeconds"
			if minimum {
				check(limit-1, false)
				check(limit+1, true)
			} else {
				check(limit+1, false)
				if key == "tokenBytes" {
					check(limit-1, false)
				} else if limit > 1 {
					check(limit-1, true)
				}
			}
			check(0, key == "globalActiveCeremonies" || key == "accountActiveCeremonies")
		})
	}
	for _, key := range []string{"formatVersion", "unknown", "constructor"} {
		if accountdriven.ValidateBoundV1(key, 1) == nil {
			t.Fatalf("accepted unknown key %s", key)
		}
	}
}
