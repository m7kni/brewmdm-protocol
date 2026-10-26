// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
package accesscontrol_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

type boundaryVectors struct {
	Ceilings []struct {
		ID       string `json:"id"`
		Key      string `json:"key"`
		Selector string `json:"selector"`
		Accepted bool   `json:"accepted"`
	} `json:"ceilings"`
	RefusedKeys []string `json:"refusedKeys"`
	Burst       []struct {
		ID       string `json:"id"`
		Selector string `json:"selector"`
		Outcome  string `json:"outcome"`
	} `json:"burst"`
}

func readJSON(t *testing.T, path string, target any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatal(err)
	}
}

func readSource(t *testing.T) map[string]int64 {
	t.Helper()
	var source map[string]int64
	readJSON(t, "../../schema/access-control-limits.v1.json", &source)
	return source
}

func selectValue(t *testing.T, selector string, limit int64) int64 {
	t.Helper()
	switch selector {
	case "limit", "threshold":
		return limit
	case "limit-1", "threshold-1":
		return limit - 1
	case "limit+1", "threshold+1":
		return limit + 1
	case "zero":
		return 0
	case "negative":
		return -1
	}
	t.Fatalf("unknown selector %q", selector)
	return 0
}

func TestGeneratedConstantsMatchSource(t *testing.T) {
	source := readSource(t)
	want := map[string]uint64{
		"formatVersion":                     accesscontrol.AccessControlV1FormatVersion,
		"customRoleNameMaximumCodePoints":   accesscontrol.AccessControlV1CustomRoleNameMaximumCodePoints,
		"liveCustomRolesMaximum":            accesscontrol.AccessControlV1LiveCustomRolesMaximum,
		"sensitiveRevealBurstThreshold":     accesscontrol.AccessControlV1SensitiveRevealBurstThreshold,
		"sensitiveRevealBurstWindowSeconds": accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds,
	}
	if len(source) != len(want) {
		t.Fatalf("source has %d keys; bindings cover %d", len(source), len(want))
	}
	for key, value := range want {
		got, ok := source[key]
		if !ok || uint64(got) != value {
			t.Fatalf("%s: source %d, generated %d", key, got, value)
		}
	}
}

func TestBoundaryVectors(t *testing.T) {
	source := readSource(t)
	var vectors boundaryVectors
	readJSON(t, "../../vectors/access-control-limits-boundaries.v1.json", &vectors)
	if len(vectors.Ceilings) == 0 || len(vectors.Burst) == 0 || len(vectors.RefusedKeys) == 0 {
		t.Fatal("empty vector set")
	}
	for _, tc := range vectors.Ceilings {
		limit, ok := source[tc.Key]
		if !ok {
			t.Fatalf("%s: unknown key %s", tc.ID, tc.Key)
		}
		value := selectValue(t, tc.Selector, limit)
		if err := accesscontrol.ValidateBoundV1(tc.Key, value); (err == nil) != tc.Accepted {
			t.Fatalf("%s: %s=%d error=%v; accepted=%v", tc.ID, tc.Key, value, err, tc.Accepted)
		}
	}
	for _, key := range vectors.RefusedKeys {
		if accesscontrol.ValidateBoundV1(key, 1) == nil {
			t.Fatalf("accepted non-ceiling key %s", key)
		}
	}
	threshold := source["sensitiveRevealBurstThreshold"]
	for _, tc := range vectors.Burst {
		count := selectValue(t, tc.Selector, threshold)
		reached, err := accesscontrol.SensitiveRevealBurstReachedV1(count)
		got := "quiet"
		if err != nil {
			got = "refused"
		} else if reached {
			got = "reached"
		}
		if got != tc.Outcome {
			t.Fatalf("%s: count %d gave %s; want %s", tc.ID, count, got, tc.Outcome)
		}
	}
}
