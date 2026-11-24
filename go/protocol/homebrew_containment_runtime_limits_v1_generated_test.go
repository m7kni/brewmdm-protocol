package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHomebrewContainmentRuntimeV1GeneratedLimitsMatchAuthoritativeSource(t *testing.T) {
	tests := []struct {
		name      string
		source    string
		generated map[string]any
	}{
		{
			name:   "homebrew containment runtime",
			source: "homebrew-containment-runtime-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                         HomebrewContainmentRuntimeV1FormatVersion,
				"scheduledReconciliationCadenceSeconds": HomebrewContainmentRuntimeV1ScheduledReconciliationCadenceSeconds,
			},
		},
		{
			name:   "companion app runtime",
			source: "companion-app-runtime-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                       CompanionAppRuntimeV1FormatVersion,
				"statusRefreshIntervalSeconds":        CompanionAppRuntimeV1StatusRefreshIntervalSeconds,
				"operationHistoryEntryCount":          CompanionAppRuntimeV1OperationHistoryEntryCount,
				"catalogueSnapshotCacheEntries":       CompanionAppRuntimeV1CatalogueSnapshotCacheEntries,
				"catalogueSnapshotCacheMaxAgeSeconds": CompanionAppRuntimeV1CatalogueSnapshotCacheMaxAgeSeconds,
				"installedVersionEntryCount":          CompanionAppRuntimeV1InstalledVersionEntryCount,
				"installedVersionStringBytes":         CompanionAppRuntimeV1InstalledVersionStringBytes,
				"statusTransitionEntryCount":          CompanionAppRuntimeV1StatusTransitionEntryCount,
				"statusTransitionTextBytes":           CompanionAppRuntimeV1StatusTransitionTextBytes,
			},
		},
		{
			name:   "device enrollment runtime",
			source: "device-enrollment-runtime-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                          DeviceEnrollmentRuntimeV1FormatVersion,
				"enrollmentReadinessDeadlineSeconds":     DeviceEnrollmentRuntimeV1EnrollmentReadinessDeadlineSeconds,
				"enrollmentReadinessPollIntervalSeconds": DeviceEnrollmentRuntimeV1EnrollmentReadinessPollIntervalSeconds,
			},
		},
		{
			name:   "outbox runtime",
			source: "outbox-runtime-limits.v1.json",
			generated: map[string]any{
				"formatVersion":       OutboxRuntimeV1FormatVersion,
				"leaseSeconds":        OutboxRuntimeV1LeaseSeconds,
				"pollIntervalSeconds": OutboxRuntimeV1PollIntervalSeconds,
			},
		},
		{
			name:   "daemon runtime",
			source: "daemon-runtime-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                      DaemonRuntimeV1FormatVersion,
				"inventoryChangeScanIntervalSeconds": DaemonRuntimeV1InventoryChangeScanIntervalSeconds,
				"policyRefreshMaximumAttempts":       DaemonRuntimeV1PolicyRefreshMaximumAttempts,
				"policyRefreshRetryBaseSeconds":      DaemonRuntimeV1PolicyRefreshRetryBaseSeconds,
				"policyRefreshRetryMaximumSeconds":   DaemonRuntimeV1PolicyRefreshRetryMaximumSeconds,
			},
		},
		{
			name:   "endpoint update apply",
			source: "endpoint-update-apply-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                   EndpointUpdateApplyLimitsV1FormatVersion,
				"applyIntervalSeconds":            EndpointUpdateApplyLimitsV1ApplyIntervalSeconds,
				"maximumApplyAttemptsPerManifest": EndpointUpdateApplyLimitsV1MaximumApplyAttemptsPerManifest,
			},
		},
		{
			name:   "destructive OS fact",
			source: "destructive-os-fact-limits.v1.json",
			generated: map[string]any{
				"formatVersion":            DestructiveOSFactLimitsV1FormatVersion,
				"osFactMaximumAgeSeconds":  DestructiveOSFactLimitsV1OsFactMaximumAgeSeconds,
				"osFactRefreshWaitSeconds": DestructiveOSFactLimitsV1OsFactRefreshWaitSeconds,
			},
		},
		{
			name:   "operation campaign",
			source: "operation-campaign-limits.v1.json",
			generated: map[string]any{
				"formatVersion":                        OperationCampaignV1FormatVersion,
				"maximumCampaignTargets":               OperationCampaignV1MaximumCampaignTargets,
				"maximumStages":                        OperationCampaignV1MaximumStages,
				"globalActiveTargetSlots":              OperationCampaignV1GlobalActiveTargetSlots,
				"stagedRatioBasisPointsDenominator":    OperationCampaignV1StagedRatioBasisPointsDenominator,
				"automaticHaltFailureRatioBasisPoints": OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "schema", test.source))
			if err != nil {
				t.Fatal(err)
			}
			var source map[string]any
			if err := json.Unmarshal(raw, &source); err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(source)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(test.generated)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("generated binding differs\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

func TestCompanionAppRuntimeV1StatusRefreshMatchesScheduledReconciliationCadence(t *testing.T) {
	if CompanionAppRuntimeV1StatusRefreshIntervalSeconds != HomebrewContainmentRuntimeV1ScheduledReconciliationCadenceSeconds {
		t.Fatalf(
			"companion status refresh interval = %d, want scheduled reconciliation cadence %d",
			CompanionAppRuntimeV1StatusRefreshIntervalSeconds,
			HomebrewContainmentRuntimeV1ScheduledReconciliationCadenceSeconds,
		)
	}
}
