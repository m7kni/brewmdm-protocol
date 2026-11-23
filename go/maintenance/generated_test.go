package maintenance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "retention-maintenance-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]any
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	generated := map[string]any{
		"formatVersion":                        RetentionMaintenanceV1FormatVersion,
		"rawEvidenceRetentionDays":             RetentionMaintenanceV1RawEvidenceRetentionDays,
		"compactedHistoryDefaultRetentionDays": RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
		"retentionConfigurationMinimumDays":    RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		"retentionConfigurationMaximumDays":    RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		"maintenanceCadenceMinimumSeconds":     RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		"maintenanceCadenceMaximumSeconds":     RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds,
		"maintenanceBatchSizeMinimum":          RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
		"maintenanceBatchSizeMaximum":          RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		"retentionCompactionCadenceSeconds":    RetentionMaintenanceV1RetentionCompactionCadenceSeconds,
		"retentionCompactionBatchSize":         RetentionMaintenanceV1RetentionCompactionBatchSize,
		"retentionDeletionCadenceSeconds":      RetentionMaintenanceV1RetentionDeletionCadenceSeconds,
		"retentionDeletionBatchSize":           RetentionMaintenanceV1RetentionDeletionBatchSize,
		"invitationMaintenanceCadenceSeconds":  RetentionMaintenanceV1InvitationMaintenanceCadenceSeconds,
		"invitationMaintenanceBatchSize":       RetentionMaintenanceV1InvitationMaintenanceBatchSize,
		"quotaMaintenanceCadenceSeconds":       RetentionMaintenanceV1QuotaMaintenanceCadenceSeconds,
		"quotaMaintenanceBatchSize":            RetentionMaintenanceV1QuotaMaintenanceBatchSize,
		"transientMaintenanceCadenceSeconds":   RetentionMaintenanceV1TransientMaintenanceCadenceSeconds,
		"transientMaintenanceBatchSize":        RetentionMaintenanceV1TransientMaintenanceBatchSize,
		"transientStateRetentionSeconds":       RetentionMaintenanceV1TransientStateRetentionSeconds,
		"cursorLeaseSeconds":                   RetentionMaintenanceV1CursorLeaseSeconds,
	}
	want, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(generated)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("generated binding differs\n got: %s\nwant: %s", got, want)
	}
}
