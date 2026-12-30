package brewcommandtelemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const validJSON = `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":true,"counters":[{"subcommand":"install","argumentShape":"single-package","invocationCount":2,"lastRunAt":"2026-08-10T09:30:00Z"},{"subcommand":"other","argumentShape":"none","invocationCount":1,"lastRunAt":"2026-08-10T09:40:00Z"}]}`

func TestStrictTelemetryV1(t *testing.T) {
	for _, name := range []string{
		"brew-command-telemetry-v1.json",
		"brew-command-telemetry-truncated-v1.json",
		"brew-command-telemetry-maximum-count-v1.json",
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeV1(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := DecodeV1([]byte(validJSON)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T10:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[]}`, `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","counters":[]}`, `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[{"subcommand":"private","argumentShape":"none","invocationCount":1,"lastRunAt":"2026-08-10T09:30:00Z"}]}`, `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[{"subcommand":"install","argumentShape":"none","invocationCount":0,"lastRunAt":"2026-08-10T09:30:00Z"}]}`} {
		if _, err := DecodeV1([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"truncated":true,"counters":[]}`,
		`{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[[[[]]]]}`,
		`{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":false,"counters":[{"subcommand":"install","argumentShape":"none","invocationCount":1,"lastRunAt":"2026-08-10T09:30:00Z","observedText":"secret"}]}`,
	} {
		if _, err := DecodeV1([]byte(raw)); err == nil {
			t.Fatalf("accepted structurally invalid JSON %s", raw)
		}
	}
	tooMany := TelemetryV1{
		HashRevision:    HashRevisionV1,
		WindowStartedAt: "2026-08-10T09:00:00Z",
		WindowEndedAt:   "2026-08-10T10:00:00Z",
		Truncated:       true,
		Counters:        make([]CounterV1, BrewCommandTelemetryV1MaximumCounterRecords+1),
	}
	for index := range tooMany.Counters {
		tooMany.Counters[index] = CounterV1{
			Subcommand:      BrewSubcommandV1Install,
			ArgumentShape:   BrewArgumentShapeV1None,
			InvocationCount: 1,
			LastRunAt:       "2026-08-10T09:30:00Z",
		}
	}
	if _, err := EncodeV1(tooMany); err == nil {
		t.Fatal("encoded more than maximumCounterRecords counters")
	}
	rawTooMany, err := json.Marshal(tooMany)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeV1(rawTooMany); err == nil {
		t.Fatal("decoded more than maximumCounterRecords counters")
	}
}

func TestSharedInvalidTelemetryVectorsV1(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "brew-command-telemetry-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) != 11 {
		t.Fatalf("invalid telemetry vector count = %d, want 11", len(manifest.Cases))
	}
	for _, item := range manifest.Cases {
		if len(item.Value) == 0 {
			t.Fatalf("%s: empty value", item.Name)
		}
		if _, err := DecodeV1(item.Value); err == nil {
			t.Fatalf("accepted invalid vector %s", item.Name)
		}
	}
}
