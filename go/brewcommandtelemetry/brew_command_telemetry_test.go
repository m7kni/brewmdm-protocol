package brewcommandtelemetry

import "testing"

const validJSON = `{"hashRevision":"brewmdm.brew-command-telemetry/v1","windowStartedAt":"2026-08-10T09:00:00Z","windowEndedAt":"2026-08-10T10:00:00Z","truncated":true,"counters":[{"subcommand":"install","argumentShape":"single-package","invocationCount":2,"lastRunAt":"2026-08-10T09:30:00Z"},{"subcommand":"other","argumentShape":"none","invocationCount":1,"lastRunAt":"2026-08-10T09:40:00Z"}]}`

func TestStrictTelemetryV1(t *testing.T) {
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
	} {
		if _, err := DecodeV1([]byte(raw)); err == nil {
			t.Fatalf("accepted structurally invalid JSON %s", raw)
		}
	}
}
