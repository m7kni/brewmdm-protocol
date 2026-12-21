package endpointlogstream_test

import (
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

func TestReadLocalCommandOutcomeV1(t *testing.T) {
	for _, tc := range []struct {
		name, event, stage, disposition, command string
		invalid                                  bool
	}{
		{name: "local update", event: "containment-terminal", disposition: "executed-contained", command: "update"},
		{name: "empty upgrade", event: "containment-terminal", disposition: "completed", command: "upgrade-all"},
		{name: "fleet denial", event: "containment-terminal", stage: "admission", disposition: "denied", command: "install"},
		{name: "scheduled terminal", event: "containment-terminal", disposition: "executed-contained"},
		{name: "wrong event", event: "containment-started", disposition: "executed-contained", command: "update", invalid: true},
		{name: "unknown kind", event: "containment-terminal", disposition: "executed-contained", command: "other", invalid: true},
		{name: "missing admission stage", event: "containment-terminal", disposition: "denied", command: "install", invalid: true},
		{name: "unknown disposition", event: "containment-terminal", disposition: "available", command: "update", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attribute := func(key, value string) endpointlogstream.AttributeV1 {
				return endpointlogstream.AttributeV1{Key: "brewmdm." + key, Value: endpointlogstream.AttributeValueV1{StringValue: value}}
			}
			attributes := []endpointlogstream.AttributeV1{
				attribute("component", "containment"), attribute("event", tc.event),
			}
			if tc.stage != "" {
				attributes = append(attributes, attribute("stage", tc.stage))
			}
			attributes = append(attributes, attribute("disposition", tc.disposition))
			if tc.command != "" {
				attributes = append(attributes, attribute("local-command", tc.command))
			}
			outcome, err := endpointlogstream.ReadLocalCommandOutcomeV1(endpointlogstream.RecordV1{
				TimeUnixNano: "1786704001123456789", SeverityNumber: 9, SeverityText: "INFO", Attributes: attributes,
			})
			if (err != nil) != tc.invalid {
				t.Fatalf("invalid = %v, want %v (error: %v)", err != nil, tc.invalid, err)
			}
			if tc.invalid || tc.command == "" {
				if outcome != nil {
					t.Fatalf("returned an outcome without a valid command: %+v", outcome)
				}
				return
			}
			if outcome == nil || string(outcome.Kind) != tc.command || outcome.Disposition != tc.disposition {
				t.Fatalf("outcome = %+v, want %s/%s", outcome, tc.command, tc.disposition)
			}
		})
	}
}
