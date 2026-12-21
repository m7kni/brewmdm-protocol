package endpointlogstream

import "errors"

// LocalCommandOutcomeV1 is the bounded outcome reported by the endpoint, not an execution grant.
type LocalCommandOutcomeV1 struct {
	Kind        LocalCommandKindV1
	Disposition string
}

// ReadLocalCommandOutcomeV1 checks the local-command tuple on a strictly decoded record.
// It returns nil without error when the attribute is absent, leaving legacy validation to the
// caller. An error requires refusing the batch. The caller still verifies custody and digest.
func ReadLocalCommandOutcomeV1(record RecordV1) (*LocalCommandOutcomeV1, error) {
	for _, attribute := range record.Attributes {
		if attribute.Key == LocalCommandKeyV1 {
			if outcome, ok := localCommandOutcome(record); ok {
				return &outcome, nil
			}
			return nil, errors.New("invalid endpoint log local command outcome")
		}
	}
	return nil, nil
}

func localCommandOutcome(record RecordV1) (LocalCommandOutcomeV1, bool) {
	a := record.Attributes
	if record.SeverityNumber != 9 || record.SeverityText != "INFO" || (len(a) != 4 && len(a) != 5) ||
		!isAttribute(a[0], "brewmdm.component", "containment") ||
		!isAttribute(a[1], "brewmdm.event", "containment-terminal") ||
		a[len(a)-1].Key != LocalCommandKeyV1 || a[len(a)-2].Key != "brewmdm.disposition" {
		return LocalCommandOutcomeV1{}, false
	}
	kind := LocalCommandKindV1(a[len(a)-1].Value.StringValue)
	switch kind {
	case LocalCommandKindV1Update, LocalCommandKindV1UpgradeAll, LocalCommandKindV1Upgrade,
		LocalCommandKindV1Install, LocalCommandKindV1Uninstall:
	default:
		return LocalCommandOutcomeV1{}, false
	}
	disposition := a[len(a)-2].Value.StringValue
	outcome := LocalCommandOutcomeV1{Kind: kind, Disposition: disposition}
	if len(a) == 5 {
		return outcome, disposition == "denied" && isAttribute(a[2], "brewmdm.stage", "admission")
	}
	if disposition == "completed" {
		return outcome, kind == LocalCommandKindV1UpgradeAll
	}
	return outcome, isLocalCommandDispositionV1(disposition)
}

func isAttribute(attribute AttributeV1, key, value string) bool {
	return attribute.Key == key && attribute.Value.StringValue == value
}
