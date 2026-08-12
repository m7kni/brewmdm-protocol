package policyapplicationacknowledgement

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid policy application acknowledgement")
var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$`)

func valid(v AcknowledgementV1) bool {
	if v.SchemaID != SchemaIDV1 || v.ProtocolVersion != PolicyApplicationAcknowledgementV1ProtocolVersion || !uuid.MatchString(v.AcknowledgementID) || v.EffectiveRevision > PolicyApplicationAcknowledgementV1MaximumSafeInteger || (v.Outcome != OutcomeV1Applied && v.Outcome != OutcomeV1Refused && v.Outcome != OutcomeV1Failed) {
		return false
	}
	parts := timestamp.FindStringSubmatch(v.OccurredAt)
	if parts == nil {
		return false
	}
	if parts[1] != "" {
		offsetHour, hourError := strconv.Atoi(parts[1])
		offsetMinute, minuteError := strconv.Atoi(parts[2])
		if hourError != nil || minuteError != nil || offsetHour > 23 || offsetMinute > 59 {
			return false
		}
	}
	if _, err := time.Parse(time.RFC3339, v.OccurredAt); err != nil {
		return false
	}
	if v.Outcome == OutcomeV1Applied {
		return v.Reason == nil
	}
	return v.Reason != nil && len(*v.Reason) > 0 && uint64(len(*v.Reason)) <= PolicyApplicationAcknowledgementV1ReasonUTF8Bytes
}
func DecodeV1(raw []byte) (AcknowledgementV1, error) {
	if uint64(len(raw)) > PolicyApplicationAcknowledgementV1OuterIngressBytes || !utf8.Valid(raw) || !validJSON(raw) {
		return AcknowledgementV1{}, ErrInvalidProtocol
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return AcknowledgementV1{}, ErrInvalidProtocol
	}
	expected := []string{"schemaId", "protocolVersion", "acknowledgementId", "effectiveRevision", "outcome", "occurredAt"}
	if string(fields["outcome"]) == `"refused"` || string(fields["outcome"]) == `"failed"` {
		expected = append(expected, "reason")
	}
	if len(fields) != len(expected) {
		return AcknowledgementV1{}, ErrInvalidProtocol
	}
	for _, key := range expected {
		if _, ok := fields[key]; !ok {
			return AcknowledgementV1{}, ErrInvalidProtocol
		}
	}
	var value AcknowledgementV1
	if json.Unmarshal(raw, &value) != nil || !valid(value) {
		return AcknowledgementV1{}, ErrInvalidProtocol
	}
	return value, nil
}
func validJSON(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if walk(decoder, 0, &nodes) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}
func walk(decoder *json.Decoder, parent uint64, nodes *uint64) error {
	depth := parent + 1
	if depth > PolicyApplicationAcknowledgementV1NestingDepth {
		return ErrInvalidProtocol
	}
	*nodes++
	if *nodes > PolicyApplicationAcknowledgementV1AggregateJsonNodes {
		return ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delimiter == '{' {
		seen := map[string]struct{}{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			text, ok := key.(string)
			if !ok {
				return ErrInvalidProtocol
			}
			if _, duplicate := seen[text]; duplicate {
				return ErrInvalidProtocol
			}
			seen[text] = struct{}{}
			if walk(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
			}
		}
	} else if delimiter == '[' {
		for decoder.More() {
			if walk(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
			}
		}
	}
	_, err = decoder.Token()
	return err
}
