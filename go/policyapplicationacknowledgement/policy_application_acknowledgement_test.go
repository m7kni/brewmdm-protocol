package policyapplicationacknowledgement

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEffectiveRevisionRejectsNull(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "policy-application-acknowledgement-failed-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	invalid := strings.Replace(string(raw), `"effectiveRevision": 0`, `"effectiveRevision": null`, 1)
	if _, err := DecodeV1([]byte(invalid)); err == nil {
		t.Fatal("accepted null effectiveRevision")
	}
}

func TestEscapedOutcomePreservesReason(t *testing.T) {
	for _, outcome := range []string{"failed", "refused"} {
		t.Run(outcome, func(t *testing.T) {
			name := "policy-application-acknowledgement-" + outcome + "-v1.json"
			raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", name))
			if err != nil {
				t.Fatal(err)
			}
			want, err := DecodeV1(raw)
			if err != nil || want.Reason == nil {
				t.Fatalf("expected a reason in %s: %v", name, err)
			}
			escaped := strings.Replace(outcome, "f", `\u0066`, 1)
			input := strings.Replace(string(raw), `"`+outcome+`"`, `"`+escaped+`"`, 1)
			if input == string(raw) {
				t.Fatal("outcome was not escaped")
			}
			got, err := DecodeV1([]byte(input))
			if err != nil || got.Outcome != want.Outcome || got.Reason == nil || *got.Reason != *want.Reason {
				t.Fatalf("escaped %s: got %#v, %v", outcome, got, err)
			}
		})
	}
}

func TestStrictAcknowledgementV1(t *testing.T) {
	for _, name := range []string{"policy-application-acknowledgement-v1.json", "policy-application-acknowledgement-refused-v1.json", "policy-application-acknowledgement-failed-v1.json"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = DecodeV1(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	manifestRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "policy-application-acknowledgement-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, test := range manifest.Cases {
		if _, err := DecodeV1(test.Value); err == nil {
			t.Fatalf("accepted invalid vector %s", test.Name)
		}
	}
	for _, name := range []string{"policy-application-acknowledgement-fractional-integer.raw", "policy-application-acknowledgement-exponent-integer.raw"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = DecodeV1(raw); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	for _, raw := range []string{`{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70","effectiveRevision":1,"outcome":"applied","reason":"no","occurredAt":"2026-08-12T10:15:30Z"}`, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70","effectiveRevision":1,"outcome":"refused","occurredAt":"2026-08-12T10:15:30Z"}`, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70","effectiveRevision":1,"outcome":"applied","outcome":"failed","occurredAt":"2026-08-12T10:15:30Z"}`, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70","effectiveRevision":1,"outcome":"applied","occurredAt":"2026-08-12T10:15:30,123Z"}`} {
		if _, err := DecodeV1([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	reason := string(make([]byte, PolicyApplicationAcknowledgementV1ReasonUTF8Bytes+1))
	if valid(AcknowledgementV1{SchemaID: SchemaIDV1, ProtocolVersion: 1, AcknowledgementID: "6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70", EffectiveRevision: 1, Outcome: OutcomeV1Failed, Reason: &reason, OccurredAt: "2026-08-12T10:15:30Z"}) {
		t.Fatal("accepted overlimit reason")
	}
}
