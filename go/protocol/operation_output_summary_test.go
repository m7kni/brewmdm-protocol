package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

const (
	outputSummaryOperationID       = "11111111-1111-4111-8111-111111111111"
	outputSummaryDeliveryAttemptID = "22222222-2222-4222-8222-222222222222"
)

func TestOperationOutputSummaryV1StrictCanonicalDecode(t *testing.T) {
	summary := OperationOutputSummaryV1{
		OperationBaseV1:  OperationBaseV1{SchemaID: OperationOutputSummaryV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		StdoutCategories: []string{"progress-download", "warning"},
		StderrCategories: []string{"failure-network"},
		Termination:      "exited-nonzero",
	}
	raw, err := canonicalOperationJSON(summary)
	if err != nil {
		t.Fatalf("canonical summary: %v", err)
	}
	if _, err := BuildOperationBytesV1(summary); err != nil {
		t.Fatalf("build summary frame: %v", err)
	}
	if decoded, err := DecodeOperationOutputSummaryV1(raw); err != nil || !reflect.DeepEqual(decoded, summary) {
		t.Fatalf("decode canonical summary: %#v, %v", decoded, err)
	}
	if _, err := DecodeOperationOutputSummaryV1([]byte(`{"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","protocolVersion":1,"stdoutCategories":["progress-download","warning"],"stderrCategories":["failure-network"],"termination":"exited-nonzero"}`)); err == nil {
		t.Fatal("accepted non-canonical summary bytes")
	}
	for _, invalid := range []OperationOutputSummaryV1{
		{OperationBaseV1: summary.OperationBaseV1, StdoutCategories: []string{"warning", "progress-download"}, StderrCategories: summary.StderrCategories, Termination: summary.Termination},
		{OperationBaseV1: summary.OperationBaseV1, StdoutCategories: []string{"warning", "warning"}, StderrCategories: summary.StderrCategories, Termination: summary.Termination},
		{OperationBaseV1: summary.OperationBaseV1, StdoutCategories: []string{"secret"}, StderrCategories: summary.StderrCategories, Termination: summary.Termination},
		{OperationBaseV1: summary.OperationBaseV1, StdoutCategories: summary.StdoutCategories, StderrCategories: summary.StderrCategories, Termination: "unknown"},
	} {
		raw, err := canonicalOperationJSON(invalid)
		if err != nil {
			t.Fatalf("canonical invalid summary: %v", err)
		}
		if _, err := DecodeOperationOutputSummaryV1(raw); err == nil {
			t.Fatal("accepted invalid summary")
		}
	}
}

func TestOperationJournalRecordV1RequiresCaptureStartedAndBindsOrdinal(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/operation-canonical-v1.json")
	if err != nil {
		t.Fatalf("read journal vector: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("decode journal vector: %v", err)
	}
	var journal OperationJournalRecordV1
	for _, item := range corpus.Cases {
		if item.Type == "journal" {
			if err := json.Unmarshal(item.Value, &journal); err != nil {
				t.Fatalf("decode journal: %v", err)
			}
			if journal.Phase == "start-accepted" {
				break
			}
		}
	}
	if journal.Phase != "start-accepted" {
		t.Fatal("missing start-accepted journal vector")
	}
	journal.OutputCaptureStarted = true
	journal.NextOutputOrdinal = 1
	if _, err := validateOperationV1(journal); err != nil {
		t.Fatalf("rejected started capture journal: %v", err)
	}
	journal.OutputCaptureStarted = false
	if _, err := validateOperationV1(journal); err == nil {
		t.Fatal("accepted capture ordinal before capture start")
	}
	journal.OutputCaptureStarted = true
	journal.StartReceiptDigest = nil
	if _, err := validateOperationV1(journal); err == nil {
		t.Fatal("accepted capture start without a start receipt")
	}
}

func TestVerifyOperationOutputManifestV1BindsCoordinatesAndSummary(t *testing.T) {
	summary := OperationOutputSummaryV1{
		OperationBaseV1:  OperationBaseV1{SchemaID: OperationOutputSummaryV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		StdoutCategories: []string{"progress-install"},
		StderrCategories: []string{},
		Termination:      "succeeded",
	}
	payload, err := canonicalOperationJSON(summary)
	if err != nil {
		t.Fatalf("canonical summary: %v", err)
	}
	payloadDigest := EncodeOperationDigestV1(sha256.Sum256(payload))
	chunk := OperationOutputChunkV1{
		OperationBaseV1:   OperationBaseV1{SchemaID: OperationOutputChunkV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationID:       outputSummaryOperationID,
		DeliveryAttemptID: outputSummaryDeliveryAttemptID,
		OfferDigest:       payloadDigest,
		Ordinal:           0,
		PayloadDigest:     payloadDigest,
		Payload:           base64.RawURLEncoding.EncodeToString(payload),
	}
	manifest := OperationOutputManifestV1{
		OperationBaseV1: OperationBaseV1{SchemaID: OperationOutputManifestV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		Disposition:     "captured",
		ChunkDigests:    []string{payloadDigest},
		AggregateDigest: payloadDigest,
		RedactedBytes:   uint64(len(payload)),
		Truncated:       false,
	}
	if !VerifyOperationOutputManifestV1(manifest, []OperationOutputChunkV1{chunk}, outputSummaryOperationID, outputSummaryDeliveryAttemptID, payloadDigest) {
		t.Fatal("rejected coordinate-complete captured summary")
	}
	if VerifyOperationOutputManifestV1(manifest, []OperationOutputChunkV1{chunk}, "33333333-3333-4333-8333-333333333333", outputSummaryDeliveryAttemptID, payloadDigest) {
		t.Fatal("accepted wrong operation coordinate")
	}
	invalidPayload := []byte(`{}`)
	invalidDigest := EncodeOperationDigestV1(sha256.Sum256(invalidPayload))
	chunk.Payload = base64.RawURLEncoding.EncodeToString(invalidPayload)
	chunk.PayloadDigest = invalidDigest
	manifest.ChunkDigests = []string{invalidDigest}
	manifest.AggregateDigest = invalidDigest
	manifest.RedactedBytes = uint64(len(invalidPayload))
	if VerifyOperationOutputManifestV1(manifest, []OperationOutputChunkV1{chunk}, outputSummaryOperationID, outputSummaryDeliveryAttemptID, payloadDigest) {
		t.Fatal("accepted non-summary chunk payload")
	}
	manifest.Disposition = "not-captured"
	manifest.ChunkDigests = nil
	manifest.AggregateDigest = EncodeOperationDigestV1(sha256.Sum256(nil))
	manifest.RedactedBytes = 0
	if !VerifyOperationOutputManifestV1(manifest, nil, outputSummaryOperationID, outputSummaryDeliveryAttemptID, payloadDigest) {
		t.Fatal("rejected not-captured manifest")
	}
}

func TestOperationOutputChunkV1RejectsRawOrNonCanonicalPayload(t *testing.T) {
	payload := []byte(`raw Homebrew output`)
	digest := EncodeOperationDigestV1(sha256.Sum256(payload))
	chunk := OperationOutputChunkV1{
		OperationBaseV1:   OperationBaseV1{SchemaID: OperationOutputChunkV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationID:       outputSummaryOperationID,
		DeliveryAttemptID: outputSummaryDeliveryAttemptID,
		OfferDigest:       digest,
		Ordinal:           0,
		PayloadDigest:     digest,
		Payload:           base64.RawURLEncoding.EncodeToString(payload),
	}
	if _, err := validateOperationV1(chunk); err == nil {
		t.Fatal("accepted raw output chunk")
	}
	chunk.Ordinal = 1
	summary := OperationOutputSummaryV1{
		OperationBaseV1:  OperationBaseV1{SchemaID: OperationOutputSummaryV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		StdoutCategories: []string{},
		StderrCategories: []string{},
		Termination:      "succeeded",
	}
	summaryPayload, err := canonicalOperationJSON(summary)
	if err != nil {
		t.Fatalf("canonical summary: %v", err)
	}
	chunk.Payload = base64.RawURLEncoding.EncodeToString(summaryPayload)
	chunk.PayloadDigest = EncodeOperationDigestV1(sha256.Sum256(summaryPayload))
	if _, err := validateOperationV1(chunk); err == nil {
		t.Fatal("accepted non-zero output summary ordinal")
	}
}

func TestOperationOutputChunkReceiptV1RequiresSummaryOrdinal(t *testing.T) {
	digest := EncodeOperationDigestV1(sha256.Sum256(nil))
	receipt := OperationOutputChunkReceiptV1{
		OperationBaseV1:   OperationBaseV1{SchemaID: OperationOutputChunkReceiptV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationID:       outputSummaryOperationID,
		DeliveryAttemptID: outputSummaryDeliveryAttemptID,
		OfferDigest:       digest,
		Ordinal:           1,
		PayloadDigest:     digest,
		AcceptedAt:        1,
	}
	if _, err := validateOperationV1(receipt); err == nil {
		t.Fatal("accepted non-zero output summary receipt ordinal")
	}
	receipt.Ordinal = 0
	if _, err := validateOperationV1(receipt); err != nil {
		t.Fatalf("rejected zero output summary receipt ordinal: %v", err)
	}
}

func TestOutputSummaryAcceptsTheMissingBottleCategory(t *testing.T) {
	raw := []byte(`{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":["failure-missing-bottle"],"stdoutCategories":[],"termination":"exited-nonzero"}`)
	if _, err := DecodeOperationOutputSummaryV1(raw); err != nil {
		t.Fatal(err)
	}
}
