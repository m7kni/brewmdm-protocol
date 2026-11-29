package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type homebrewMirrorArtefactAdmissionValidVectorV1 struct {
	OfferRequest         HomebrewMirrorArtefactOfferRequestV1 `json:"offerRequest"`
	OfferRequestBodyUTF8 string                               `json:"offerRequestBodyUTF8"`
	Admission            HomebrewMirrorArtefactAdmissionV1    `json:"admission"`
	AdmissionBodyUTF8    string                               `json:"admissionBodyUTF8"`
	BoundaryAdmission    HomebrewMirrorArtefactAdmissionV1    `json:"boundaryAdmission"`
}

type homebrewMirrorArtefactAdmissionInvalidVectorV1 struct {
	OfferRequestRequiredMembers []string `json:"offerRequestRequiredMembers"`
	AdmissionRequiredMembers    []string `json:"admissionRequiredMembers"`
	Cases                       []struct {
		ID       string                 `json:"id"`
		Record   string                 `json:"record"`
		Mutation map[string]interface{} `json:"mutation"`
	} `json:"cases"`
}

func readHomebrewMirrorArtefactVectorV1(t *testing.T, parts ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "vectors"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHomebrewMirrorArtefactAdmissionV1SharedValidVector(t *testing.T) {
	var vector homebrewMirrorArtefactAdmissionValidVectorV1
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "valid", "homebrew-mirror-artefact-admission-v1.json"), &vector); err != nil {
		t.Fatal(err)
	}
	request, err := DecodeHomebrewMirrorArtefactOfferRequestV1([]byte(vector.OfferRequestBodyUTF8))
	if err != nil || request != vector.OfferRequest {
		t.Fatalf("offer request = %#v, err %v", request, err)
	}
	admission, err := DecodeHomebrewMirrorArtefactAdmissionV1([]byte(vector.AdmissionBodyUTF8))
	if err != nil || admission != vector.Admission {
		t.Fatalf("admission = %#v, err %v", admission, err)
	}
	if !HomebrewMirrorArtefactAdmissionAnswersV1(request, admission) {
		t.Fatal("the vector admission does not answer the vector offer request")
	}
	other := request
	other.BottleTag = "x86_64_linux"
	if HomebrewMirrorArtefactAdmissionAnswersV1(other, admission) {
		t.Fatal("an admission for another bottle tag answered the request")
	}
	for _, value := range []HomebrewMirrorArtefactAdmissionV1{vector.Admission, vector.BoundaryAdmission} {
		encoded, err := EncodeHomebrewMirrorArtefactAdmissionV1(value)
		if err != nil {
			t.Fatalf("encode %#v: %v", value, err)
		}
		if uint64(len(encoded)) > HomebrewMirrorArtefactAdmissionV1IngressBytes {
			t.Fatalf("encoded admission is %d bytes", len(encoded))
		}
		if roundTrip, err := DecodeHomebrewMirrorArtefactAdmissionV1(encoded); err != nil || roundTrip != value {
			t.Fatalf("round trip = %#v, err %v", roundTrip, err)
		}
	}
	if encoded, err := EncodeHomebrewMirrorArtefactOfferRequestV1(request); err != nil || string(encoded) != vector.OfferRequestBodyUTF8 {
		t.Fatalf("offer request encoding = %s, err %v", encoded, err)
	}
}

func TestHomebrewMirrorArtefactAdmissionV1AppliesLimitsFile(t *testing.T) {
	var limits map[string]uint64
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "..", "schema", "homebrew-mirror-artefact-admission-limits.v1.json"), &limits); err != nil {
		t.Fatal(err)
	}
	generated := map[string]uint64{
		"formatVersion":                  HomebrewMirrorArtefactAdmissionV1FormatVersion,
		"protocolVersion":                HomebrewMirrorArtefactAdmissionV1ProtocolVersion,
		"ingressBytes":                   HomebrewMirrorArtefactAdmissionV1IngressBytes,
		"nestingDepth":                   HomebrewMirrorArtefactAdmissionV1NestingDepth,
		"offerRequestAggregateJsonNodes": HomebrewMirrorArtefactAdmissionV1OfferRequestAggregateJSONNodes,
		"admissionAggregateJsonNodes":    HomebrewMirrorArtefactAdmissionV1AdmissionAggregateJSONNodes,
		"maximumSafeInteger":             HomebrewMirrorArtefactAdmissionV1MaximumSafeInteger,
		"uuidUTF8Bytes":                  HomebrewMirrorArtefactAdmissionV1UUIDUTF8Bytes,
		"sha256Base64URLUTF8Bytes":       HomebrewMirrorArtefactAdmissionV1SHA256Base64URLUTF8Bytes,
		"formulaNameUTF8Bytes":           HomebrewMirrorArtefactAdmissionV1FormulaNameUTF8Bytes,
		"bottleTagUTF8Bytes":             HomebrewMirrorArtefactAdmissionV1BottleTagUTF8Bytes,
		"artefactSHA256HexUTF8Bytes":     HomebrewMirrorArtefactAdmissionV1ArtefactSHA256HexUTF8Bytes,
		"mirrorURLUTF8Bytes":             HomebrewMirrorArtefactAdmissionV1MirrorURLUTF8Bytes,
	}
	if len(limits) != len(generated) {
		t.Fatalf("limits file has %d keys, generated %d", len(limits), len(generated))
	}
	for key, value := range limits {
		if generated[key] != value {
			t.Fatalf("%s = %d in the limits file, %d generated", key, value, generated[key])
		}
	}
	// The ingress bound is applied by the decoder, not only declared.
	var vector homebrewMirrorArtefactAdmissionValidVectorV1
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "valid", "homebrew-mirror-artefact-admission-v1.json"), &vector); err != nil {
		t.Fatal(err)
	}
	padded := vector.AdmissionBodyUTF8 + strings.Repeat(" ", int(HomebrewMirrorArtefactAdmissionV1IngressBytes)-len(vector.AdmissionBodyUTF8))
	if _, err := DecodeHomebrewMirrorArtefactAdmissionV1([]byte(padded)); err != nil {
		t.Fatalf("an admission at the ingress bound was refused: %v", err)
	}
	if _, err := DecodeHomebrewMirrorArtefactAdmissionV1([]byte(padded + " ")); err == nil {
		t.Fatal("an admission over the ingress bound was accepted")
	}
}

func TestHomebrewMirrorArtefactAdmissionV1SharedInvalidVectors(t *testing.T) {
	var whole map[string]json.RawMessage
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "valid", "homebrew-mirror-artefact-admission-v1.json"), &whole); err != nil {
		t.Fatal(err)
	}
	valid := map[string]map[string]interface{}{}
	for _, record := range []string{"offerRequest", "admission"} {
		var value map[string]interface{}
		if err := json.Unmarshal(whole[record], &value); err != nil {
			t.Fatal(err)
		}
		valid[record] = value
	}
	var vector homebrewMirrorArtefactAdmissionInvalidVectorV1
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "invalid", "homebrew-mirror-artefact-admission-v1.json"), &vector); err != nil {
		t.Fatal(err)
	}
	decode := func(record string, raw []byte) error {
		if record == "offerRequest" {
			_, err := DecodeHomebrewMirrorArtefactOfferRequestV1(raw)
			return err
		}
		_, err := DecodeHomebrewMirrorArtefactAdmissionV1(raw)
		return err
	}
	clone := func(record string) map[string]interface{} {
		value := map[string]interface{}{}
		for key, member := range valid[record] {
			value[key] = member
		}
		return value
	}
	for record, members := range map[string][]string{"offerRequest": vector.OfferRequestRequiredMembers, "admission": vector.AdmissionRequiredMembers} {
		for _, member := range members {
			value := clone(record)
			delete(value, member)
			raw, _ := json.Marshal(value)
			if decode(record, raw) == nil {
				t.Fatalf("missing %s.%s was accepted", record, member)
			}
		}
	}
	if len(vector.Cases) != 36 {
		t.Fatalf("invalid cases = %d", len(vector.Cases))
	}
	for _, item := range vector.Cases {
		value := clone(item.Record)
		for key, member := range item.Mutation {
			value[key] = member
		}
		raw, _ := json.Marshal(value)
		if decode(item.Record, raw) == nil {
			t.Fatalf("%s was accepted", item.ID)
		}
	}
	for name, record := range map[string]string{
		"homebrew-mirror-artefact-admission-duplicate-key.raw":            "admission",
		"homebrew-mirror-artefact-admission-fractional-revision.raw":      "admission",
		"homebrew-mirror-artefact-admission-nested-member.raw":            "admission",
		"homebrew-mirror-artefact-offer-request-leading-zero-version.raw": "offerRequest",
	} {
		if decode(record, readHomebrewMirrorArtefactVectorV1(t, "invalid", name)) == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// The journal schema allows the mirror admission reasons for a
// prelaunch-failed record only; the decoder must refuse them after start.
func TestOperationJournalV1MirrorAdmissionReasonsArePrelaunchOnly(t *testing.T) {
	var corpus struct {
		Cases []struct {
			Type  string                 `json:"type"`
			Value map[string]interface{} `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readHomebrewMirrorArtefactVectorV1(t, "valid", "operation-canonical-v1.json"), &corpus); err != nil {
		t.Fatal(err)
	}
	journals := map[string]map[string]interface{}{}
	for _, item := range corpus.Cases {
		if disposition, ok := item.Value["terminalDisposition"].(string); ok {
			journals[disposition] = item.Value
		}
	}
	decode := func(disposition, reason string) error {
		value := map[string]interface{}{}
		for key, member := range journals[disposition] {
			value[key] = member
		}
		value["failureReason"] = reason
		raw, _ := json.Marshal(value)
		_, err := DecodeOperationJournalRecordV1(raw)
		return err
	}
	if decode("post-start-failed", "authoritative-state-unavailable") != nil {
		t.Fatal("the post-start-failed control journal was refused")
	}
	for _, reason := range []string{"mirror-admission-refused", "mirror-admission-unavailable"} {
		if err := decode("prelaunch-failed", reason); err != nil {
			t.Fatalf("prelaunch-failed %s refused: %v", reason, err)
		}
		if decode("post-start-failed", reason) == nil {
			t.Fatalf("post-start-failed %s accepted", reason)
		}
	}
}

func TestOperationFailureV1MirrorAdmissionReasonsArePrelaunchOnly(t *testing.T) {
	body := func(stage, reason string) []byte {
		return []byte(`{"schemaId":"urn:brewmdm:protocol:operation-failure-request:v1","protocolVersion":1,"operationId":"018f3f66-2bd9-7b70-8000-000000000501","deliveryAttemptId":"018f3f66-2bd9-7b70-8000-000000000502","offerDigest":"Yq7eWLp1SAU4zy7d0PF7dwRjNRSc99V_9-V8OoPvl6o","journalDigest":"E2Stb-2Wax_Bns6u3iRSNwatmKOUH0DAgE1pbFUEzrY","stage":"` + stage + `","failureReason":"` + reason + `","failedAt":1}`)
	}
	for _, reason := range []string{"mirror-admission-refused", "mirror-admission-unavailable"} {
		if _, err := DecodeOperationFailureRequestV1(body("prelaunch", reason)); err != nil {
			t.Fatalf("prelaunch %s refused: %v", reason, err)
		}
		if _, err := DecodeOperationFailureRequestV1(body("post-start", reason)); err == nil {
			t.Fatalf("post-start %s accepted", reason)
		}
	}
}
