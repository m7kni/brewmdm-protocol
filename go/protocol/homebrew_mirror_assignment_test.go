package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type homebrewMirrorAssignmentLifecycleVectorV1 struct {
	AssignmentBodyUTF8         string                            `json:"assignmentBodyUTF8"`
	AssignmentDigest           string                            `json:"assignmentDigest"`
	Assignment                 HomebrewMirrorAssignmentV1        `json:"assignment"`
	Receipt                    HomebrewMirrorAssignmentReceiptV1 `json:"receipt"`
	SelectedReport             HomebrewMirrorEffectiveReportV1   `json:"selectedReport"`
	ClearedReport              HomebrewMirrorEffectiveReportV1   `json:"clearedReport"`
	RollbackAssignmentBodyUTF8 string                            `json:"rollbackAssignmentBodyUTF8"`
	RollbackAssignment         HomebrewMirrorAssignmentV1        `json:"rollbackAssignment"`
	RollbackAssignmentDigest   string                            `json:"rollbackAssignmentDigest"`
	LegalEventOrders           [][]string                        `json:"legalEventOrders"`
}

type homebrewMirrorAssignmentInvalidVectorV1 struct {
	AssignmentRequiredMembers []string                                `json:"assignmentRequiredMembers"`
	ReceiptRequiredMembers    []string                                `json:"receiptRequiredMembers"`
	ReportRequiredMembers     []string                                `json:"reportRequiredMembers"`
	Cases                     []homebrewMirrorAssignmentInvalidCaseV1 `json:"cases"`
}

type homebrewMirrorAssignmentInvalidCaseV1 struct {
	ID       string                 `json:"id"`
	Record   string                 `json:"record"`
	Mutation map[string]interface{} `json:"mutation"`
}

func TestHomebrewMirrorAssignmentLifecycleV1SharedValidVector(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)

	assignmentRaw := []byte(vector.AssignmentBodyUTF8)
	assignment, err := DecodeHomebrewMirrorAssignmentV1(assignmentRaw)
	if err != nil {
		t.Fatal(err)
	}
	if assignment != vector.Assignment {
		t.Fatalf("assignment = %#v, want %#v", assignment, vector.Assignment)
	}
	encodedAssignment, err := EncodeHomebrewMirrorAssignmentV1(assignment)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodedAssignment, assignmentRaw) {
		t.Fatalf("assignment encoding changed exact vector body: %s", encodedAssignment)
	}
	if roundTrip, err := DecodeHomebrewMirrorAssignmentV1(encodedAssignment); err != nil || roundTrip != assignment {
		t.Fatalf("assignment round trip = %#v, err %v, want %#v", roundTrip, err, assignment)
	}
	if got := HashHomebrewMirrorAssignmentBodyV1(assignmentRaw); got != vector.AssignmentDigest {
		t.Fatalf("assignment digest = %q, want %q", got, vector.AssignmentDigest)
	}
	if !VerifyHomebrewMirrorAssignmentDigestV1(assignmentRaw, vector.AssignmentDigest) {
		t.Fatal("assignment digest did not verify")
	}
	if digest, err := ComputeHomebrewMirrorAssignmentDigestV1(assignmentRaw); err != nil || digest != vector.AssignmentDigest {
		t.Fatalf("computed assignment digest = %q, err %v, want %q", digest, err, vector.AssignmentDigest)
	}

	if roundTrip := roundTripHomebrewMirrorAssignmentReceiptV1(t, vector.Receipt); roundTrip != vector.Receipt {
		t.Fatalf("receipt round trip = %#v, want %#v", roundTrip, vector.Receipt)
	}
	if roundTrip := roundTripHomebrewMirrorEffectiveReportV1(t, vector.SelectedReport); roundTrip != vector.SelectedReport {
		t.Fatalf("selected report round trip = %#v, want %#v", roundTrip, vector.SelectedReport)
	}
	if roundTrip := roundTripHomebrewMirrorEffectiveReportV1(t, vector.ClearedReport); roundTrip != vector.ClearedReport {
		t.Fatalf("cleared report round trip = %#v, want %#v", roundTrip, vector.ClearedReport)
	}

	if !MatchesHomebrewMirrorAssignmentIdentityV1(assignment, vector.AssignmentDigest, vector.Receipt, vector.Receipt.DeviceID) {
		t.Fatal("receipt identity did not match assignment")
	}
	if !MatchesHomebrewMirrorAssignmentIdentityV1(assignment, vector.AssignmentDigest, vector.SelectedReport, vector.SelectedReport.DeviceID) {
		t.Fatal("selected report identity did not match assignment")
	}
	if !MatchesHomebrewMirrorAssignmentIdentityV1(assignment, vector.AssignmentDigest, vector.ClearedReport, vector.ClearedReport.DeviceID) {
		t.Fatal("cleared report identity did not match assignment")
	}
	if !MatchesHomebrewMirrorAssignmentIdentityV1(assignment, vector.AssignmentDigest, vector.Receipt, vector.Receipt.DeviceID) ||
		!MatchesHomebrewMirrorAssignmentIdentityV1(assignment, vector.AssignmentDigest, vector.SelectedReport, vector.SelectedReport.DeviceID) {
		t.Fatal("public matcher did not match the complete evidence identity")
	}
	if vector.SelectedReport.EffectiveState != HomebrewMirrorEffectiveStateSelectedV1 || vector.ClearedReport.EffectiveState != HomebrewMirrorEffectiveStateClearedV1 {
		t.Fatal("shared vector did not preserve the closed selected/cleared states")
	}
	if vector.RollbackAssignment == vector.Assignment || vector.RollbackAssignment.AssignmentRevision != vector.Assignment.AssignmentRevision+1 {
		t.Fatal("rollback assignment did not carry a distinct higher identity")
	}
	if vector.RollbackAssignment.MaterialisationPlanID != vector.Assignment.MaterialisationPlanID || vector.RollbackAssignment.Configuration != vector.Assignment.Configuration {
		t.Fatal("rollback assignment did not preserve the shared plan/configuration identity")
	}
	if got := HashHomebrewMirrorAssignmentBodyV1([]byte(vector.RollbackAssignmentBodyUTF8)); got != vector.RollbackAssignmentDigest {
		t.Fatalf("rollback assignment digest = %q, want %q", got, vector.RollbackAssignmentDigest)
	}

	if len(vector.LegalEventOrders) != 6 {
		t.Fatalf("legal event order count = %d, want 6", len(vector.LegalEventOrders))
	}
	for _, order := range vector.LegalEventOrders {
		if len(order) != 3 || !sameHomebrewMirrorAssignmentEventOrderV1(order) {
			t.Fatalf("illegal event order in shared vector: %#v", order)
		}
	}
}

func TestHomebrewMirrorAssignmentLifecycleV1SharedInvalidVector(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)
	invalid := readHomebrewMirrorAssignmentInvalidVectorV1(t)

	for _, member := range invalid.AssignmentRequiredMembers {
		candidate := homebrewMirrorJSONMapV1(t, vector.Assignment)
		delete(candidate, member)
		if _, err := DecodeHomebrewMirrorAssignmentV1(homebrewMirrorJSONBytesV1(t, candidate)); err == nil {
			t.Fatalf("accepted assignment missing %q", member)
		}
	}
	for _, member := range invalid.ReceiptRequiredMembers {
		candidate := homebrewMirrorJSONMapV1(t, vector.Receipt)
		delete(candidate, member)
		if _, err := DecodeHomebrewMirrorAssignmentReceiptV1(homebrewMirrorJSONBytesV1(t, candidate)); err == nil {
			t.Fatalf("accepted receipt missing %q", member)
		}
	}
	for _, member := range invalid.ReportRequiredMembers {
		candidate := homebrewMirrorJSONMapV1(t, vector.SelectedReport)
		delete(candidate, member)
		if _, err := DecodeHomebrewMirrorEffectiveReportV1(homebrewMirrorJSONBytesV1(t, candidate)); err == nil {
			t.Fatalf("accepted report missing %q", member)
		}
	}

	for _, item := range invalid.Cases {
		t.Run(item.ID, func(t *testing.T) {
			var candidate map[string]interface{}
			switch item.Record {
			case "assignment":
				candidate = homebrewMirrorJSONMapV1(t, vector.Assignment)
			case "receipt":
				candidate = homebrewMirrorJSONMapV1(t, vector.Receipt)
			case "report":
				candidate = homebrewMirrorJSONMapV1(t, vector.SelectedReport)
			default:
				t.Fatalf("unknown invalid record %q", item.Record)
			}
			for key, value := range item.Mutation {
				setHomebrewMirrorJSONMutationV1(t, candidate, key, value)
			}
			raw := homebrewMirrorJSONBytesV1(t, candidate)
			if item.Record == "receipt" && strings.HasSuffix(item.ID, "-mismatch") {
				receipt, err := DecodeHomebrewMirrorAssignmentReceiptV1(raw)
				if err != nil {
					t.Fatal(err)
				}
				if MatchesHomebrewMirrorAssignmentIdentityV1(vector.Assignment, vector.AssignmentDigest, receipt, vector.Receipt.DeviceID) {
					t.Fatal("accepted mismatched receipt identity")
				}
				return
			}
			if item.Record == "report" && strings.HasSuffix(item.ID, "-mismatch") {
				report, err := DecodeHomebrewMirrorEffectiveReportV1(raw)
				if err != nil {
					t.Fatal(err)
				}
				if MatchesHomebrewMirrorAssignmentIdentityV1(vector.Assignment, vector.AssignmentDigest, report, vector.SelectedReport.DeviceID) {
					t.Fatal("accepted mismatched report identity")
				}
				return
			}
			switch item.Record {
			case "assignment":
				if _, err := DecodeHomebrewMirrorAssignmentV1(raw); err == nil {
					t.Fatal("accepted invalid assignment")
				}
			case "receipt":
				if _, err := DecodeHomebrewMirrorAssignmentReceiptV1(raw); err == nil {
					t.Fatal("accepted invalid receipt")
				}
			case "report":
				if _, err := DecodeHomebrewMirrorEffectiveReportV1(raw); err == nil {
					t.Fatal("accepted invalid report")
				}
			}
		})
	}
}

func TestHomebrewMirrorAssignmentPublicMatchersRejectCrossDeviceEvidence(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)
	receipt := vector.Receipt
	receipt.DeviceID = "11112233-4455-6778-899a-bbccddeeff00"
	report := vector.SelectedReport
	report.DeviceID = receipt.DeviceID

	if MatchesHomebrewMirrorAssignmentIdentityV1(vector.Assignment, vector.AssignmentDigest, receipt, vector.Receipt.DeviceID) {
		t.Fatal("public matcher accepted a cross-device receipt")
	}
	if MatchesHomebrewMirrorAssignmentIdentityV1(vector.Assignment, vector.AssignmentDigest, report, vector.SelectedReport.DeviceID) {
		t.Fatal("public matcher accepted a cross-device report")
	}
}

func TestHomebrewMirrorAssignmentPartialIdentityHelpersAreNotExported(t *testing.T) {
	source, err := os.ReadFile("homebrew_mirror_assignment.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range []string{
		"type HomebrewMirrorAssignmentIdentityV1",
		"func HomebrewMirrorAssignmentIdentityFromAssignmentV1",
		"func HomebrewMirrorAssignmentIdentityFromReceiptV1",
		"func HomebrewMirrorAssignmentIdentityFromEffectiveReportV1",
		"func SameHomebrewMirrorAssignmentIdentityV1",
	} {
		if bytes.Contains(source, []byte(declaration)) {
			t.Fatalf("partial identity helper remains public: %s", declaration)
		}
	}
}

func TestHomebrewMirrorAssignmentLifecycleV1RejectsNonGrammarTimestamps(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)
	for name, timestamp := range map[string]string{
		"comma-fraction": "2026-08-18T06:30:00,1Z",
		"offset-hour":    "2026-08-18T06:30:00+24:00",
		"lowercase-t":    "2026-08-18t06:30:00Z",
	} {
		t.Run(name, func(t *testing.T) {
			candidate := homebrewMirrorJSONMapV1(t, vector.Receipt)
			candidate["retainedAt"] = timestamp
			if _, err := DecodeHomebrewMirrorAssignmentReceiptV1(homebrewMirrorJSONBytesV1(t, candidate)); err == nil {
				t.Fatal("accepted timestamp outside the established RFC3339 grammar")
			}
		})
	}
}

func TestHomebrewMirrorAssignmentLifecycleV1RejectsRawStrictVectors(t *testing.T) {
	for _, name := range []string{
		"homebrew-mirror-assignment-duplicate-key.raw",
		"homebrew-mirror-assignment-nested-duplicate-key.raw",
		"homebrew-mirror-assignment-fractional-revision.raw",
		"homebrew-mirror-assignment-exponent-revision.raw",
		"homebrew-mirror-assignment-signed-revision.raw",
	} {
		raw := readHomebrewMirrorAssignmentFileV1(t, filepath.Join("..", "..", "vectors", "invalid", name))
		if _, err := DecodeHomebrewMirrorAssignmentV1(raw); err == nil {
			t.Fatalf("accepted invalid raw vector %s", name)
		}
	}
}

func TestHomebrewMirrorAssignmentLifecycleV1AppliesGeneratedLimits(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)
	assignmentRaw := []byte(vector.AssignmentBodyUTF8)
	assignmentAtLimit := append(append([]byte(nil), assignmentRaw...), bytes.Repeat([]byte{' '}, int(HomebrewMirrorAssignmentV1AssignmentIngressBytes)-len(assignmentRaw))...)
	if _, err := DecodeHomebrewMirrorAssignmentV1(assignmentAtLimit); err != nil {
		t.Fatalf("rejected assignment at raw ingress limit: %v", err)
	}
	assignmentOversize := append(append([]byte(nil), assignmentAtLimit...), ' ')
	if _, err := DecodeHomebrewMirrorAssignmentV1(assignmentOversize); err == nil {
		t.Fatal("accepted assignment over raw ingress limit")
	}
	if VerifyHomebrewMirrorAssignmentDigestV1(
		assignmentOversize,
		HashHomebrewMirrorAssignmentBodyV1(assignmentOversize),
	) {
		t.Fatal("verified exact digest for assignment over raw ingress limit")
	}

	reportRaw := mustEncodeHomebrewMirrorEffectiveReportV1(t, vector.SelectedReport)
	reportAtLimit := append(append([]byte(nil), reportRaw...), bytes.Repeat([]byte{' '}, int(HomebrewMirrorAssignmentV1ReportIngressBytes)-len(reportRaw))...)
	if _, err := DecodeHomebrewMirrorEffectiveReportV1(reportAtLimit); err != nil {
		t.Fatalf("rejected report at raw ingress limit: %v", err)
	}
	reportOversize := append(append([]byte(nil), reportAtLimit...), ' ')
	if _, err := DecodeHomebrewMirrorEffectiveReportV1(reportOversize); err == nil {
		t.Fatal("accepted report over raw ingress limit")
	}

	deep := []byte(`null`)
	for index := uint64(0); index <= HomebrewMirrorAssignmentV1NestingDepth; index++ {
		deep = append([]byte{'['}, append(deep, ']')...)
	}
	if validOperationJSONStructureV1(deep, HomebrewMirrorAssignmentV1NestingDepth, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes) {
		t.Fatal("preflight accepted JSON over nesting limit")
	}
	if !validOperationJSONStructureV1(deep, HomebrewMirrorAssignmentV1NestingDepth+1, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes) {
		t.Fatal("nesting fixture is invalid when the named limit is raised")
	}

	nodes := []byte("[" + strings.Repeat("null,", int(HomebrewMirrorAssignmentV1ReportAggregateJSONNodes)-1) + "null]")
	if validOperationJSONStructureV1(nodes, HomebrewMirrorAssignmentV1NestingDepth, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes) {
		t.Fatal("preflight accepted JSON over aggregate node limit")
	}
	if !validOperationJSONStructureV1(nodes, HomebrewMirrorAssignmentV1NestingDepth, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes+1) {
		t.Fatal("aggregate-node fixture is invalid when the named limit is raised")
	}
}

func TestHomebrewMirrorAssignmentLifecycleV1HashDoesNotReserialize(t *testing.T) {
	vector := readHomebrewMirrorAssignmentLifecycleVectorV1(t)
	formatted := append([]byte(" \n"), []byte(vector.AssignmentBodyUTF8)...)
	formatted = append(formatted, []byte("\n \t")...)
	digest := sha256.Sum256(formatted)
	want := base64.RawURLEncoding.EncodeToString(digest[:])
	if got := HashHomebrewMirrorAssignmentBodyV1(formatted); got != want {
		t.Fatalf("formatted body hash = %q, want raw hash %q", got, want)
	}
	if got := HashHomebrewMirrorAssignmentBodyV1(formatted); got == vector.AssignmentDigest {
		t.Fatal("hash helper appears to have reserialized the body")
	}
}

func roundTripHomebrewMirrorAssignmentReceiptV1(t *testing.T, value HomebrewMirrorAssignmentReceiptV1) HomebrewMirrorAssignmentReceiptV1 {
	t.Helper()
	raw, err := EncodeHomebrewMirrorAssignmentReceiptV1(value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHomebrewMirrorAssignmentReceiptV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func roundTripHomebrewMirrorEffectiveReportV1(t *testing.T, value HomebrewMirrorEffectiveReportV1) HomebrewMirrorEffectiveReportV1 {
	t.Helper()
	raw, err := EncodeHomebrewMirrorEffectiveReportV1(value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHomebrewMirrorEffectiveReportV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mustEncodeHomebrewMirrorEffectiveReportV1(t *testing.T, value HomebrewMirrorEffectiveReportV1) []byte {
	t.Helper()
	raw, err := EncodeHomebrewMirrorEffectiveReportV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readHomebrewMirrorAssignmentLifecycleVectorV1(t *testing.T) homebrewMirrorAssignmentLifecycleVectorV1 {
	t.Helper()
	var vector homebrewMirrorAssignmentLifecycleVectorV1
	if err := json.Unmarshal(readHomebrewMirrorAssignmentFileV1(t, filepath.Join("..", "..", "vectors", "valid", "homebrew-mirror-assignment-lifecycle-v1.json")), &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func readHomebrewMirrorAssignmentInvalidVectorV1(t *testing.T) homebrewMirrorAssignmentInvalidVectorV1 {
	t.Helper()
	var vector homebrewMirrorAssignmentInvalidVectorV1
	if err := json.Unmarshal(readHomebrewMirrorAssignmentFileV1(t, filepath.Join("..", "..", "vectors", "invalid", "homebrew-mirror-assignment-lifecycle-v1.json")), &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func readHomebrewMirrorAssignmentFileV1(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func homebrewMirrorJSONMapV1(t *testing.T, value interface{}) map[string]interface{} {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func homebrewMirrorJSONBytesV1(t *testing.T, value map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func setHomebrewMirrorJSONMutationV1(t *testing.T, object map[string]interface{}, path string, value interface{}) {
	t.Helper()
	if path == "" {
		t.Fatal("empty mutation path")
	}
	parts := bytes.Split([]byte(path), []byte("."))
	if len(parts) == 1 {
		object[path] = value
		return
	}
	nested, ok := object[string(parts[0])].(map[string]interface{})
	if !ok {
		t.Fatalf("mutation path %q does not name an object", path)
	}
	nested[string(parts[1])] = value
}

func sameHomebrewMirrorAssignmentEventOrderV1(order []string) bool {
	seen := map[string]bool{}
	for _, event := range order {
		if event != "receipt" && event != "selected" && event != "cleared" || seen[event] {
			return false
		}
		seen[event] = true
	}
	return len(seen) == 3
}
