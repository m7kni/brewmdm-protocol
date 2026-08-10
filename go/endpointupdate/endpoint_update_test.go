package endpointupdate

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PinnedPublicKey                          string              `json:"pinnedPublicKey"`
		Manifest                                 ManifestV1          `json:"manifest"`
		ManifestSignedBytesHex                   string              `json:"manifestSignedBytesHex"`
		ManifestDigest                           string              `json:"manifestDigest"`
		RollbackDirective                        RollbackDirectiveV1 `json:"rollbackDirective"`
		RollbackDirectiveSignedBytesHex          string              `json:"rollbackDirectiveSignedBytesHex"`
		RollbackDirectiveProjectReleaseSignature string              `json:"rollbackDirectiveProjectReleaseSignature"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := BuildManifestSignedBytesV1(vector.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(manifestBytes) != vector.ManifestSignedBytesHex {
		t.Fatal("manifest signed bytes differ")
	}
	for _, ring := range []RolloutRingV1{RolloutRingV1Canary, RolloutRingV1Early, RolloutRingV1Broad} {
		manifest := vector.Manifest
		manifest.RolloutRing = ring
		if _, err := BuildManifestSignedBytesV1(manifest); err != nil {
			t.Fatalf("manifest rejected rollout ring %q: %v", ring, err)
		}
	}
	manifestWithGeneralRing := vector.Manifest
	manifestWithGeneralRing.RolloutRing = "general"
	if _, err := BuildManifestSignedBytesV1(manifestWithGeneralRing); err == nil {
		t.Fatal("manifest accepted retired general rollout ring")
	}
	if digest, err := ManifestDigestV1(vector.Manifest); err != nil || digest != vector.ManifestDigest {
		t.Fatalf("manifest digest=%q err=%v", digest, err)
	}
	if ok, err := VerifyManifestV1(vector.Manifest); err != nil || ok {
		t.Fatalf("manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyManifestTestVectorV1(vector.Manifest); err != nil || !ok {
		t.Fatalf("test-vector manifest verification=%t err=%v", ok, err)
	}
	rollbackBytes, err := BuildRollbackDirectiveSignedBytesV1(vector.RollbackDirective)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(rollbackBytes) != vector.RollbackDirectiveSignedBytesHex {
		t.Fatal("rollback signed bytes differ")
	}
	if ok, err := VerifyRollbackDirectiveV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("rollback verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveTestVectorV1(vector.RollbackDirective); err != nil || !ok {
		t.Fatalf("test-vector rollback verification=%t err=%v", ok, err)
	}
	releaseSignedRollback := vector.RollbackDirective
	releaseSignedRollback.Signature = vector.RollbackDirectiveProjectReleaseSignature
	if ok, err := VerifyRollbackDirectiveTestVectorV1(releaseSignedRollback); err != nil || ok {
		t.Fatalf("release-root rollback verification=%t err=%v", ok, err)
	}
}

func TestManifestVerifierRejectsHighSSignature(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest ManifestV1 `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	vector.Manifest.Signature = highSSignature(t, vector.Manifest.Signature)
	if ok, err := VerifyManifestTestVectorV1(vector.Manifest); err != nil || ok {
		t.Fatalf("high-S manifest verification=%t err=%v", ok, err)
	}
}

func TestRollbackVerifierRejectsHighSSignature(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	vector.RollbackDirective.Signature = highSSignature(t, vector.RollbackDirective.Signature)
	if ok, err := VerifyRollbackDirectiveTestVectorV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("high-S rollback verification=%t err=%v", ok, err)
	}
}

func highSSignature(t *testing.T, signature string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(raw) != int(EndpointUpdateV1SignatureBytes) {
		t.Fatalf("invalid source signature: bytes=%d err=%v", len(raw), err)
	}
	order := elliptic.P256().Params().N
	halfOrder := new(big.Int).Rsh(new(big.Int).Set(order), 1)
	s := new(big.Int).SetBytes(raw[len(raw)/2:])
	if s.Sign() <= 0 || s.Cmp(halfOrder) > 0 {
		t.Fatal("source signature is not low-S")
	}
	highS := new(big.Int).Sub(order, s)
	highS.FillBytes(raw[len(raw)/2:])
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestRotationOverlapRootsRemainValidWhileProductionStaysClosed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-overlap-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyManifestTestVectorV1(vector.Manifest); err != nil || !ok {
		t.Fatalf("overlap manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveTestVectorV1(vector.RollbackDirective); err != nil || !ok {
		t.Fatalf("overlap rollback verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyManifestV1(vector.Manifest); err != nil || ok {
		t.Fatalf("production overlap manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("production overlap rollback verification=%t err=%v", ok, err)
	}
}

func TestExportedTrustRootSnapshotsCannotEnableProductionVerification(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	manifestRoots := ProjectReleaseTrustRootsV1()
	rollbackRoots := RollbackTrustRootsV1()
	manifestRoots[0].Eligibility = "production"
	rollbackRoots[0].Eligibility = "production"
	if ok, err := VerifyManifestV1(vector.Manifest); err != nil || ok {
		t.Fatalf("production manifest verification changed through exported snapshot: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("production rollback verification changed through exported snapshot: ok=%t err=%v", ok, err)
	}
}

func TestInvalidVectorsCannotVerifyWithTestRoot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	invalidRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var invalid struct {
		Cases []struct {
			ID    string            `json:"id"`
			Kind  string            `json:"kind"`
			Patch map[string]string `json:"patch"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(invalidRaw, &invalid); err != nil {
		t.Fatal(err)
	}
	for _, testCase := range invalid.Cases {
		switch testCase.ID {
		case "manifest-package-digest", "manifest-signature":
			manifest := vector.Manifest
			if value, ok := testCase.Patch["packageSha256"]; ok {
				manifest.PackageSHA256 = value
			}
			if value, ok := testCase.Patch["signature"]; ok {
				manifest.Signature = value
			}
			ok, err := VerifyManifestTestVectorV1(manifest)
			if err != nil || ok {
				t.Fatalf("invalid manifest vector %q verification=%t err=%v", testCase.ID, ok, err)
			}
		case "directive-signature":
			directive := vector.RollbackDirective
			directive.Signature = testCase.Patch["signature"]
			ok, err := VerifyRollbackDirectiveTestVectorV1(directive)
			if err != nil || ok {
				t.Fatalf("invalid directive vector verification=%t err=%v", ok, err)
			}
		case "directive-target-equals-source":
			directive := vector.RollbackDirective
			directive.ToManifestDigest = testCase.Patch["toManifestDigest"]
			if _, err := VerifyRollbackDirectiveTestVectorV1(directive); err == nil {
				t.Fatalf("invalid directive vector %q was accepted", testCase.ID)
			}
		}
	}
}

func TestManifestEnforcesSharedPackageSizeBoundaryVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest ManifestV1 `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	boundariesRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "endpoint-update-package-size-boundaries.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var boundaries struct {
		SchemaID string `json:"schemaId"`
		Cases    []struct {
			ID       string `json:"id"`
			Selector string `json:"selector"`
			Accepted bool   `json:"accepted"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(boundariesRaw, &boundaries); err != nil {
		t.Fatal(err)
	}
	if boundaries.SchemaID != "urn:brewmdm:protocol:endpoint-update-package-size-boundaries:v1" {
		t.Fatal("unexpected package size boundary vector schema")
	}
	for _, boundary := range boundaries.Cases {
		manifest := vector.Manifest
		switch boundary.Selector {
		case "minimum":
			manifest.PackageSizeBytes = EndpointUpdateV1MinimumPackageSizeBytes
		case "maximum":
			manifest.PackageSizeBytes = EndpointUpdateV1MaximumPackageSizeBytes
		case "above-maximum":
			manifest.PackageSizeBytes = EndpointUpdateV1MaximumPackageSizeBytes + 1
		default:
			t.Fatalf("unknown selector %q", boundary.Selector)
		}
		_, err := BuildManifestSignedBytesV1(manifest)
		if boundary.Accepted && err != nil {
			t.Fatalf("accepted package size %q: %v", boundary.ID, err)
		}
		if !boundary.Accepted && err == nil {
			t.Fatalf("rejected package size %q was accepted", boundary.ID)
		}
	}
}

func TestDecodersRejectDuplicateKeysAndUnknownFields(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest ManifestV1 `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(vector.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"schemaId":"urn:brewmdm:protocol:endpoint-update-manifest:v1",`), encoded[1:]...)
	if _, err := DecodeManifestV1(duplicate); err == nil {
		t.Fatal("duplicate schemaId was accepted")
	}
	unknown := append(encoded[:len(encoded)-1], []byte(`,"unknown":true}`)...)
	if _, err := DecodeManifestV1(unknown); err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestDeliveryDecodersAcceptOnlyClosedVariants(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	idle := []byte(`{"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":300}`)
	if value, err := DecodeResolveResponseV1(idle); err != nil || value.Assignment != nil || value.RollbackAssignment != nil {
		t.Fatalf("idle resolve=%#v err=%v", value, err)
	}
	assigned := ResolveResponseV1{Assignment: &AssignmentV1{Manifest: vector.Manifest}, PollAfterSeconds: EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds}
	assignedRaw, err := json.Marshal(assigned)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := DecodeResolveResponseV1(assignedRaw); err != nil || !reflect.DeepEqual(value, assigned) {
		t.Fatalf("assignment resolve=%#v err=%v", value, err)
	}
	rollbackManifest := vector.Manifest
	rollback := ResolveResponseV1{RollbackAssignment: &RollbackAssignmentV1{Directive: vector.RollbackDirective, DestinationManifest: rollbackManifest}, PollAfterSeconds: EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds}
	rollbackRaw, err := json.Marshal(rollback)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := DecodeResolveResponseV1(rollbackRaw); err != nil || !reflect.DeepEqual(value, rollback) {
		t.Fatalf("rollback resolve=%#v err=%v", value, err)
	}
	both := assigned
	both.RollbackAssignment = rollback.RollbackAssignment
	bothRaw, err := json.Marshal(both)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeResolveResponseV1(bothRaw); err == nil {
		t.Fatal("resolve accepted both assignment variants")
	}
	stage := StageRequestV1{ManifestID: vector.Manifest.ManifestID}
	stageRaw, err := json.Marshal(stage)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := DecodeStageRequestV1(stageRaw); err != nil || value != stage {
		t.Fatalf("stage=%#v err=%v", value, err)
	}
	for _, outcome := range []TerminalOutcomeV1{TerminalOutcomeV1Applied, TerminalOutcomeV1Failed} {
		expected := TerminalOutcomeRequestV1{ManifestID: vector.Manifest.ManifestID, Outcome: outcome}
		outcomeRaw, err := json.Marshal(expected)
		if err != nil {
			t.Fatal(err)
		}
		if value, err := DecodeTerminalOutcomeRequestV1(outcomeRaw); err != nil || value != expected {
			t.Fatalf("outcome=%#v err=%v", value, err)
		}
	}
	for _, invalid := range [][]byte{
		[]byte(`{"assignment":null,"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":300}`),
		[]byte(`{"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":1}`),
		[]byte(`{"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":300,"unknown":true}`),
	} {
		if _, err := DecodeResolveResponseV1(invalid); err == nil {
			t.Fatalf("invalid resolve was accepted: %s", invalid)
		}
	}
	if _, err := DecodeStageRequestV1([]byte(`{"manifestId":"invalid"}`)); err == nil {
		t.Fatal("invalid stage request was accepted")
	}
	if _, err := DecodeTerminalOutcomeRequestV1([]byte(`{"manifestId":"00000000-0000-4000-8000-000000000001","outcome":"pending"}`)); err == nil {
		t.Fatal("invalid terminal outcome was accepted")
	}
}

func TestPollAfterSecondsLexicalTransportCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		TransportCases []struct {
			ID       string `json:"id"`
			Recipe   string `json:"recipe"`
			Spelling string `json:"spelling"`
			Accepted bool   `json:"accepted"`
		} `json:"transportCases"`
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range source.TransportCases {
		if candidate.Recipe != "poll-after-seconds" {
			continue
		}
		spelling := pollAfterSpelling(t, candidate.Spelling)
		transport := []byte(`{"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":` + spelling + `}`)
		value, err := DecodeResolveResponseV1(transport)
		if candidate.Accepted {
			if err != nil || value.PollAfterSeconds != EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds {
				t.Fatalf("%s: accepted spelling failed: value=%+v err=%v", candidate.ID, value, err)
			}
		} else if err == nil {
			t.Fatalf("%s: invalid spelling was accepted", candidate.ID)
		}
	}
}

func TestEndpointUpdateStructuralPreflightCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		TransportCases []struct {
			ID       string `json:"id"`
			Recipe   string `json:"recipe"`
			Accepted bool   `json:"accepted"`
		} `json:"transportCases"`
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range source.TransportCases {
		if candidate.Recipe == "poll-after-seconds" {
			continue
		}
		transport := structuralTransport(t, candidate.Recipe)
		if accepted := validEndpointUpdateJSONStructure(transport); accepted != candidate.Accepted {
			t.Fatalf("%s: preflight accepted=%v, want %v", candidate.ID, accepted, candidate.Accepted)
		}
		if _, err := DecodeStageRequestV1(transport); err == nil {
			t.Fatalf("%s: structural corpus bypassed the closed decoder", candidate.ID)
		}
	}
}

func structuralTransport(t *testing.T, recipe string) []byte {
	t.Helper()
	switch recipe {
	case "nested-array-at-limit", "nested-array-above-limit":
		depth := int(EndpointUpdateV1NestingDepth)
		if recipe == "nested-array-above-limit" {
			depth++
		}
		return []byte(strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth))
	case "flat-array-at-limit", "flat-array-above-limit":
		nodes := int(EndpointUpdateV1AggregateJsonNodes)
		if recipe == "flat-array-above-limit" {
			nodes++
		}
		items := nodes - 1
		return []byte("[" + strings.Repeat("null,", items-1) + "null]")
	default:
		t.Fatalf("unknown structural recipe %q", recipe)
		return nil
	}
}

func pollAfterSpelling(t *testing.T, spelling string) string {
	t.Helper()
	canonical := fmt.Sprint(EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds)
	switch spelling {
	case "canonical":
		return canonical
	case "fractional-zero":
		return canonical + ".0"
	case "exponent":
		trimmed := strings.TrimRight(canonical, "0")
		if len(trimmed) == len(canonical) {
			t.Fatal("configured poll interval has no exponent spelling")
		}
		return trimmed + "e" + fmt.Sprint(len(canonical)-len(trimmed))
	case "negative-zero":
		return "-0"
	default:
		t.Fatalf("unknown poll-after-seconds spelling %q", spelling)
		return ""
	}
}

func TestRolloutDecoderEnforcesThreeClosedRingsAndHistory(t *testing.T) {
	rollout := validRolloutV1()
	raw, err := json.Marshal(rollout)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeRolloutV1(raw); err != nil || !reflect.DeepEqual(decoded, rollout) {
		t.Fatalf("rollout decode=%#v err=%v", decoded, err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	object["manifests"].(map[string]any)["general"] = object["manifests"].(map[string]any)["canary"]
	unknownManifest, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRolloutV1(unknownManifest); err == nil {
		t.Fatal("rollout accepted an unknown manifest ring")
	}
	rollout.PromotionHistory[0].Reason = "automatic"
	raw, err = json.Marshal(rollout)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRolloutV1(raw); err == nil {
		t.Fatal("rollout accepted an unknown promotion reason")
	}
	rollout = validRolloutV1()
	rollout.PromotionHistory = make([]RolloutPromotionHistoryEntryV1, EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum+1)
	for i := range rollout.PromotionHistory {
		rollout.PromotionHistory[i] = validRolloutV1().PromotionHistory[0]
	}
	raw, err = json.Marshal(rollout)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRolloutV1(raw); err == nil {
		t.Fatal("rollout accepted an oversized promotion history")
	}
}

func validRolloutV1() RolloutV1 {
	actor := "22222222-2222-4222-8222-222222222222"
	return RolloutV1{
		SchemaID:        "urn:brewmdm:protocol:endpoint-update-rollout:v1",
		ProtocolVersion: 1,
		ReleaseID:       "11111111-1111-4111-8111-111111111111",
		ReleaseVersion:  "0.2.0",
		Manifests: RolloutManifestsV1{
			Canary: RolloutManifestV1{ManifestID: "00000000-0000-4000-8000-000000000001", ManifestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
			Early:  RolloutManifestV1{ManifestID: "00000000-0000-4000-8000-000000000002", ManifestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
			Broad:  RolloutManifestV1{ManifestID: "00000000-0000-4000-8000-000000000003", ManifestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		},
		Rings:            RolloutRingsV1{Canary: RolloutStateV1Active, Early: RolloutStateV1Pending, Broad: RolloutStateV1Pending},
		PromotionHistory: []RolloutPromotionHistoryEntryV1{{Ring: RolloutRingV1Canary, FromState: RolloutStateV1Pending, ToState: RolloutStateV1Active, Reason: RolloutPromotionReasonV1ManualPromotion, ActorUserID: &actor, OccurredAt: "2026-08-07T12:00:00Z"}},
	}
}
