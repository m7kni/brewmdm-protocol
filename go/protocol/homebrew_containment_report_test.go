package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

func TestHomebrewContainmentReportV1MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/homebrew-containment-report-v1.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var vector struct {
		Report    HomebrewContainmentReportV1 `json:"report"`
		FramedHex string                      `json:"framedHex"`
		SHA256Hex string                      `json:"sha256Hex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	framed, err := BuildHomebrewContainmentReportBytesV1(vector.Report)
	if err != nil || stringHex(framed) != vector.FramedHex {
		t.Fatalf("framed vector mismatch: err=%v", err)
	}
	digest, err := HashHomebrewContainmentReportV1(vector.Report)
	if err != nil || stringHex(digest[:]) != vector.SHA256Hex {
		t.Fatalf("digest vector mismatch: err=%v", err)
	}
}

func TestHomebrewContainmentReportV1BuildHashAndStrictDecode(t *testing.T) {
	report := containmentReportV1Fixture()
	bytes, err := BuildHomebrewContainmentReportBytesV1(report)
	if err != nil || len(bytes) == 0 {
		t.Fatalf("build report: bytes=%d err=%v", len(bytes), err)
	}
	digest, err := HashHomebrewContainmentReportV1(report)
	if err != nil {
		t.Fatalf("hash report: %v", err)
	}
	verified, err := VerifyHomebrewContainmentReportV1(
		report,
		EncodeHomebrewContainmentReportDigestV1(digest),
	)
	if err != nil || !verified {
		t.Fatalf("verify report: verified=%v err=%v", verified, err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	decoded, err := DecodeHomebrewContainmentReportV1(raw)
	if err != nil || decoded.EffectiveRevision != HomebrewContainmentReportV1MinimumEffectiveRevision {
		t.Fatalf("decode revision: revision=%d err=%v", decoded.EffectiveRevision, err)
	}
}

func TestHomebrewContainmentReportV1RejectsDuplicateReferences(t *testing.T) {
	report := containmentReportV1Fixture()
	report.UnexpectedChanges = []HomebrewContainmentChangeV1{
		report.UnexpectedChanges[0],
		{
			Reference: report.UnexpectedChanges[0].Reference,
			Change:    HomebrewContainmentChangeKindV1Removed,
			Admission: HomebrewContainmentAdmissionV1Admitted,
		},
	}
	if _, err := BuildHomebrewContainmentReportBytesV1(report); err == nil {
		t.Fatal("duplicate typed reference was accepted")
	}
}

func TestHomebrewContainmentReportV1AcceptsOnlyTheTapAddTapPair(t *testing.T) {
	report := containmentReportV1Fixture()
	report.Operation = HomebrewPolicyOperationV1TapAdd
	report.Target = HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Tap, Identity: "brewmdm/tools"}
	if _, err := BuildHomebrewContainmentReportBytesV1(report); err != nil {
		t.Fatalf("tap report rejected: %v", err)
	}
	report.Operation = HomebrewPolicyOperationV1Install
	if _, err := BuildHomebrewContainmentReportBytesV1(report); err == nil {
		t.Fatal("package operation accepted tap target")
	}
	report.Operation = HomebrewPolicyOperationV1TapAdd
	report.Target = HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/example"}
	if _, err := BuildHomebrewContainmentReportBytesV1(report); err == nil {
		t.Fatal("tap-add accepted package target")
	}
}

func TestHomebrewContainmentReportV1RejectsIncoherentEvidence(t *testing.T) {
	for name, mutate := range map[string]func(*HomebrewContainmentReportV1){
		"denied contained": func(report *HomebrewContainmentReportV1) {
			report.Outcome = HomebrewContainmentOutcomeV1ExecutedContained
		},
		"breach without denial": func(report *HomebrewContainmentReportV1) {
			for index := range report.UnexpectedChanges {
				report.UnexpectedChanges[index].Admission = HomebrewContainmentAdmissionV1Admitted
			}
		},
		"unknown with post state": func(report *HomebrewContainmentReportV1) {
			report.Outcome = HomebrewContainmentOutcomeV1ContainmentUnknown
		},
	} {
		t.Run(name, func(t *testing.T) {
			report := containmentReportV1Fixture()
			mutate(&report)
			if _, err := BuildHomebrewContainmentReportBytesV1(report); err == nil {
				t.Fatal("incoherent containment report was accepted")
			}
		})
	}
}

func containmentReportV1Fixture() HomebrewContainmentReportV1 {
	digest := base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
	post := digest
	return HomebrewContainmentReportV1{
		SchemaID:                    HomebrewContainmentReportV1SchemaID,
		ProtocolVersion:             HomebrewContainmentReportV1ProtocolVersion,
		ExecutionID:                 "11111111-1111-4111-8111-111111111111",
		Operation:                   HomebrewPolicyOperationV1Install,
		Target:                      HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"},
		EffectiveRevision:           HomebrewContainmentReportV1MinimumEffectiveRevision,
		AuthenticatedEnvelopeDigest: digest,
		PlanDigest:                  digest,
		PreStateDigest:              digest,
		PostStateDigest:             &post,
		Outcome:                     HomebrewContainmentOutcomeV1ContainmentBreach,
		UnexpectedChanges: []HomebrewContainmentChangeV1{
			{Reference: HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Cask, Identity: "homebrew/cask/firefox"}, Change: HomebrewContainmentChangeKindV1Added, Admission: HomebrewContainmentAdmissionV1Admitted},
			{Reference: HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}, Change: HomebrewContainmentChangeKindV1Changed, Admission: HomebrewContainmentAdmissionV1Denied},
		},
	}
}

func stringHex(value []byte) string {
	const hexadecimal = "0123456789abcdef"
	result := make([]byte, len(value)*2)
	for index, octet := range value {
		result[index*2] = hexadecimal[octet>>4]
		result[index*2+1] = hexadecimal[octet&0x0f]
	}
	return string(result)
}
