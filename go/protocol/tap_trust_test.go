package protocol

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type tapTrustCodecCaseV1 struct {
	ID       string `json:"id"`
	RawJSON  string `json:"rawJson"`
	Expected string `json:"expected"`
}

type tapTrustBindingCaseV1 struct {
	ID                   string             `json:"id"`
	Report               json.RawMessage    `json:"report"`
	InstanceID           *string            `json:"instanceId"`
	DeviceID             *string            `json:"deviceId"`
	IssuedPolicyIdentity *PolicyIdentityV1  `json:"issuedPolicyIdentity"`
	TapTrust             *[]TapTrustEntryV1 `json:"tapTrust"`
	Expected             string             `json:"expected"`
}

type tapTrustCodecCorpusV1 struct {
	Context struct {
		InstanceID           string            `json:"instanceId"`
		DeviceID             string            `json:"deviceId"`
		IssuedPolicyIdentity PolicyIdentityV1  `json:"issuedPolicyIdentity"`
		TapTrust             []TapTrustEntryV1 `json:"tapTrust"`
	} `json:"context"`
	ReportCases   []tapTrustCodecCaseV1   `json:"reportCases"`
	TapTrustCases []tapTrustCodecCaseV1   `json:"tapTrustCases"`
	BindingCases  []tapTrustBindingCaseV1 `json:"bindingCases"`
}

func readTapTrustJSONV1(t *testing.T, path string, value any) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		if err := json.Unmarshal(raw, value); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

func TestTapTrustV1LimitComesFromLimitsFile(t *testing.T) {
	var limits struct {
		Defs struct {
			TapList struct {
				MaxItems uint64 `json:"maxItems"`
			} `json:"tapList"`
		} `json:"$defs"`
	}
	readTapTrustJSONV1(t, "../../schema/tap-trust-limits.v1.json", &limits)
	if limits.Defs.TapList.MaxItems == 0 || limits.Defs.TapList.MaxItems != TapTrustV1MaximumTaps {
		t.Fatalf("tap list bound %d, limits file %d", TapTrustV1MaximumTaps, limits.Defs.TapList.MaxItems)
	}
}

func TestTapTrustV1SharedFixtureDecodesAndBinds(t *testing.T) {
	var fixture struct {
		IssuedPolicyIdentity PolicyIdentityV1 `json:"issuedPolicyIdentity"`
		Policy               struct {
			SchemaID   string `json:"schemaId"`
			InstanceID string `json:"instanceId"`
			DeviceID   string `json:"deviceId"`
			Payload    struct {
				TapTrust json.RawMessage `json:"tapTrust"`
			} `json:"payload"`
		} `json:"policy"`
		Report json.RawMessage `json:"report"`
	}
	readTapTrustJSONV1(t, "../../vectors/valid/managed-tap-trust-v1.json", &fixture)
	if fixture.Policy.SchemaID != EffectivePolicyV8SchemaID {
		t.Fatalf("fixture policy schema %q", fixture.Policy.SchemaID)
	}
	tapTrust, err := DecodeTapTrustV1(fixture.Policy.Payload.TapTrust)
	if err != nil || len(tapTrust) != 2 || tapTrust[1].Identity != "example/tools" || len(tapTrust[1].Sources) != 2 {
		t.Fatalf("tapTrust: %#v %v", tapTrust, err)
	}
	report, err := DecodeTapTrustApplicationReportV1(fixture.Report)
	if err != nil || report.State != TapTrustApplicationReportV1StateVerified || len(report.AppliedTaps) != 1 {
		t.Fatalf("report: %#v %v", report, err)
	}
	if err := VerifyTapTrustApplicationReportBindingV1(report, fixture.Policy.InstanceID, fixture.Policy.DeviceID, fixture.IssuedPolicyIdentity, tapTrust); err != nil {
		t.Fatalf("binding: %v", err)
	}
	encoded, err := EncodeTapTrustApplicationReportV1(report)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := DecodeTapTrustApplicationReportV1(encoded); err != nil || again.PolicyIdentity != report.PolicyIdentity {
		t.Fatalf("round trip: %v", err)
	}
}

func TestTapTrustV1EncodeKeepsEmptyReadbackExplicit(t *testing.T) {
	var fixture struct {
		Report TapTrustApplicationReportV1 `json:"report"`
	}
	readTapTrustJSONV1(t, "../../vectors/valid/managed-tap-trust-v1.json", &fixture)
	empty := fixture.Report
	empty.AppliedTaps = []TapTrustPairV1{}
	encoded, err := EncodeTapTrustApplicationReportV1(empty)
	if err != nil || !bytes.Contains(encoded, []byte(`"appliedTaps":[]`)) {
		t.Fatalf("empty verified readback: %s %v", encoded, err)
	}
	if decoded, err := DecodeTapTrustApplicationReportV1(encoded); err != nil || decoded.AppliedTaps == nil {
		t.Fatalf("empty verified readback did not survive: %#v %v", decoded, err)
	}
	missing := fixture.Report
	missing.AppliedTaps = nil
	if _, err := EncodeTapTrustApplicationReportV1(missing); err == nil {
		t.Fatal("verified report without a readback encoded")
	}
	unavailable := missing
	unavailable.State = TapTrustApplicationReportV1StateUnavailable
	encoded, err = EncodeTapTrustApplicationReportV1(unavailable)
	if err != nil || bytes.Contains(encoded, []byte("appliedTaps")) {
		t.Fatalf("unavailable report: %s %v", encoded, err)
	}
}

func TestTapTrustV1SharedCodecCorpus(t *testing.T) {
	var corpus tapTrustCodecCorpusV1
	readTapTrustJSONV1(t, "../../vectors/managed-tap-trust-codec-v1.json", &corpus)
	if len(corpus.ReportCases) == 0 || len(corpus.TapTrustCases) == 0 || len(corpus.BindingCases) == 0 {
		t.Fatal("empty managed tap trust codec corpus")
	}
	for _, c := range corpus.ReportCases {
		_, err := DecodeTapTrustApplicationReportV1([]byte(c.RawJSON))
		if (err == nil) != (c.Expected == "accept") {
			t.Errorf("report %s: expected %s, got %v", c.ID, c.Expected, err)
		}
	}
	for _, c := range corpus.TapTrustCases {
		_, err := DecodeTapTrustV1([]byte(c.RawJSON))
		if (err == nil) != (c.Expected == "accept") {
			t.Errorf("tapTrust %s: expected %s, got %v", c.ID, c.Expected, err)
		}
	}
	for _, c := range corpus.BindingCases {
		instanceID, deviceID := corpus.Context.InstanceID, corpus.Context.DeviceID
		issued, tapTrust := corpus.Context.IssuedPolicyIdentity, corpus.Context.TapTrust
		if c.InstanceID != nil {
			instanceID = *c.InstanceID
		}
		if c.DeviceID != nil {
			deviceID = *c.DeviceID
		}
		if c.IssuedPolicyIdentity != nil {
			issued = *c.IssuedPolicyIdentity
		}
		if c.TapTrust != nil {
			tapTrust = *c.TapTrust
		}
		report, err := DecodeTapTrustApplicationReportV1(c.Report)
		if err == nil {
			err = VerifyTapTrustApplicationReportBindingV1(report, instanceID, deviceID, issued, tapTrust)
		}
		if (err == nil) != (c.Expected == "accept") {
			t.Errorf("binding %s: expected %s, got %v", c.ID, c.Expected, err)
		}
	}
}
