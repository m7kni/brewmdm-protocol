package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestTapOperationV1SharedVectorsAndOfferDigest(t *testing.T) {
	requestRaw, err := os.ReadFile("../../vectors/valid/tap-operation-request-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	request, err := DecodeTapOperationRequestV1(requestRaw)
	if err != nil || request.Tap.GitRemoteURL != "https://github.com/brewmdm/homebrew-tools.git" || request.Tap.CredentialHandoff != TapCredentialHandoffV1None {
		t.Fatalf("request comprehension failed: %#v %v", request, err)
	}
	offerRaw, err := os.ReadFile("../../vectors/valid/tap-operation-offer-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture TapOperationOfferV1
	if err := json.Unmarshal(offerRaw, &fixture); err != nil {
		t.Fatal(err)
	}
	built, err := BuildTapOperationOfferV1(TapOperationOfferDraftV1{
		OperationID: fixture.OperationID, DeliveryAttemptID: fixture.DeliveryAttemptID,
		RequestDigest: fixture.RequestDigest, TargetBinding: fixture.TargetBinding, Tap: fixture.Tap,
		PolicyIdentity: fixture.PolicyIdentity, OfferedAt: fixture.OfferedAt, LeaseExpiresAt: fixture.LeaseExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fixture.OfferDigest != built.OfferDigest {
		t.Fatalf("vector offer digest = %s, want %s", fixture.OfferDigest, built.OfferDigest)
	}
	decoded, err := DecodeTapOperationOfferV1(offerRaw)
	if err != nil || decoded.Tap.Name != "brewmdm/tools" || decoded.Tap.ConnectionTrust != TapConnectionTrustV1SystemPKISameOrigin {
		t.Fatalf("offer comprehension failed: %#v %v", decoded, err)
	}
}

func TestTapOperationV1SharedPublicRemoteVectors(t *testing.T) {
	type remoteCase struct {
		ID       string `json:"id"`
		Remote   string `json:"remote"`
		Expected string `json:"expected"`
		Reason   string `json:"reason"`
	}
	corpusRaw, err := os.ReadFile("../../vectors/tap-public-remotes-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []remoteCase
	if err := json.Unmarshal(corpusRaw, &corpus); err != nil {
		t.Fatal(err)
	}
	requestRaw, err := os.ReadFile("../../vectors/valid/tap-operation-request-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(requestRaw, &request); err != nil {
		t.Fatal(err)
	}
	for _, item := range corpus {
		t.Run(item.ID, func(t *testing.T) {
			tap := request["tap"].(map[string]any)
			tap["gitRemoteURL"] = item.Remote
			mutated, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			_, decodeErr := DecodeTapOperationRequestV1(mutated)
			switch item.Expected {
			case "accept":
				if decodeErr != nil {
					t.Fatalf("expected accept (%s), got %v", item.Reason, decodeErr)
				}
			case "reject":
				if decodeErr == nil {
					t.Fatalf("expected reject (%s)", item.Reason)
				}
			default:
				t.Fatalf("unknown expected verdict %q", item.Expected)
			}
		})
	}
}

func TestTapOperationV1RejectsNonPublicOrNoncanonicalRemotes(t *testing.T) {
	invalid := []string{
		"http://github.com/brewmdm/homebrew-tools.git",
		"https://user@github.com/brewmdm/homebrew-tools.git",
		"https://github.com:443/brewmdm/homebrew-tools.git",
		"https://github.com/brewmdm/homebrew-tools.git?token=x",
		"https://github.com/brewmdm/homebrew-tools.git#main",
		"https://127.0.0.1/brewmdm/homebrew-tools.git",
		"https://localhost/brewmdm/homebrew-tools.git",
		"https://git.local/brewmdm/homebrew-tools.git",
		"https://github.com/brewmdm//homebrew-tools.git",
		"https://github.com/brewmdm/../homebrew-tools.git",
		"https://github.com/brewmdm/%68omebrew-tools.git",
		"https://GitHub.com/brewmdm/homebrew-tools.git",
	}
	for _, remote := range invalid {
		t.Run(remote, func(t *testing.T) {
			if canonicalPublicGitRemoteURLV1(remote) {
				t.Fatalf("accepted %q", remote)
			}
		})
	}
}

func TestTapOperationV1RejectsClosedAndNoncanonicalIntegerForms(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/tap-operation-request-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	value["credential"] = "forbidden"
	withExtra, _ := json.Marshal(value)
	if _, err := DecodeTapOperationRequestV1(withExtra); err == nil {
		t.Fatal("accepted extra credential field")
	}
	for _, replacement := range []string{`"protocolVersion":1.0`, `"protocolVersion":1e0`, `"createdAt":1770768000.0`} {
		mutated := regexpReplaceTapTest(t, string(raw), replacement)
		if _, err := DecodeTapOperationRequestV1([]byte(mutated)); err == nil {
			t.Fatalf("accepted noncanonical integer in %s", replacement)
		}
	}
}

func regexpReplaceTapTest(t *testing.T, source, replacement string) string {
	t.Helper()
	if strings.HasPrefix(replacement, `"protocolVersion"`) {
		return strings.Replace(source, `"protocolVersion": 1`, replacement, 1)
	}
	return strings.Replace(source, `"createdAt": 1770768000`, replacement, 1)
}

func TestSharedInvalidTapOperationVectorsV1(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/invalid/tap-operation-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) != 3 {
		t.Fatalf("invalid tap operation vector count = %d, want 3", len(manifest.Cases))
	}
	for _, item := range manifest.Cases {
		var header struct {
			SchemaID string `json:"schemaId"`
		}
		if err := json.Unmarshal(item.Value, &header); err != nil {
			t.Fatalf("%s: %v", item.Name, err)
		}
		switch header.SchemaID {
		case TapOperationRequestV1SchemaID:
			if _, err := DecodeTapOperationRequestV1(item.Value); err == nil {
				t.Fatalf("request decoder accepted %s", item.Name)
			}
		case TapOperationOfferV1SchemaID:
			if _, err := DecodeTapOperationOfferV1(item.Value); err == nil {
				t.Fatalf("offer decoder accepted %s", item.Name)
			}
		default:
			t.Fatalf("%s: unexpected schemaId %q", item.Name, header.SchemaID)
		}
	}
}
