package deviceauthv2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

const preauthEnrollmentSchemaV2 = "urn:brewmdm:protocol:device-enrollment:v2"
const preauthApprovalSchemaV1 = "urn:brewmdm:protocol:device-enrollment-approval:v1"

type preauthValidCaseV2 struct {
	ID                   string         `json:"id"`
	Schema               string         `json:"schema"`
	Branch               string         `json:"branch"`
	Signed               string         `json:"signed"`
	Message              map[string]any `json:"message"`
	Frames               []string       `json:"frames"`
	SignedBytesHex       string         `json:"signedBytesHex"`
	SignedBytesSha256Hex string         `json:"signedBytesSha256Hex"`
	SigningPublicKey     string         `json:"signingPublicKey"`
	Signature            string         `json:"signature"`
}

type preauthValidCorpusV2 struct {
	RequestDomains     map[string]string    `json:"requestDomains"`
	ResponseDomain     string               `json:"responseDomain"`
	Routes             map[string]string    `json:"routes"`
	RequestFrameCount  int                  `json:"requestFrameCount"`
	ResponseFrameCount int                  `json:"responseFrameCount"`
	Cases              []preauthValidCaseV2 `json:"cases"`
}

type preauthPatchStepV2 struct {
	Path   []string `json:"path"`
	Remove bool     `json:"remove"`
	Value  any      `json:"value"`
}

type preauthInvalidCaseV2 struct {
	ID             string               `json:"id"`
	Class          string               `json:"class"`
	Layer          string               `json:"layer"`
	Operation      string               `json:"operation"`
	Base           string               `json:"base"`
	Detail         string               `json:"detail"`
	RawHex         string               `json:"rawHex"`
	SignedBytesHex string               `json:"signedBytesHex"`
	Signature      string               `json:"signature"`
	PublicKey      string               `json:"publicKey"`
	Patch          []preauthPatchStepV2 `json:"patch"`
}

type preauthInvalidCorpusV2 struct {
	RejectionClasses []string               `json:"rejectionClasses"`
	Layers           map[string]string      `json:"layers"`
	Operations       map[string]string      `json:"operations"`
	Cases            []preauthInvalidCaseV2 `json:"cases"`
}

func preauthReadCorpusV2(t *testing.T, kind, name string, target any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", kind, name))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		t.Fatal(err)
	}
}

// preauthMessageBytesV2 serialises a corpus message as transport input. It is
// deliberately not the codec's own canonical encoder: a case may carry a value
// the canonical encoder must refuse, and the decoder is what has to refuse it.
func preauthMessageBytesV2(t *testing.T, value any) []byte {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimRight(buffer.Bytes(), "\n")
}

func preauthCloneV2(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		clone := make(map[string]any, len(typed))
		for key, member := range typed {
			clone[key] = preauthCloneV2(member)
		}
		return clone
	case []any:
		clone := make([]any, len(typed))
		for index, element := range typed {
			clone[index] = preauthCloneV2(element)
		}
		return clone
	default:
		return value
	}
}

func preauthApplyPatchV2(t *testing.T, message map[string]any, patch []preauthPatchStepV2) map[string]any {
	t.Helper()
	patched, _ := preauthCloneV2(message).(map[string]any)
	for _, step := range patch {
		node := patched
		for _, key := range step.Path[:len(step.Path)-1] {
			next, ok := node[key].(map[string]any)
			if !ok {
				t.Fatalf("patch path %v does not address an object", step.Path)
			}
			node = next
		}
		last := step.Path[len(step.Path)-1]
		if step.Remove {
			delete(node, last)
			continue
		}
		node[last] = step.Value
	}
	return patched
}

func preauthVerifyBytesV2(publicKey, signature string, message []byte) bool {
	key, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(key, digest[:], r, s)
}

func TestPreauthorisedEnrolmentValidCorpusV2(t *testing.T) {
	var corpus preauthValidCorpusV2
	preauthReadCorpusV2(t, "valid", "preauthorised-enrolment-v2.json", &corpus)

	if corpus.RequestFrameCount != preauthorisedRequestFramesV2 || corpus.ResponseFrameCount != preauthorisedResponseFramesV2 {
		t.Fatalf("frame counts %d/%d disagree with the codec", corpus.RequestFrameCount, corpus.ResponseFrameCount)
	}
	if corpus.RequestDomains["prepare"] != preauthorisedPrepareDomainV2 ||
		corpus.RequestDomains["reconcile"] != preauthorisedReconcileDomainV2 ||
		corpus.ResponseDomain != preauthorisedResponseDomainV2 ||
		corpus.Routes["prepare"] != PreauthorisedPrepareRouteV2 ||
		corpus.Routes["reconcile"] != PreauthorisedReconcileRouteV2 {
		t.Fatal("corpus domains or routes disagree with the codec constants")
	}

	unreachable := 0
	for _, entry := range corpus.Cases {
		if entry.Schema == preauthApprovalSchemaV1 {
			// Approval provenance v1 has no Go decoder: no strict transport
			// branch and no codec. The schema conformance test owns it.
			unreachable++
			continue
		}
		t.Run(entry.ID, func(t *testing.T) {
			if entry.Schema != preauthEnrollmentSchemaV2 {
				t.Fatalf("unexpected schema %q", entry.Schema)
			}
			if _, err := DecodeDeviceEnrollmentTransportV2(preauthMessageBytesV2(t, entry.Message)); err != nil {
				t.Fatalf("the strict decoder refused an accepted case: %v", err)
			}
			if entry.Signed == "none" {
				return
			}

			signedBytes, err := hex.DecodeString(entry.SignedBytesHex)
			if err != nil {
				t.Fatal(err)
			}
			response := entry.Signed == "response"
			var built []byte
			if response {
				built, err = BuildPreauthorisedResponseSignedBytesV2(entry.Message)
			} else {
				built, err = BuildPreauthorisedRequestSignedBytesV2(entry.Message)
			}
			if err != nil {
				t.Fatalf("build refused an accepted case: %v", err)
			}
			if !bytes.Equal(built, signedBytes) {
				t.Fatalf("built bytes %s disagree with the corpus", hex.EncodeToString(built))
			}
			digest := sha256.Sum256(built)
			if hex.EncodeToString(digest[:]) != entry.SignedBytesSha256Hex {
				t.Fatal("signed-byte digest disagrees with the corpus")
			}

			frames, err := parseFrames(built)
			if err != nil || len(frames) != len(entry.Frames) {
				t.Fatalf("frame vector %d frames, corpus %d (%v)", len(frames), len(entry.Frames), err)
			}
			for index, expected := range entry.Frames {
				want, err := base64.RawURLEncoding.DecodeString(expected)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(frames[index], want) {
					t.Fatalf("frame %d disagrees with the corpus", index)
				}
			}

			if !preauthVerifyBytesV2(entry.SigningPublicKey, entry.Signature, built) {
				t.Fatal("the corpus signature does not verify over the built bytes")
			}
			verified := false
			if response {
				verified, err = VerifyPreauthorisedResponseV2(entry.SigningPublicKey, entry.Message)
			} else {
				verified, err = VerifyPreauthorisedRequestV2(entry.Message)
			}
			if err != nil || !verified {
				t.Fatalf("verification refused an accepted case: %v", err)
			}

			signatureKey := "signature"
			if response {
				signatureKey = "serverSignature"
			}
			var parsed map[string]any
			if response {
				value, parseErr := ParsePreauthorisedResponseSignedBytesV2(built)
				if parseErr != nil {
					t.Fatalf("parse refused an accepted case: %v", parseErr)
				}
				parsed = value
			} else {
				value, parseErr := ParsePreauthorisedRequestSignedBytesV2(built)
				if parseErr != nil {
					t.Fatalf("parse refused an accepted case: %v", parseErr)
				}
				parsed = value
			}
			expected, _ := preauthCloneV2(entry.Message).(map[string]any)
			delete(expected, signatureKey)
			if !reflect.DeepEqual(parsed, expected) {
				t.Fatalf("the parsed value disagrees with the corpus message:\n got %#v\nwant %#v", parsed, expected)
			}
			parsed[signatureKey] = entry.Message[signatureKey]
			var rebuilt []byte
			if response {
				rebuilt, err = BuildPreauthorisedResponseSignedBytesV2(parsed)
			} else {
				rebuilt, err = BuildPreauthorisedRequestSignedBytesV2(parsed)
			}
			if err != nil || !bytes.Equal(rebuilt, signedBytes) {
				t.Fatalf("the parsed value does not re-encode to its own bytes: %v", err)
			}
		})
	}
	t.Logf("accepted cases proved %d, approval provenance v1 unreachable in Go %d", len(corpus.Cases)-unreachable, unreachable)
}

// preauthRejectionLedgerV2 records what was proved per rejection class so the
// per-class counts are read from the run rather than asserted from memory.
type preauthRejectionLedgerV2 struct {
	total, rejected, structural map[string]int
}

func (ledger *preauthRejectionLedgerV2) record(class string, rejected, structural bool) {
	ledger.total[class]++
	if rejected {
		ledger.rejected[class]++
	}
	if structural {
		ledger.structural[class]++
	}
}

func TestPreauthorisedEnrolmentInvalidCorpusV2(t *testing.T) {
	var valid preauthValidCorpusV2
	preauthReadCorpusV2(t, "valid", "preauthorised-enrolment-v2.json", &valid)
	bases := make(map[string]preauthValidCaseV2, len(valid.Cases))
	for _, entry := range valid.Cases {
		bases[entry.ID] = entry
	}

	var corpus preauthInvalidCorpusV2
	preauthReadCorpusV2(t, "invalid", "preauthorised-enrolment-v2.json", &corpus)

	classes := make(map[string]bool, len(corpus.RejectionClasses))
	for _, class := range corpus.RejectionClasses {
		classes[class] = false
	}
	ledger := &preauthRejectionLedgerV2{total: map[string]int{}, rejected: map[string]int{}, structural: map[string]int{}}
	unreachable := map[string]int{}

	for _, entry := range corpus.Cases {
		if _, known := classes[entry.Class]; !known {
			t.Fatalf("case %s carries class %q outside the closed vocabulary", entry.ID, entry.Class)
		}
		classes[entry.Class] = true
		if _, known := corpus.Layers[entry.Layer]; !known {
			t.Fatalf("case %s carries layer %q outside the closed vocabulary", entry.ID, entry.Layer)
		}
		if _, known := corpus.Operations[entry.Operation]; !known {
			t.Fatalf("case %s carries operation %q outside the closed vocabulary", entry.ID, entry.Operation)
		}
		base, hasBase := bases[entry.Base]
		if entry.Base != "" && !hasBase {
			t.Fatalf("case %s addresses unknown base %q", entry.ID, entry.Base)
		}
		// Approval provenance v1 has no Go decoder: no strict transport branch,
		// no codec and no error surface. The schema conformance test owns it.
		if hasBase && base.Schema == preauthApprovalSchemaV1 && entry.Operation == "reject-message" {
			unreachable[entry.Class]++
			continue
		}

		entry, base := entry, base
		t.Run(entry.ID, func(t *testing.T) {
			switch entry.Operation {
			case "reject-message":
				patched := preauthApplyPatchV2(t, base.Message, entry.Patch)
				_, err := DecodeDeviceEnrollmentTransportV2(preauthMessageBytesV2(t, patched))
				if !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the strict decoder accepted %s", entry.ID)
				}
				ledger.record(entry.Class, true, true)

			case "reject-raw":
				raw, err := hex.DecodeString(entry.RawHex)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := DecodeDeviceEnrollmentTransportV2(raw); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the strict decoder accepted %s", entry.ID)
				}
				// Go collapses predecode, schema and semantic failure into one
				// sentinel, so the stage that refused is recorded, not asserted:
				// the schema conformance test owns the layer boundary.
				_, err = decodeTransportJSONV2(raw, DeviceAuthenticationV2EnrollmentIngressBytes)
				ledger.record(entry.Class, true, errors.Is(err, ErrInvalidProtocol))

			case "reject-frames":
				raw, err := hex.DecodeString(entry.SignedBytesHex)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParsePreauthorisedRequestSignedBytesV2(raw); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the request frame codec accepted %s", entry.ID)
				}
				if _, err := ParsePreauthorisedResponseSignedBytesV2(raw); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the response frame codec accepted %s", entry.ID)
				}
				ledger.record(entry.Class, true, true)

			case "reject-signed-bytes":
				raw, err := hex.DecodeString(entry.SignedBytesHex)
				if err != nil {
					t.Fatal(err)
				}
				if preauthVerifyBytesV2(base.SigningPublicKey, base.Signature, raw) {
					t.Fatalf("the base signature verified over the substituted bytes of %s", entry.ID)
				}
				if base.Signed == "response" {
					_, err = ParsePreauthorisedResponseSignedBytesV2(raw)
				} else {
					_, err = ParsePreauthorisedRequestSignedBytesV2(raw)
				}
				structural := errors.Is(err, ErrInvalidProtocol)
				if err != nil && !structural {
					t.Fatalf("the frame codec returned %v rather than the sentinel", err)
				}
				// The four wire rules make these classes structurally invalid, so
				// the codec must refuse them before any signature check.
				switch entry.Class {
				case "wrong-domain", "wrong-route-mode", "wrong-frame-width", "noncanonical-epoch-bytes":
					if !structural {
						t.Fatalf("the frame codec accepted structurally invalid bytes for %s", entry.ID)
					}
				}
				ledger.record(entry.Class, true, structural)

			case "reject-signature":
				patched, _ := preauthCloneV2(base.Message).(map[string]any)
				verified := false
				if base.Signed == "response" {
					patched["serverSignature"] = entry.Signature
					verified, _ = VerifyPreauthorisedResponseV2(base.SigningPublicKey, patched)
				} else {
					patched["signature"] = entry.Signature
					verified, _ = VerifyPreauthorisedRequestV2(patched)
				}
				if verified {
					t.Fatalf("the substituted signature verified for %s", entry.ID)
				}
				_, err := DecodeDeviceEnrollmentTransportV2(preauthMessageBytesV2(t, patched))
				ledger.record(entry.Class, true, errors.Is(err, ErrInvalidProtocol))

			case "reject-public-key":
				if _, err := decodeP256PublicKey(entry.PublicKey); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the public-key validator accepted %s", entry.ID)
				}
				patched, _ := preauthCloneV2(base.Message).(map[string]any)
				patched["publicKey"] = entry.PublicKey
				if _, err := DecodeDeviceEnrollmentTransportV2(preauthMessageBytesV2(t, patched)); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("the strict decoder accepted the substituted point of %s", entry.ID)
				}
				ledger.record(entry.Class, true, true)

			default:
				t.Fatalf("unhandled operation %q", entry.Operation)
			}
		})
	}

	for class, seen := range classes {
		if !seen {
			t.Fatalf("rejection class %q carries no case", class)
		}
	}

	names := make([]string, 0, len(ledger.total))
	for class := range ledger.total {
		names = append(names, class)
	}
	for class := range unreachable {
		if _, counted := ledger.total[class]; !counted {
			names = append(names, class)
		}
	}
	sort.Strings(names)
	for _, class := range names {
		t.Logf("class %-26s refused %3d/%-3d structural %3d unreachable-in-go %d",
			class, ledger.rejected[class], ledger.total[class], ledger.structural[class], unreachable[class])
	}
}
