package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

func TestOperationCanonicalFramesAndDigests(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/operation-canonical-v1.json")
	if err != nil {
		t.Fatalf("read canonical vector: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Type          string          `json:"type"`
			Value         json.RawMessage `json:"value"`
			CanonicalJSON string          `json:"canonicalJson"`
			Framed        string          `json:"framedBytesBase64url"`
			Digest        string          `json:"digest"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("decode canonical vector: %v", err)
	}
	for _, item := range corpus.Cases {
		t.Run(item.Type, func(t *testing.T) {
			value, err := decodeCanonicalOperationV1(item.Type, item.Value)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			framed, err := BuildOperationBytesV1(value)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if base64.RawURLEncoding.EncodeToString(framed) != item.Framed || !bytes.HasSuffix(framed, []byte(item.CanonicalJSON)) {
				t.Fatal("canonical frame mismatch")
			}
			digest, err := HashOperationV1(value)
			if err != nil || EncodeOperationDigestV1(digest) != item.Digest {
				t.Fatal("canonical digest mismatch")
			}
		})
	}
}

func TestOperationFramesUseGeneratedOutputWidth(t *testing.T) {
	if OperationCommandFrameLengthBytes != 4 || OperationOutputFrameLengthBytes != 4 {
		t.Fatal("operation frame-width contract drifted")
	}
	raw, err := os.ReadFile("../../vectors/valid/operation-offer-v1.json")
	if err != nil {
		t.Fatalf("read valid vector: %v", err)
	}
	var vector struct {
		OutputChunk          json.RawMessage `json:"outputChunk"`
		CaskUninstallRequest json.RawMessage `json:"caskUninstallRequest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decode valid vector: %v", err)
	}
	chunk, err := DecodeOperationOutputChunkV1(vector.OutputChunk)
	if err != nil {
		t.Fatalf("decode output chunk: %v", err)
	}
	request, err := DecodeOperationRequestV1(vector.CaskUninstallRequest)
	if err != nil {
		t.Fatalf("decode request: %v", err)
	}
	outputFrame, err := BuildOperationBytesV1(chunk)
	if err != nil {
		t.Fatalf("build output frame: %v", err)
	}
	commandFrame, err := BuildOperationBytesV1(request)
	if err != nil {
		t.Fatalf("build command frame: %v", err)
	}
	if framePrefixV1(outputFrame, OperationOutputFrameLengthBytes) != uint64(len(OperationDomainV1)) || outputFrame[OperationOutputFrameLengthBytes] != 'b' {
		t.Fatal("output frame did not use the generated output width")
	}
	if framePrefixV1(commandFrame, OperationCommandFrameLengthBytes) != uint64(len(OperationDomainV1)) || commandFrame[OperationCommandFrameLengthBytes] != 'b' {
		t.Fatal("command frame did not use the generated command width")
	}
	if operationFrameLengthBytesV1(OperationOutputChunkV1SchemaID) != OperationOutputFrameLengthBytes || operationFrameLengthBytesV1(OperationRequestV1SchemaID) != OperationCommandFrameLengthBytes {
		t.Fatal("schema-specific generated frame width selection drifted")
	}
	unequal, err := frameOperationV1([][]byte{[]byte(OperationDomainV1)}, 2)
	if err != nil || len(unequal) != len(OperationDomainV1)+2 || framePrefixV1(unequal, 2) != uint64(len(OperationDomainV1)) {
		t.Fatal("generic operation framer did not honour an unequal supplied width")
	}
}

func framePrefixV1(frame []byte, width uint64) uint64 {
	var result uint64
	for _, value := range frame[:width] {
		result = result*256 + uint64(value)
	}
	return result
}
func decodeCanonicalOperationV1(kind string, raw []byte) (any, error) {
	switch kind {
	case "snapshot":
		return DecodeOperationTargetSnapshotV1(raw)
	case "request":
		return DecodeOperationRequestV1(raw)
	case "offer":
		return DecodeOperationOfferV1(raw)
	case "ack":
		return DecodeOperationAcknowledgementRequestV1(raw)
	case "ackReceipt":
		return DecodeOperationAcknowledgementReceiptV1(raw)
	case "start":
		return DecodeOperationStartRequestV1(raw)
	case "startReceipt":
		return DecodeOperationStartReceiptV1(raw)
	case "chunk":
		return DecodeOperationOutputChunkV1(raw)
	case "chunkReceipt":
		return DecodeOperationOutputChunkReceiptV1(raw)
	case "manifest":
		return DecodeOperationOutputManifestV1(raw)
	case "result":
		return DecodeOperationResultV1(raw)
	case "resultReceipt":
		return DecodeOperationResultReceiptV1(raw)
	case "failureRequest":
		return DecodeOperationFailureRequestV1(raw)
	case "failureReceipt":
		return DecodeOperationFailureReceiptV1(raw)
	case "journal":
		return DecodeOperationJournalRecordV1(raw)
	default:
		return nil, os.ErrInvalid
	}
}

func TestOperationOfferV1DigestVector(t *testing.T) {
	vectorRaw, err := os.ReadFile("../../vectors/valid/operation-offer-v1.json")
	if err != nil {
		t.Fatalf("read valid vector: %v", err)
	}
	var vector struct {
		Manifest                 json.RawMessage `json:"manifest"`
		OutputChunk              json.RawMessage `json:"outputChunk"`
		CaskUninstallRequest     json.RawMessage `json:"caskUninstallRequest"`
		CommandRequest           json.RawMessage `json:"commandRequest"`
		CommandOffer             json.RawMessage `json:"commandOffer"`
		CommandRequestWithTarget json.RawMessage `json:"commandRequestWithTarget"`
	}
	if err := json.Unmarshal(vectorRaw, &vector); err != nil {
		t.Fatalf("decode valid vector: %v", err)
	}
	if _, err := DecodeOperationOutputManifestV1(vector.Manifest); err != nil {
		t.Fatalf("decode standalone manifest: %v", err)
	}
	if _, err := DecodeOperationOutputChunkV1(vector.OutputChunk); err != nil {
		t.Fatalf("decode bound output chunk: %v", err)
	}
	if _, err := DecodeOperationRequestV1(vector.CaskUninstallRequest); err != nil {
		t.Fatalf("decode cask uninstall: %v", err)
	}
	if _, err := DecodeCommandRequestV1(vector.CommandRequest); err != nil {
		t.Fatalf("decode command request: %v", err)
	}
	if _, err := DecodeCommandOfferV1(vector.CommandOffer); err != nil {
		t.Fatalf("decode command offer: %v", err)
	}
	var commandOffer CommandOfferV1
	if err := json.Unmarshal(vector.CommandOffer, &commandOffer); err != nil {
		t.Fatalf("unmarshal command offer: %v", err)
	}
	commandDraft := CommandOfferDraftV1{OperationID: commandOffer.OperationID, DeliveryAttemptID: commandOffer.DeliveryAttemptID, RequestDigest: commandOffer.RequestDigest, TargetBinding: commandOffer.TargetBinding, Subcommand: commandOffer.Subcommand, Mutating: commandOffer.Mutating, Target: commandOffer.Target, Flags: commandOffer.Flags, PolicyIdentity: commandOffer.PolicyIdentity, OfferedAt: commandOffer.OfferedAt, LeaseExpiresAt: commandOffer.LeaseExpiresAt}
	builtCommandOffer, err := BuildCommandOfferV1(commandDraft)
	if err != nil || builtCommandOffer.OfferDigest != commandOffer.OfferDigest || !VerifyCommandOfferDigestV1(builtCommandOffer) {
		t.Fatal("builder did not construct the exact command offer")
	}
	if _, err := DecodeCommandRequestV1(vector.CommandRequestWithTarget); err != nil {
		t.Fatalf("decode command request with target: %v", err)
	}
	digest := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	draft := OperationOfferDraftV1{
		OperationID: "11111111-1111-4111-8111-111111111111", DeliveryAttemptID: "22222222-2222-4222-8222-222222222222", RequestDigest: digest,
		TargetBinding: TargetBindingV1{EndpointID: "33333333-3333-4333-8333-333333333333", DeviceKeyID: "44444444-4444-4444-8444-444444444444", DeviceKeyFingerprint: digest, AuthorityVersion: 1},
		Operation:     HomebrewPolicyOperationV1Install, Target: HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}, PolicyIdentity: PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: digest}, OfferedAt: 1, LeaseExpiresAt: 2,
	}
	offer, err := BuildOperationOfferV1(draft)
	if err != nil || offer.OfferDigest != "Qq0cLbg2jxZVnKnK-PpX_ALzPqQbwwu0jZ2ePEjbh-E" {
		t.Fatal("builder did not construct the exact offer")
	}
	if hash, err := HashOperationOfferV1(draft); err != nil || EncodeOperationDigestV1(hash) != offer.OfferDigest {
		t.Fatal("draft hash did not match constructed offer")
	}
	if !VerifyOperationOfferDigestV1(offer) {
		t.Fatal("offer digest did not match cross-language vector")
	}
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatalf("marshal offer: %v", err)
	}
	if _, err := DecodeOperationOfferV1(raw); err != nil {
		t.Fatalf("decode offer: %v", err)
	}
	wrongDigest := offer
	wrongDigest.OfferDigest = digest
	wrongRaw, err := json.Marshal(wrongDigest)
	if err != nil {
		t.Fatalf("marshal mismatched offer: %v", err)
	}
	if _, err := DecodeOperationOfferV1(wrongRaw); err == nil {
		t.Fatal("mismatched offer digest was accepted")
	}
	caskInstall := offer
	caskInstall.Target = HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Cask, Identity: "homebrew/cask/firefox"}
	caskInstall.OfferDigest = digest
	caskRaw, err := json.Marshal(caskInstall)
	if err != nil {
		t.Fatalf("marshal cask install: %v", err)
	}
	if _, err := DecodeOperationOfferV1(caskRaw); err == nil {
		t.Fatal("cask install was accepted")
	}
	if _, err := DecodeOperationOfferV1(append([]byte(`{"schemaId":"x","schemaId":"y",`), raw[1:]...)); err == nil {
		t.Fatal("duplicate operation key was accepted")
	}
}

func TestCommandResultV1VectorsAndContainmentEvidenceRejection(t *testing.T) {
	validRaw, err := os.ReadFile("../../vectors/valid/command-result-v1.json")
	if err != nil {
		t.Fatalf("read valid command result vector: %v", err)
	}
	var valid struct {
		Result  json.RawMessage `json:"result"`
		Receipt json.RawMessage `json:"receipt"`
	}
	if err := json.Unmarshal(validRaw, &valid); err != nil {
		t.Fatalf("decode valid command result vector: %v", err)
	}
	result, err := DecodeCommandResultV1(valid.Result)
	if err != nil {
		t.Fatalf("decode command result: %v", err)
	}
	if result.ExitStatus != OperationCommandExitStatusMaximum {
		t.Fatalf("exit status bound drifted: got %d want %d", result.ExitStatus, OperationCommandExitStatusMaximum)
	}
	if _, err := DecodeCommandResultReceiptV1(valid.Receipt); err != nil {
		t.Fatalf("decode command result receipt: %v", err)
	}

	invalidRaw, err := os.ReadFile("../../vectors/invalid/command-result-v1.json")
	if err != nil {
		t.Fatalf("read invalid command result vectors: %v", err)
	}
	var invalid struct {
		Cases []struct {
			Type   string          `json:"type"`
			Reason string          `json:"reason"`
			Value  json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(invalidRaw, &invalid); err != nil {
		t.Fatalf("decode invalid command result vectors: %v", err)
	}
	for _, item := range invalid.Cases {
		t.Run(item.Reason, func(t *testing.T) {
			var err error
			if item.Type == "commandResult" {
				_, err = DecodeCommandResultV1(item.Value)
			} else {
				_, err = DecodeCommandResultReceiptV1(item.Value)
			}
			if err == nil {
				t.Fatal("accepted invalid command result vector")
			}
		})
	}
}

func TestEverySharedSemanticInvalidOperationMessageIsRejected(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/invalid/operation-v1.json")
	if err != nil {
		t.Fatalf("read invalid vectors: %v", err)
	}
	var corpus struct {
		Cases []struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("decode invalid vectors: %v", err)
	}
	for _, item := range corpus.Cases {
		t.Run(item.Type, func(t *testing.T) {
			if err := decodeInvalidOperationV1(item.Type, item.Value); err == nil {
				t.Fatal("accepted shared semantic invalid vector")
			}
		})
	}
}
func decodeInvalidOperationV1(kind string, raw []byte) error {
	switch kind {
	case "snapshot":
		_, err := DecodeOperationTargetSnapshotV1(raw)
		return err
	case "request":
		_, err := DecodeOperationRequestV1(raw)
		return err
	case "commandRequest":
		_, err := DecodeCommandRequestV1(raw)
		return err
	case "commandOffer":
		_, err := DecodeCommandOfferV1(raw)
		return err
	case "offer":
		_, err := DecodeOperationOfferV1(raw)
		return err
	case "ack":
		_, err := DecodeOperationAcknowledgementRequestV1(raw)
		return err
	case "ackReceipt":
		_, err := DecodeOperationAcknowledgementReceiptV1(raw)
		return err
	case "start":
		_, err := DecodeOperationStartRequestV1(raw)
		return err
	case "startReceipt":
		_, err := DecodeOperationStartReceiptV1(raw)
		return err
	case "chunk":
		_, err := DecodeOperationOutputChunkV1(raw)
		return err
	case "chunkReceipt":
		_, err := DecodeOperationOutputChunkReceiptV1(raw)
		return err
	case "manifest":
		_, err := DecodeOperationOutputManifestV1(raw)
		return err
	case "result":
		_, err := DecodeOperationResultV1(raw)
		return err
	case "resultReceipt":
		_, err := DecodeOperationResultReceiptV1(raw)
		return err
	case "failureRequest":
		_, err := DecodeOperationFailureRequestV1(raw)
		return err
	case "failureReceipt":
		_, err := DecodeOperationFailureReceiptV1(raw)
		return err
	case "journal":
		_, err := DecodeOperationJournalRecordV1(raw)
		return err
	default:
		return os.ErrInvalid
	}
}

// The cask upgrade contract, both halves. Lifting the gate is only half the
// change: without the forbidding half a formula operation could carry a policy
// nobody reads, and without the requiring half a cask upgrade would acquire a
// silent default at whichever consumer decided first.
func TestCaskUpgradeCarriesAnExplicitSelfUpdatingPolicy(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/operation-offer-v1.json")
	if err != nil {
		t.Fatalf("read valid vector: %v", err)
	}
	var vector struct {
		CaskUpgradeRequest json.RawMessage `json:"caskUpgradeRequest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decode valid vector: %v", err)
	}
	request, err := DecodeOperationRequestV1(vector.CaskUpgradeRequest)
	if err != nil {
		t.Fatalf("decode cask upgrade request: %v", err)
	}
	if request.Operation != HomebrewPolicyOperationV1Upgrade || request.Target.Kind != HomebrewPackageKindV1Cask {
		t.Fatalf("request = %+v", request)
	}
	if request.CaskUpgradePolicy == nil || *request.CaskUpgradePolicy != HomebrewCaskUpgradePolicyV1IncludeSelfUpdating {
		t.Fatalf("caskUpgradePolicy = %v", request.CaskUpgradePolicy)
	}
	encoded, err := BuildOperationBytesV1(request)
	if err != nil {
		t.Fatalf("re-encode cask upgrade request: %v", err)
	}
	if !bytes.Contains(encoded, []byte(`"caskUpgradePolicy":"include-self-updating"`)) {
		t.Fatalf("the policy did not survive the canonical encoding: %s", encoded)
	}

	// The policy is inside the offer digest preimage, so two offers that differ
	// only in it are different instructions to the endpoint.
	draft := OperationOfferDraftV1{
		OperationID:       "11111111-1111-4111-8111-111111111111",
		DeliveryAttemptID: "22222222-2222-4222-8222-222222222222",
		RequestDigest:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		TargetBinding: TargetBindingV1{
			EndpointID:           "33333333-3333-4333-8333-333333333333",
			DeviceKeyID:          "44444444-4444-4444-8444-444444444444",
			DeviceKeyFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			AuthorityVersion:     1,
		},
		Operation:      HomebrewPolicyOperationV1Upgrade,
		Target:         HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Cask, Identity: "homebrew/cask/firefox"},
		PolicyIdentity: PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		OfferedAt:      1,
		LeaseExpiresAt: 2,
	}
	if _, err := BuildOperationOfferV1(draft); err == nil {
		t.Fatal("a cask upgrade offer was built without a policy")
	}
	skip, greedy := HomebrewCaskUpgradePolicyV1SkipSelfUpdating, HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	conservative, greedyDraft := draft, draft
	conservative.CaskUpgradePolicy, greedyDraft.CaskUpgradePolicy = &skip, &greedy
	first, err := BuildOperationOfferV1(conservative)
	if err != nil {
		t.Fatalf("build conservative offer: %v", err)
	}
	second, err := BuildOperationOfferV1(greedyDraft)
	if err != nil {
		t.Fatalf("build greedy offer: %v", err)
	}
	if first.OfferDigest == second.OfferDigest {
		t.Fatal("the self-updating policy is outside the offer digest preimage")
	}

	// A formula operation may not carry one at all.
	formula := conservative
	formula.Target = HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}
	if _, err := BuildOperationOfferV1(formula); err == nil {
		t.Fatal("a formula upgrade carried a cask upgrade policy")
	}
	uninstall := conservative
	uninstall.Operation = HomebrewPolicyOperationV1Uninstall
	if _, err := BuildOperationOfferV1(uninstall); err == nil {
		t.Fatal("a cask uninstall carried a cask upgrade policy")
	}
	install := draft
	install.Operation = HomebrewPolicyOperationV1Install
	if _, err := BuildOperationOfferV1(install); err == nil {
		t.Fatal("cask install is no longer refused")
	}
}
