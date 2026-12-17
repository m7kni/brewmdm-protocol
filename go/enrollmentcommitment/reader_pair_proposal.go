package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
)

const (
	// DeviceEnrollmentReaderPairProposalV1SchemaID is part of the digested proposal bytes.
	DeviceEnrollmentReaderPairProposalV1SchemaID = "urn:brewmdm:protocol:device-enrollment-reader-pair-proposal:v1"
	readerPairPlatform                           = "macos"
	readerPairHomebrewPrefix                     = "/opt/homebrew"
	nilReaderPairUUID                            = "00000000-0000-0000-0000-000000000000"
)

// ReaderPairProposal holds the six UUIDs carried by the paired proposal. The
// other three wire members are fixed literals and are emitted by the encoder.
type ReaderPairProposal struct {
	AuthenticationGeneration string `json:"authenticationGeneration"`
	ClaimID                  string `json:"claimId"`
	DeviceID                 string `json:"deviceId"`
	EnrolmentID              string `json:"enrolmentId"`
	InstanceID               string `json:"instanceId"`
	KeyID                    string `json:"keyId"`
}

// EncodePairedProposal encodes the one byte representation of a paired proposal.
func EncodePairedProposal(value ReaderPairProposal) ([]byte, error) {
	for _, id := range []string{value.AuthenticationGeneration, value.ClaimID, value.DeviceID, value.EnrolmentID, value.InstanceID, value.KeyID} {
		if _, err := decodeUUID(id); err != nil || id == nilReaderPairUUID {
			return nil, ErrInvalidProtocol
		}
	}
	if !validPlatformPrefix(readerPairPlatform, readerPairHomebrewPrefix) {
		return nil, ErrInvalidProtocol
	}
	// The only interpolated values are validated ASCII UUIDs and fixed literals.
	raw := []byte(`{"authenticationGeneration":"` + value.AuthenticationGeneration +
		`","claimId":"` + value.ClaimID +
		`","deviceId":"` + value.DeviceID +
		`","enrolmentId":"` + value.EnrolmentID +
		`","homebrewPrefix":"` + readerPairHomebrewPrefix +
		`","instanceId":"` + value.InstanceID +
		`","keyId":"` + value.KeyID +
		`","platform":"` + readerPairPlatform +
		`","schemaId":"` + DeviceEnrollmentReaderPairProposalV1SchemaID + `"}`)
	if uint64(len(raw)) > DeviceEnrollmentCommitmentV1IngressBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// DecodePairedProposal accepts only the exact canonical paired bytes. It does
// not accept either ordinary proposal revision or fall back to one.
func DecodePairedProposal(raw []byte) (ReaderPairProposal, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "authenticationGeneration", "claimId", "deviceId", "enrolmentId",
		"homebrewPrefix", "instanceId", "keyId", "platform", "schemaId") {
		return ReaderPairProposal{}, ErrInvalidProtocol
	}
	text := func(key string) string {
		value, _ := object[key].(string)
		return value
	}
	value := ReaderPairProposal{
		AuthenticationGeneration: text("authenticationGeneration"), ClaimID: text("claimId"),
		DeviceID: text("deviceId"), EnrolmentID: text("enrolmentId"),
		InstanceID: text("instanceId"), KeyID: text("keyId"),
	}
	canonical, err := EncodePairedProposal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ReaderPairProposal{}, ErrInvalidProtocol
	}
	return value, nil
}

// PairedProposalDigest validates the proposal and hashes the original bytes.
func PairedProposalDigest(raw []byte) (string, error) {
	if _, err := DecodePairedProposal(raw); err != nil {
		return "", err
	}
	return pairedProposalDigest(raw), nil
}

func pairedProposalDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// MatchPairedCommitment compares the proposal with independently held UUIDs
// and the v1 signed envelope. It does not check a signature, a live challenge,
// staging, installation or authority. Call only in an explicitly paired context.
func MatchPairedCommitment(raw []byte, envelope SignedEnvelope, expected ReaderPairProposal) error {
	proposal, err := DecodePairedProposal(raw)
	if err != nil || proposal != expected || !validEnvelope(envelope) ||
		envelope.ExpectedPolicyKeyEpoch == nil ||
		envelope.InstanceID != proposal.InstanceID || envelope.DeviceID != proposal.DeviceID || envelope.KeyID != proposal.KeyID ||
		envelope.Platform != readerPairPlatform || envelope.HomebrewPrefix != readerPairHomebrewPrefix ||
		envelope.BodyDigest != pairedProposalDigest(raw) {
		return ErrInvalidProtocol
	}
	return nil
}
