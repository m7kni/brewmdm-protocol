package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
)

// ActiveEffectivePolicyTrust holds the expected coordinates and the active key
// from the caller's verified, policy-purpose trust chain. Never derive this
// context from the incoming envelope. It does not assert a live enrolment.
type ActiveEffectivePolicyTrust struct {
	InstanceID      string
	DeviceID        string
	SigningKeyEpoch uint64
	PublicKey       string
}

func canonicalReaderPolicyPayload[P any](payload P) ([]byte, error) {
	var output strings.Builder
	if !appendCanonicalPolicyValueV4(&output, reflect.ValueOf(payload)) || uint64(output.Len()) > effectivePolicyCanonicalPayloadBytes {
		return nil, ErrInvalidProtocol
	}
	raw := []byte(output.String())
	if (&jsonPreflight{raw: raw, plainMemberNames: true, canonicalUnsignedNumbers: true}).run() != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func bindReaderPolicyPayload[P any](value effectivePolicyReaderBundle[P], schema string, version uint64, payload []byte) error {
	envelope := EffectivePolicySignedEnvelopeV2{
		InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision,
		EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt,
		CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength,
	}
	if value.SchemaID != schema || value.ProtocolVersion != version || !validSignedEnvelope(envelope) || uint64(len(payload)) != value.CanonicalPayloadLength {
		return ErrInvalidProtocol
	}
	digest := sha256.Sum256(payload)
	if value.CanonicalPayloadSHA256 != encodeBase64URL(digest[:]) {
		return ErrInvalidProtocol
	}
	return nil
}

// Only call after binding the complete payload to the validated wire envelope.
func readerPolicySignedBytes[P any](value effectivePolicyReaderBundle[P]) ([]byte, error) {
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{
		[]byte(effectivePolicyDomainV2), {byte(value.ProtocolVersion)}, instance, device,
		unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision), unsigned64(value.SigningKeyEpoch),
		unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength),
	})
}

func encodeReaderPolicyTransport[P any](value effectivePolicyReaderBundle[P], payload []byte) ([]byte, error) {
	// The private tap, projection, expiring script and combined readers use one active signature.
	if len(value.Signatures) != 1 || !validSignatures(value.Signatures, value.SigningKeyEpoch) {
		return nil, ErrInvalidProtocol
	}
	return encodeReaderPolicyWire(value, payload)
}

func budgetReaderPolicyForSigning[P any](value effectivePolicyReaderBundle[P], payload []byte) error {
	if len(value.Signatures) != 0 {
		_, err := encodeReaderPolicyTransport(value, payload)
		return err
	}
	// Account for exactly the final signature's wire size and nodes before
	// signing. This shape is used only for budgeting, never returned or signed.
	value.Signatures = []EffectivePolicySignatureV2{{Epoch: value.SigningKeyEpoch, Signature: strings.Repeat("A", int(effectivePolicyP1363SignatureTextBytes))}}
	_, err := encodeReaderPolicyWire(value, payload)
	return err
}

func encodeReaderPolicyWire[P any](value effectivePolicyReaderBundle[P], payload []byte) ([]byte, error) {
	type envelope effectivePolicyReaderBundle[P]
	wire := struct {
		Payload json.RawMessage `json:"payload"`
		*envelope
	}{Payload: payload, envelope: (*envelope)(&value)}
	return encodeReaderEvidenceJSON(wire)
}

func encodeReaderEvidenceJSON(wire any) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(wire) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := output.Bytes()[:output.Len()-1]
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes || (&jsonPreflight{raw: raw, plainMemberNames: true, canonicalUnsignedNumbers: true}).run() != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// Derive an identity only after validating and verifying the sole active signature.
func authenticateReaderPolicy[P any](value effectivePolicyReaderBundle[P], trust ActiveEffectivePolicyTrust) (PolicyIdentityV1, error) {
	if value.InstanceID != trust.InstanceID || value.DeviceID != trust.DeviceID || value.SigningKeyEpoch != trust.SigningKeyEpoch ||
		len(value.Signatures) != 1 || !validSignatures(value.Signatures, trust.SigningKeyEpoch) {
		return PolicyIdentityV1{}, ErrInvalidProtocol
	}
	signed, err := readerPolicySignedBytes(value)
	if err != nil {
		return PolicyIdentityV1{}, err
	}
	if verified, err := verifySignature(trust.PublicKey, value.Signatures[0].Signature, signed); err != nil || !verified {
		return PolicyIdentityV1{}, ErrInvalidProtocol
	}
	// Fixed fields in wire order, no whitespace. All signature characters are base64url.
	signatures, err := json.Marshal(value.Signatures)
	if err != nil {
		return PolicyIdentityV1{}, ErrInvalidProtocol
	}
	digest := sha256.Sum256(append(signed, signatures...))
	return PolicyIdentityV1{EffectiveRevision: value.EffectiveRevision, AuthenticatedEnvelopeDigest: encodeBase64URL(digest[:])}, nil
}
