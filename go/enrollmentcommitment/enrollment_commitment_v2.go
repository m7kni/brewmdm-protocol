package enrollmentcommitment

import (
	"encoding/json"
	"slices"
)

// SignedEnvelopeV2 adds a custody declaration to the common commitment fields.
// A signature binds the declaration; it does not attest to the custody mechanism.
type SignedEnvelopeV2 struct {
	SignedEnvelope
	DeviceIdentityCustody string `json:"deviceIdentityCustody"`
}

type ChallengeV2 struct {
	MessageType string `json:"messageType"`
	SignedEnvelopeV2
}

type SubmissionV2 struct {
	Submission
	DeviceIdentityCustody string `json:"deviceIdentityCustody"`
}

// The custody frame follows the platform frame in the shared field order.
const custodyFrameIndex = 11

// BuildSignedBytesV2 builds only the v2 signing preimage.
func BuildSignedBytesV2(value SignedEnvelopeV2) ([]byte, error) {
	if !validEnvelopeV2(value) {
		return nil, ErrInvalidProtocol
	}
	return frame(slices.Insert(envelopeFrames(value.SignedEnvelope), custodyFrameIndex, []byte(value.DeviceIdentityCustody)))
}

// ParseSignedBytesV2 refuses non-v2 preimages and does not retry as v1.
func ParseSignedBytesV2(raw []byte) (SignedEnvelopeV2, error) {
	values, err := parseBoundedFrames(raw, DeviceEnrollmentCommitmentV2SignedFrames)
	if err != nil || len(values) != DeviceEnrollmentCommitmentV2SignedFrames || string(values[0]) != DeviceEnrollmentCommitmentV1Domain || len(values[1]) != 1 || values[1][0] != DeviceEnrollmentCommitmentV2ProtocolVersion {
		return SignedEnvelopeV2{}, ErrInvalidProtocol
	}
	custody := string(values[custodyFrameIndex])
	envelope, err := envelopeFromFrames(slices.Delete(values, custodyFrameIndex, custodyFrameIndex+1))
	value := SignedEnvelopeV2{SignedEnvelope: envelope, DeviceIdentityCustody: custody}
	if err != nil || !validEnvelopeV2(value) {
		return SignedEnvelopeV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func VerifySignatureV2(publicKey, signature string, envelope SignedEnvelopeV2) (bool, error) {
	message, err := BuildSignedBytesV2(envelope)
	if err != nil {
		return false, err
	}
	return verifyFramedSignature(publicKey, signature, message)
}

func DecodeChallengeTransportV2(raw []byte) (ChallengeV2, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "messageType", "protocolVersion", "instanceId", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "deviceIdentityCustody", "homebrewPrefix", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest") || object["issuedAt"] == nil {
		return ChallengeV2{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var value ChallengeV2
	if json.Unmarshal(encoded, &value) != nil || value.MessageType != "enrollment-commitment-challenge" || !validEnvelopeV2(value.SignedEnvelopeV2) {
		return ChallengeV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeSubmissionTransportV2(raw []byte) (SubmissionV2, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "deviceIdentityCustody", "homebrewPrefix", "bodyDigest", "signature") {
		return SubmissionV2{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var value SubmissionV2
	if json.Unmarshal(encoded, &value) != nil || value.ProtocolVersion != DeviceEnrollmentCommitmentV2ProtocolVersion || !validTripleV2(value.Platform, value.DeviceIdentityCustody, value.HomebrewPrefix) || !validSubmissionFields(value.Submission) {
		return SubmissionV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func validEnvelopeV2(value SignedEnvelopeV2) bool {
	return value.ProtocolVersion == DeviceEnrollmentCommitmentV2ProtocolVersion &&
		validTripleV2(value.Platform, value.DeviceIdentityCustody, value.HomebrewPrefix) &&
		validEnvelopeFields(value.SignedEnvelope)
}

func validTripleV2(platform, custody, prefix string) bool {
	return len(custody) <= DeviceEnrollmentCommitmentV2DeviceIdentityCustodyUtf8Bytes &&
		uint64(len(prefix)) <= DeviceEnrollmentCommitmentV1HomebrewPrefixUtf8Bytes &&
		matchesCommitmentV2Row(platform, custody, prefix)
}
