package enrollmentcommitment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// DeviceEnrollmentBindingV5Domain is the first signed frame of a local binding.
const DeviceEnrollmentBindingV5Domain = "brewmdm.enrollment-binding"

// BindingContextV5 is what a client knows without reading its binding: the
// server origin in its local configuration, and the platform and custody it was
// built for.
type BindingContextV5 struct {
	Origin                string
	Platform              string
	DeviceIdentityCustody string
}

// NewBindingV5 builds the binding for a completed claim. It refuses a receipt
// that does not match the held claim, so no caller can bind an unchecked one.
// publicKey is the device key that signed the commitment.
func NewBindingV5(origin, approvalSource, publicKey string, held HeldClaimV2, receipt ReceiptV2) (BindingV5, error) {
	if err := RequireReceiptMatchesClaimV2(held, receipt); err != nil {
		return BindingV5{}, err
	}
	fingerprint, err := deviceKeyFingerprint(publicKey)
	if err != nil {
		return BindingV5{}, err
	}
	value := BindingV5{
		ProtocolVersion:        DeviceEnrollmentBindingV5ProtocolVersion,
		Origin:                 origin,
		InstanceID:             receipt.InstanceID,
		ClaimID:                receipt.ClaimID,
		DeviceID:               receipt.DeviceID,
		KeyID:                  receipt.KeyID,
		DeviceKeyFingerprint:   fingerprint,
		DeviceAuthorityVersion: receipt.DeviceAuthorityVersion,
		ExpectedPolicyKeyEpoch: receipt.ExpectedPolicyKeyEpoch,
		Platform:               receipt.Platform,
		DeviceIdentityCustody:  receipt.DeviceIdentityCustody,
		HomebrewPrefix:         receipt.HomebrewPrefix,
		ApprovalSource:         approvalSource,
	}
	if !validBindingV5(value) {
		return BindingV5{}, ErrInvalidProtocol
	}
	return value, nil
}

// BuildBindingSignedBytesV5 returns the bytes the device key signs.
func BuildBindingSignedBytesV5(value BindingV5) ([]byte, error) {
	if !validBindingV5(value) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	claim, _ := decodeUUID(value.ClaimID)
	device, _ := decodeUUID(value.DeviceID)
	key, _ := decodeUUID(value.KeyID)
	fingerprint, _ := decodeBase64(value.DeviceKeyFingerprint, DeviceEnrollmentCommitmentV1DigestBytes)
	authority, _ := unsigned64(value.DeviceAuthorityVersion)
	epoch := []byte{}
	if value.ExpectedPolicyKeyEpoch != nil {
		epoch, _ = unsigned64(*value.ExpectedPolicyKeyEpoch)
	}
	return frame([][]byte{
		[]byte(DeviceEnrollmentBindingV5Domain), {value.ProtocolVersion}, []byte(value.Origin),
		instance, claim, device, key, fingerprint, authority, epoch,
		[]byte(value.Platform), []byte(value.DeviceIdentityCustody), []byte(value.HomebrewPrefix), []byte(value.ApprovalSource),
	})
}

// ParseBindingSignedBytesV5 accepts only the v5 layout. A signer that admits
// bindings uses it to check the bytes before it signs them.
func ParseBindingSignedBytesV5(raw []byte) (BindingV5, error) {
	values, err := parseBoundedFrames(raw, DeviceEnrollmentBindingV5SignedFrames)
	if err != nil || len(values) != DeviceEnrollmentBindingV5SignedFrames ||
		string(values[0]) != DeviceEnrollmentBindingV5Domain || len(values[1]) != 1 {
		return BindingV5{}, ErrInvalidProtocol
	}
	var ids [4]string
	for index := range ids {
		if ids[index], err = encodeUUID(values[3+index]); err != nil {
			return BindingV5{}, ErrInvalidProtocol
		}
	}
	fingerprint, err := encodeBase64(values[7], DeviceEnrollmentCommitmentV1DigestBytes)
	if err != nil {
		return BindingV5{}, ErrInvalidProtocol
	}
	authority, err := readUnsigned64(values[8])
	if err != nil {
		return BindingV5{}, ErrInvalidProtocol
	}
	var epoch *uint64
	if len(values[9]) != 0 {
		decoded, err := readUnsigned64(values[9])
		if err != nil {
			return BindingV5{}, ErrInvalidProtocol
		}
		epoch = &decoded
	}
	value := BindingV5{
		ProtocolVersion: values[1][0], Origin: string(values[2]),
		InstanceID: ids[0], ClaimID: ids[1], DeviceID: ids[2], KeyID: ids[3],
		DeviceKeyFingerprint: fingerprint, DeviceAuthorityVersion: authority, ExpectedPolicyKeyEpoch: epoch,
		Platform: string(values[10]), DeviceIdentityCustody: string(values[11]),
		HomebrewPrefix: string(values[12]), ApprovalSource: string(values[13]),
	}
	if !validBindingV5(value) {
		return BindingV5{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeBindingRecordV5 returns the stored record: the signed bytes, then the
// raw signature. It refuses a signature that publicKey does not verify.
func EncodeBindingRecordV5(value BindingV5, publicKey, signature string) ([]byte, error) {
	signed, err := BuildBindingSignedBytesV5(value)
	if err != nil {
		return nil, err
	}
	if err := requireBindingKey(value, publicKey, signature, signed); err != nil {
		return nil, err
	}
	rawSignature, err := decodeBase64(signature, DeviceEnrollmentCommitmentV1SignatureBytes)
	if err != nil {
		return nil, err
	}
	return append(signed, rawSignature...), nil
}

// OpenBindingRecordV5 reads a stored record back. publicKey must come from the
// device's key custodian at the time of the read, and context from the client
// itself. Nothing in the record is usable unless this returns without an error.
func OpenBindingRecordV5(raw []byte, publicKey string, context BindingContextV5) (BindingV5, error) {
	signatureBytes := int(DeviceEnrollmentCommitmentV1SignatureBytes)
	if len(raw) > DeviceEnrollmentBindingV5RecordBytes || len(raw) <= signatureBytes {
		return BindingV5{}, ErrInvalidProtocol
	}
	signed, rawSignature := raw[:len(raw)-signatureBytes], raw[len(raw)-signatureBytes:]
	value, err := ParseBindingSignedBytesV5(signed)
	if err != nil {
		return BindingV5{}, err
	}
	signature, err := encodeBase64(rawSignature, DeviceEnrollmentCommitmentV1SignatureBytes)
	if err != nil {
		return BindingV5{}, err
	}
	if err := requireBindingKey(value, publicKey, signature, signed); err != nil {
		return BindingV5{}, err
	}
	if value.Origin != context.Origin || value.Platform != context.Platform || value.DeviceIdentityCustody != context.DeviceIdentityCustody {
		return BindingV5{}, ErrInvalidProtocol
	}
	return value, nil
}

func requireBindingKey(value BindingV5, publicKey, signature string, signed []byte) error {
	fingerprint, err := deviceKeyFingerprint(publicKey)
	if err != nil || fingerprint != value.DeviceKeyFingerprint {
		return ErrInvalidProtocol
	}
	if verified, err := verifyFramedSignature(publicKey, signature, signed); err != nil || !verified {
		return ErrInvalidProtocol
	}
	return nil
}

func deviceKeyFingerprint(publicKey string) (string, error) {
	raw, err := decodeBase64(publicKey, DeviceEnrollmentCommitmentV1PublicKeyBytes)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw); err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(raw)
	return encodeBase64(digest[:], DeviceEnrollmentCommitmentV1DigestBytes)
}

func validBindingV5(value BindingV5) bool {
	if value.ProtocolVersion != DeviceEnrollmentBindingV5ProtocolVersion ||
		!protocol.IsCanonicalHTTPSOriginV2(value.Origin) ||
		!validPolicyVersions(value.DeviceAuthorityVersion, value.ExpectedPolicyKeyEpoch) ||
		!validTripleV2(value.Platform, value.DeviceIdentityCustody, value.HomebrewPrefix) ||
		(value.ApprovalSource != ApprovalSourceInteractiveV5 && value.ApprovalSource != ApprovalSourcePreauthorizedV5) ||
		validUUIDs(value.InstanceID, value.ClaimID, value.DeviceID, value.KeyID) != nil {
		return false
	}
	_, err := decodeBase64(value.DeviceKeyFingerprint, DeviceEnrollmentCommitmentV1DigestBytes)
	return err == nil
}
