package protocol

import (
	"crypto/sha256"
	"regexp"
	"strings"
)

var canonicalOriginPattern = regexp.MustCompile(strings.Replace(policyTrustBootstrapCanonicalOriginPattern, "(?!443$)", "", 1))

const (
	policyTrustBootstrapDomainV2       = "brewmdm.policy-trust-bootstrap"
	policyTrustTransitionDomainV2      = "brewmdm.policy-trust-transition"
	policyTrustTransitionProofDomainV2 = "brewmdm.policy-trust-transition-proof"
)

func DecodePolicyTrustBootstrapTransportV2(raw []byte) (PolicyTrustBootstrapV2, error) {
	var value PolicyTrustBootstrapV2
	if err := decodeStrictJSON(raw, &value); err != nil || !validBootstrap(value) {
		return PolicyTrustBootstrapV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodePolicyTrustTransitionTransportV2(raw []byte) (PolicyTrustTransitionV2, error) {
	var value PolicyTrustTransitionV2
	if err := decodeStrictJSON(raw, &value); err != nil || !validTransition(value) {
		return PolicyTrustTransitionV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func BuildPolicyTrustBootstrapSignedBytesV2(value PolicyTrustBootstrapV2) ([]byte, error) {
	if !validBootstrapFields(value) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	fingerprint, _ := decodeBase64URL32(value.DeviceKeyFingerprint)
	key, _ := decodeP256PublicKey(value.PolicyRootPublicKey)
	rootFingerprint, _ := decodeBase64URL32(value.PolicyRootFingerprint)
	return concatenateFrames([][]byte{[]byte(policyTrustBootstrapDomainV2), {policyTrustBootstrapProtocolVersionV2}, instance, device, fingerprint, unsigned64(value.DeviceAuthorityVersion), []byte(value.CanonicalOrigin), unsigned64(value.PolicyKeyEpoch), key, rootFingerprint})
}

// VerifyPolicyTrustBootstrapSignatureV2 verifies only the self-signature, not
// enrollment context authority. Callers must independently compare the instance,
// device, device key, authority version, canonical API origin and policy epoch.
func VerifyPolicyTrustBootstrapSignatureV2(value PolicyTrustBootstrapV2) (bool, error) {
	bytes, err := BuildPolicyTrustBootstrapSignedBytesV2(value)
	if err != nil || !validBootstrap(value) {
		return false, ErrInvalidProtocol
	}
	return verifySignature(value.PolicyRootPublicKey, value.Signature, bytes)
}

func BuildPolicyTrustTransitionSignedBytesV2(value PolicyTrustTransitionV2) ([]byte, error) {
	return buildTransition(policyTrustTransitionDomainV2, value)
}
func BuildPolicyTrustTransitionNewKeyProofBytesV2(value PolicyTrustTransitionV2) ([]byte, error) {
	return buildTransition(policyTrustTransitionProofDomainV2, value)
}

func buildTransition(domain string, value PolicyTrustTransitionV2) ([]byte, error) {
	if !validTransitionFields(value) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	current, _ := decodeBase64URL32(value.CurrentKeyFingerprint)
	next, _ := decodeP256PublicKey(value.NextPolicyRootPublicKey)
	fingerprint, _ := decodeBase64URL32(value.NextKeyFingerprint)
	return concatenateFrames([][]byte{[]byte(domain), {policyTrustTransitionProtocolVersionV2}, instance, unsigned64(value.CurrentKeyEpoch), current, unsigned64(value.NextKeyEpoch), next, fingerprint, []byte(value.SchemaRevision)})
}

func VerifyPolicyTrustTransitionV2(currentPolicyRootPublicKey string, value PolicyTrustTransitionV2) (bool, error) {
	if !validTransition(value) {
		return false, ErrInvalidProtocol
	}
	fingerprint, err := ComputePolicyKeyFingerprintV2(currentPolicyRootPublicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	if fingerprint != value.CurrentKeyFingerprint {
		return false, nil
	}
	root, err := BuildPolicyTrustTransitionSignedBytesV2(value)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	verified, err := verifySignature(currentPolicyRootPublicKey, value.RootSignature, root)
	if err != nil || !verified {
		return verified, err
	}
	proof, err := BuildPolicyTrustTransitionNewKeyProofBytesV2(value)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(value.NextPolicyRootPublicKey, value.NewKeyProof, proof)
}

func ComputePolicyKeyFingerprintV2(publicKey string) (string, error) {
	raw, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	digest := sha256.Sum256(raw)
	return encodeBase64URL(digest[:]), nil
}

func validBootstrap(value PolicyTrustBootstrapV2) bool {
	return validBootstrapFields(value) && func() bool { _, err := decodeP1363Signature(value.Signature); return err == nil }()
}
func validBootstrapFields(value PolicyTrustBootstrapV2) bool {
	if value.SchemaID != policyTrustBootstrapSchemaIDV2 || value.ProtocolVersion != policyTrustBootstrapProtocolVersionV2 {
		return false
	}
	_, a := decodeUUID(value.InstanceID)
	_, b := decodeUUID(value.DeviceID)
	_, c := decodeBase64URL32(value.DeviceKeyFingerprint)
	_, d := decodeP256PublicKey(value.PolicyRootPublicKey)
	_, e := decodeBase64URL32(value.PolicyRootFingerprint)
	fingerprint, err := ComputePolicyKeyFingerprintV2(value.PolicyRootPublicKey)
	return a == nil && b == nil && c == nil && d == nil && e == nil && err == nil && safe(value.DeviceAuthorityVersion) && safe(value.PolicyKeyEpoch) && IsCanonicalHTTPSOriginV2(value.CanonicalOrigin) && fingerprint == value.PolicyRootFingerprint
}
func validTransition(value PolicyTrustTransitionV2) bool {
	if !validTransitionFields(value) {
		return false
	}
	_, root := decodeP1363Signature(value.RootSignature)
	_, proof := decodeP1363Signature(value.NewKeyProof)
	return root == nil && proof == nil
}
func validTransitionFields(value PolicyTrustTransitionV2) bool {
	if value.SchemaID != policyTrustTransitionSchemaIDV2 || value.ProtocolVersion != policyTrustTransitionProtocolVersionV2 || value.SchemaRevision != policyTrustTransitionSchemaRevisionV2 || !safe(value.CurrentKeyEpoch) || !safe(value.NextKeyEpoch) || value.NextKeyEpoch != value.CurrentKeyEpoch+1 {
		return false
	}
	_, a := decodeUUID(value.InstanceID)
	_, b := decodeBase64URL32(value.CurrentKeyFingerprint)
	_, c := decodeP256PublicKey(value.NextPolicyRootPublicKey)
	_, d := decodeBase64URL32(value.NextKeyFingerprint)
	fingerprint, err := ComputePolicyKeyFingerprintV2(value.NextPolicyRootPublicKey)
	return a == nil && b == nil && c == nil && d == nil && err == nil && value.CurrentKeyFingerprint != value.NextKeyFingerprint && fingerprint == value.NextKeyFingerprint
}

// IsCanonicalHTTPSOriginV2 applies the existing bootstrap schema grammar and
// limits without normalization. Use it before binding a local enrollment origin;
// a valid origin alone does not establish enrollment or browser approval trust.
func IsCanonicalHTTPSOriginV2(value string) bool {
	if uint64(len(value)) > uint64(policyTrustBootstrapCanonicalOriginMaxLength) || !canonicalOriginPattern.MatchString(value) {
		return false
	}
	for i := len("https://"); i < len(value); i++ {
		if value[i] == ':' {
			port := value[i+1:]
			if port == "443" {
				return false
			}
			var number uint64
			for _, b := range []byte(port) {
				number = number*10 + uint64(b-'0')
			}
			return number <= uint64(^uint16(0))
		}
	}
	return true
}
