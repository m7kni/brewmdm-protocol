package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type homebrewMirrorGrantEntryVectorV1 struct {
	Grant             HomebrewMirrorArtefactAdmissionGrantV1 `json:"grant"`
	GrantBodyUTF8     string                                 `json:"grantBodyUTF8"`
	SignedFramesHex   []string                               `json:"signedFramesHex"`
	SignedBytesHex    string                                 `json:"signedBytesHex"`
	SignedBytesSHA256 string                                 `json:"signedBytesSha256"`
}

type homebrewMirrorGrantTrustVectorV1 struct {
	InstanceID            string `json:"instanceId"`
	DeviceID              string `json:"deviceId"`
	PolicyKeyEpoch        uint64 `json:"policyKeyEpoch"`
	PolicyRootPublicKey   string `json:"policyRootPublicKey"`
	PolicyRootFingerprint string `json:"policyRootFingerprint"`
}

type homebrewMirrorGrantValidVectorV1 struct {
	Domain              string                           `json:"domain"`
	RootPublicKey       string                           `json:"rootPublicKey"`
	RootFingerprint     string                           `json:"rootFingerprint"`
	PinnedTrust         homebrewMirrorGrantTrustVectorV1 `json:"pinnedTrust"`
	BoundaryPinnedTrust homebrewMirrorGrantTrustVectorV1 `json:"boundaryPinnedTrust"`
	Install             homebrewMirrorGrantEntryVectorV1 `json:"install"`
	Upgrade             homebrewMirrorGrantEntryVectorV1 `json:"upgrade"`
	Boundary            homebrewMirrorGrantEntryVectorV1 `json:"boundary"`
}

type homebrewMirrorGrantInvalidVectorV1 struct {
	RequiredMembers    []string `json:"requiredMembers"`
	DecodeInvalidCases []struct {
		ID            string         `json:"id"`
		SchemaAccepts bool           `json:"schemaAccepts"`
		Mutation      map[string]any `json:"mutation"`
	} `json:"decodeInvalidCases"`
	TamperSignatureCases []struct {
		Frame    int            `json:"frame"`
		ID       string         `json:"id"`
		Mutation map[string]any `json:"mutation"`
	} `json:"tamperSignatureCases"`
	CrossDomainEffectivePolicySignature string `json:"crossDomainEffectivePolicySignature"`
}

func readGrantVectorBytesV1(t *testing.T, parts ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decodeGrantJSONWithNumbersV1(t *testing.T, raw []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		t.Fatal(err)
	}
}

func marshalGrantJSONNoEscapeV1(t *testing.T, value any) []byte {
	t.Helper()
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n"))
}

func toGrantTrustV1(value homebrewMirrorGrantTrustVectorV1) HomebrewMirrorArtefactAdmissionGrantTrustV1 {
	return HomebrewMirrorArtefactAdmissionGrantTrustV1{
		InstanceID:            value.InstanceID,
		DeviceID:              value.DeviceID,
		PolicyKeyEpoch:        value.PolicyKeyEpoch,
		PolicyRootPublicKey:   value.PolicyRootPublicKey,
		PolicyRootFingerprint: value.PolicyRootFingerprint,
	}
}

func TestHomebrewMirrorArtefactAdmissionGrantV1SharedValidVectors(t *testing.T) {
	var vector homebrewMirrorGrantValidVectorV1
	decodeGrantJSONWithNumbersV1(t, readGrantVectorBytesV1(t, "vectors", "valid", "homebrew-mirror-artefact-admission-grant-v1.json"), &vector)

	if vector.Domain != HomebrewMirrorArtefactAdmissionGrantV1Domain {
		t.Fatalf("domain = %q, want %q", vector.Domain, HomebrewMirrorArtefactAdmissionGrantV1Domain)
	}
	fingerprint, err := ComputePolicyKeyFingerprintV2(vector.RootPublicKey)
	if err != nil || fingerprint != vector.RootFingerprint {
		t.Fatalf("root fingerprint = %q, err %v", fingerprint, err)
	}

	cases := []struct {
		name  string
		entry homebrewMirrorGrantEntryVectorV1
		trust HomebrewMirrorArtefactAdmissionGrantTrustV1
		now   uint64
	}{
		{"install", vector.Install, toGrantTrustV1(vector.PinnedTrust), vector.Install.Grant.IssuedAt},
		{"upgrade", vector.Upgrade, toGrantTrustV1(vector.PinnedTrust), vector.Upgrade.Grant.ExpiresAt - 1},
		{"boundary", vector.Boundary, toGrantTrustV1(vector.BoundaryPinnedTrust), vector.Boundary.Grant.ExpiresAt - 1},
	}

	for _, item := range cases {
		decoded, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1([]byte(item.entry.GrantBodyUTF8))
		if err != nil || decoded != item.entry.Grant {
			t.Fatalf("%s decode = %#v, err %v", item.name, decoded, err)
		}
		encoded, err := EncodeHomebrewMirrorArtefactAdmissionGrantV1(decoded)
		if err != nil || string(encoded) != item.entry.GrantBodyUTF8 {
			t.Fatalf("%s encode mismatch: err %v", item.name, err)
		}
		if uint64(len(encoded)) > HomebrewMirrorArtefactAdmissionGrantV1IngressBytes {
			t.Fatalf("%s encoded length %d exceeds ingress bound", item.name, len(encoded))
		}
		signedBytes, err := BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(decoded)
		if err != nil {
			t.Fatalf("%s build signed bytes: %v", item.name, err)
		}
		if hex.EncodeToString(signedBytes) != item.entry.SignedBytesHex {
			t.Fatalf("%s signed bytes hex differs from golden vector", item.name)
		}
		digest := sha256.Sum256(signedBytes)
		if base64.RawURLEncoding.EncodeToString(digest[:]) != item.entry.SignedBytesSHA256 {
			t.Fatalf("%s signed bytes sha256 differs from golden vector", item.name)
		}
		frames, err := parseFrames(signedBytes, int(HomebrewMirrorArtefactAdmissionGrantV1SignedFrames))
		if err != nil || len(frames) != len(item.entry.SignedFramesHex) {
			t.Fatalf("%s frames count = %d, err %v", item.name, len(frames), err)
		}
		for index, frame := range frames {
			if hex.EncodeToString(frame) != item.entry.SignedFramesHex[index] {
				t.Fatalf("%s frame %d = %s, want %s", item.name, index+1, hex.EncodeToString(frame), item.entry.SignedFramesHex[index])
			}
		}

		// Unsigned grant builds the exact same preimage, while decode/encode/valid/verify refuse it.
		unsigned := decoded
		unsigned.Signature = ""
		unsignedBytes, err := BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(unsigned)
		if err != nil || !bytes.Equal(unsignedBytes, signedBytes) {
			t.Fatalf("%s unsigned preimage mismatch: err %v", item.name, err)
		}
		if ValidHomebrewMirrorArtefactAdmissionGrantV1(unsigned) {
			t.Fatalf("%s unsigned grant reported valid", item.name)
		}
		if _, err := EncodeHomebrewMirrorArtefactAdmissionGrantV1(unsigned); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s encode unsigned grant err = %v", item.name, err)
		}

		// Verify with protocol helpers.
		ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(vector.RootPublicKey, decoded)
		if err != nil || !ok {
			t.Fatalf("%s verify signature = %t, err %v", item.name, ok, err)
		}
		ok, err = VerifyHomebrewMirrorArtefactAdmissionGrantV1(decoded, item.trust, item.now)
		if err != nil || !ok {
			t.Fatalf("%s verify offline trust = %t, err %v", item.name, ok, err)
		}

		// Independent ECDSA verification prevents builder/verifier agreement on a wrong preimage.
		rawKey, err := decodeP256PublicKey(vector.RootPublicKey)
		if err != nil {
			t.Fatal(err)
		}
		rawSig, err := decodeP1363Signature(decoded.Signature)
		if err != nil {
			t.Fatal(err)
		}
		parsedKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), rawKey)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.Verify(
			parsedKey,
			digest[:],
			new(big.Int).SetBytes(rawSig[:32]),
			new(big.Int).SetBytes(rawSig[32:]),
		) {
			t.Fatalf("%s independent ECDSA verification failed", item.name)
		}
	}
}

func TestHomebrewMirrorArtefactAdmissionGrantV1AppliesLimitsFile(t *testing.T) {
	var limits map[string]uint64
	if err := json.Unmarshal(readGrantVectorBytesV1(t, "schema", "homebrew-mirror-artefact-admission-grant-limits.v1.json"), &limits); err != nil {
		t.Fatal(err)
	}
	generated := map[string]uint64{
		"formatVersion":              HomebrewMirrorArtefactAdmissionGrantV1FormatVersion,
		"protocolVersion":            HomebrewMirrorArtefactAdmissionGrantV1ProtocolVersion,
		"ingressBytes":               HomebrewMirrorArtefactAdmissionGrantV1IngressBytes,
		"nestingDepth":               HomebrewMirrorArtefactAdmissionGrantV1NestingDepth,
		"grantAggregateJsonNodes":    HomebrewMirrorArtefactAdmissionGrantV1GrantAggregateJSONNodes,
		"signedFrames":               HomebrewMirrorArtefactAdmissionGrantV1SignedFrames,
		"frameLengthBytes":           HomebrewMirrorArtefactAdmissionGrantV1FrameLengthBytes,
		"maximumSafeInteger":         HomebrewMirrorArtefactAdmissionGrantV1MaximumSafeInteger,
		"maximumTimestampSeconds":    HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds,
		"maximumLifetimeSeconds":     HomebrewMirrorArtefactAdmissionGrantV1MaximumLifetimeSeconds,
		"maximumClockSkewSeconds":    HomebrewMirrorArtefactAdmissionGrantV1MaximumClockSkewSeconds,
		"uuidBytes":                  HomebrewMirrorArtefactAdmissionGrantV1UUIDBytes,
		"uuidUTF8Bytes":              HomebrewMirrorArtefactAdmissionGrantV1UUIDUTF8Bytes,
		"sha256Bytes":                HomebrewMirrorArtefactAdmissionGrantV1SHA256Bytes,
		"sha256Base64URLUTF8Bytes":   HomebrewMirrorArtefactAdmissionGrantV1SHA256Base64URLUTF8Bytes,
		"artefactSHA256HexUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantV1ArtefactSHA256HexUTF8Bytes,
		"operationUTF8Bytes":         HomebrewMirrorArtefactAdmissionGrantV1OperationUTF8Bytes,
		"formulaNameUTF8Bytes":       HomebrewMirrorArtefactAdmissionGrantV1FormulaNameUTF8Bytes,
		"bottleTagUTF8Bytes":         HomebrewMirrorArtefactAdmissionGrantV1BottleTagUTF8Bytes,
		"mirrorURLUTF8Bytes":         HomebrewMirrorArtefactAdmissionGrantV1MirrorURLUTF8Bytes,
		"signatureBytes":             HomebrewMirrorArtefactAdmissionGrantV1SignatureBytes,
		"p1363SignatureTextBytes":    HomebrewMirrorArtefactAdmissionGrantV1P1363SignatureTextBytes,
		"unsignedIntegerFrameBytes":  HomebrewMirrorArtefactAdmissionGrantV1UnsignedIntegerFrameBytes,
	}
	if len(limits) != len(generated) {
		t.Fatalf("limits file has %d keys, generated %d", len(limits), len(generated))
	}
	for key, want := range limits {
		if generated[key] != want {
			t.Fatalf("%s = %d in limits file, %d generated", key, want, generated[key])
		}
	}

	var vector homebrewMirrorGrantValidVectorV1
	decodeGrantJSONWithNumbersV1(t, readGrantVectorBytesV1(t, "vectors", "valid", "homebrew-mirror-artefact-admission-grant-v1.json"), &vector)

	// Ingress bound enforced at exact limit and limit + 1.
	padded := vector.Install.GrantBodyUTF8 + strings.Repeat(" ", int(HomebrewMirrorArtefactAdmissionGrantV1IngressBytes)-len(vector.Install.GrantBodyUTF8))
	if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1([]byte(padded)); err != nil {
		t.Fatalf("grant at ingress bound refused: %v", err)
	}
	if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1([]byte(padded + " ")); err == nil {
		t.Fatal("grant over ingress bound accepted")
	}

	// Leading UTF-8 BOM and trailing garbage refused.
	if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(append([]byte{0xef, 0xbb, 0xbf}, []byte(vector.Install.GrantBodyUTF8)...)); err == nil {
		t.Fatal("grant with UTF-8 BOM accepted")
	}
	if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1([]byte(vector.Install.GrantBodyUTF8 + " {}")); err == nil {
		t.Fatal("grant with trailing token accepted")
	}

	// Offline clock bounds: half-open expiry and future-issue skew.
	trust := toGrantTrustV1(vector.PinnedTrust)
	grant := vector.Install.Grant
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.ExpiresAt-1); err != nil || !ok {
		t.Fatalf("expiresAt-1 refused: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.ExpiresAt); err != nil || ok {
		t.Fatalf("exact expiresAt accepted: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.ExpiresAt+1); err != nil || ok {
		t.Fatalf("past expiresAt accepted: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.IssuedAt-HomebrewMirrorArtefactAdmissionGrantV1MaximumClockSkewSeconds); err != nil || !ok {
		t.Fatalf("exact skew boundary refused: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.IssuedAt-HomebrewMirrorArtefactAdmissionGrantV1MaximumClockSkewSeconds-1); err != nil || ok {
		t.Fatalf("beyond skew boundary accepted: ok=%t err=%v", ok, err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds+1); !errors.Is(err, ErrInvalidProtocol) || ok {
		t.Fatalf("over-maximum nowUnixSeconds accepted: ok=%t err=%v", ok, err)
	}

	// Pinned trust mismatches fail closed.
	wrongInstance := trust
	wrongInstance.InstanceID = "018f3f66-2bd9-7b70-8000-0000000000ff"
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, wrongInstance, grant.IssuedAt); err != nil || ok {
		t.Fatalf("wrong instanceId accepted: ok=%t err=%v", ok, err)
	}
	wrongDevice := trust
	wrongDevice.DeviceID = "018f3f66-2bd9-7b70-8000-0000000000fe"
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, wrongDevice, grant.IssuedAt); err != nil || ok {
		t.Fatalf("wrong deviceId accepted: ok=%t err=%v", ok, err)
	}
	wrongEpoch := trust
	wrongEpoch.PolicyKeyEpoch++
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, wrongEpoch, grant.IssuedAt); err != nil || ok {
		t.Fatalf("wrong epoch accepted: ok=%t err=%v", ok, err)
	}
	wrongFingerprint := trust
	wrongFingerprint.PolicyRootFingerprint = grant.OfferDigest
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, wrongFingerprint, grant.IssuedAt); err != nil || ok {
		t.Fatalf("wrong fingerprint accepted: ok=%t err=%v", ok, err)
	}
	// A different valid P-256 key with its own matching fingerprint must still fail signature verification.
	otherKey := "BJwQv2nTGpeMFQg1DTLCf7xgTB82hpgFfhlYKQ3leExYcA0UzGKGdjIOuzTQatH7nr6gMK4DFsrrE4jzR0gZZVQ"
	otherFingerprint, err := ComputePolicyKeyFingerprintV2(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherTrust := trust
	otherTrust.PolicyRootPublicKey = otherKey
	otherTrust.PolicyRootFingerprint = otherFingerprint
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, otherTrust, grant.IssuedAt); err != nil || ok {
		t.Fatalf("different valid P-256 key verified grant: ok=%t err=%v", ok, err)
	}
}

func TestHomebrewMirrorArtefactAdmissionGrantV1SharedInvalidAndTamperVectors(t *testing.T) {
	var validVector homebrewMirrorGrantValidVectorV1
	decodeGrantJSONWithNumbersV1(t, readGrantVectorBytesV1(t, "vectors", "valid", "homebrew-mirror-artefact-admission-grant-v1.json"), &validVector)

	var baseGrant map[string]any
	decodeGrantJSONWithNumbersV1(t, []byte(validVector.Install.GrantBodyUTF8), &baseGrant)

	var invalidVector homebrewMirrorGrantInvalidVectorV1
	decodeGrantJSONWithNumbersV1(t, readGrantVectorBytesV1(t, "vectors", "invalid", "homebrew-mirror-artefact-admission-grant-v1.json"), &invalidVector)

	cloneBase := func() map[string]any {
		copyMap := make(map[string]any, len(baseGrant))
		for key, value := range baseGrant {
			copyMap[key] = value
		}
		return copyMap
	}
	if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(marshalGrantJSONNoEscapeV1(t, cloneBase())); err != nil {
		t.Fatalf("valid control grant refused: %v", err)
	}

	// Missing each required member.
	for _, member := range invalidVector.RequiredMembers {
		candidate := cloneBase()
		delete(candidate, member)
		if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(marshalGrantJSONNoEscapeV1(t, candidate)); err == nil {
			t.Fatalf("missing member %s accepted", member)
		}
	}

	// Every decode-invalid case (including lifetime > 900, expiresAt <= issuedAt, pad bits, high-S, zero r/s).
	if len(invalidVector.DecodeInvalidCases) != 56 {
		t.Fatalf("decode invalid cases = %d, want 56", len(invalidVector.DecodeInvalidCases))
	}
	for _, item := range invalidVector.DecodeInvalidCases {
		candidate := cloneBase()
		for key, value := range item.Mutation {
			candidate[key] = value
		}
		if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(marshalGrantJSONNoEscapeV1(t, candidate)); err == nil {
			t.Fatalf("decode invalid case %s accepted", item.ID)
		}
	}

	// High-S signature must also be rejected directly by VerifySignature.
	var highSSig string
	for _, item := range invalidVector.DecodeInvalidCases {
		if item.ID == "high-s-signature" {
			highSSig = item.Mutation["signature"].(string)
		}
	}
	highSGrant := validVector.Install.Grant
	highSGrant.Signature = highSSig
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(validVector.RootPublicKey, highSGrant); !errors.Is(err, ErrInvalidProtocol) || ok {
		t.Fatalf("high-S signature verify = %t, err %v", ok, err)
	}

	// Raw wire fixtures (duplicate key, fractional timestamp, exponent revision, escaped member, nested member, leading zero).
	for _, name := range []string{
		"homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
		"homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
		"homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
		"homebrew-mirror-artefact-admission-grant-escaped-member.raw",
		"homebrew-mirror-artefact-admission-grant-nested-member.raw",
		"homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
	} {
		if _, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(readGrantVectorBytesV1(t, "vectors", "invalid", name)); err == nil {
			t.Fatalf("raw fixture %s accepted", name)
		}
	}

	// All 23 single-frame tampering mutations must decode cleanly and fail signature verification.
	if uint64(len(invalidVector.TamperSignatureCases)) != HomebrewMirrorArtefactAdmissionGrantV1SignedFrames {
		t.Fatalf("tamper cases = %d, want %d", len(invalidVector.TamperSignatureCases), HomebrewMirrorArtefactAdmissionGrantV1SignedFrames)
	}
	originalPreimage, err := BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(validVector.Install.Grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range invalidVector.TamperSignatureCases {
		candidate := cloneBase()
		for key, value := range item.Mutation {
			candidate[key] = value
		}
		decoded, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(marshalGrantJSONNoEscapeV1(t, candidate))
		if err != nil {
			t.Fatalf("%s: tampered candidate must decode cleanly: %v", item.ID, err)
		}
		if item.Frame >= 3 {
			mutatedPreimage, err := BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(decoded)
			if err != nil {
				t.Fatalf("%s: build mutated preimage: %v", item.ID, err)
			}
			if bytes.Equal(mutatedPreimage, originalPreimage) {
				t.Fatalf("%s: frame %d mutation did not change signed preimage", item.ID, item.Frame)
			}
		}
		if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(validVector.RootPublicKey, decoded); err != nil || ok {
			t.Fatalf("%s: tampered grant verified: ok=%t err=%v", item.ID, ok, err)
		}
	}

	// Cross-domain effective-policy:v2 signature produced by the same root key must decode and fail verification.
	crossDomain := validVector.Install.Grant
	crossDomain.Signature = invalidVector.CrossDomainEffectivePolicySignature
	rawCross, err := EncodeHomebrewMirrorArtefactAdmissionGrantV1(crossDomain)
	if err != nil {
		t.Fatalf("cross-domain candidate encode: %v", err)
	}
	decodedCross, err := DecodeHomebrewMirrorArtefactAdmissionGrantV1(rawCross)
	if err != nil {
		t.Fatalf("cross-domain candidate decode: %v", err)
	}
	if ok, err := VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(validVector.RootPublicKey, decodedCross); err != nil || ok {
		t.Fatalf("cross-domain effective-policy:v2 signature verified as grant: ok=%t err=%v", ok, err)
	}
}
