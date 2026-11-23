package deviceauthv2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedV2InvalidCorpus(t *testing.T) {
	var corpus struct {
		Cases []struct {
			ID, Operation, ValueHex, Field, InstanceID, ExpectedError string
			Value                                                     any
			ExpectedByteCount                                         int `json:"expectedByteCount"`
			Source                                                    struct {
				Kind, File, Hex, Text            string
				EncodedBytes, Depth, ScalarNodes int
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	var valid struct {
		PublicKey string `json:"publicKey"`
		Envelopes []struct {
			Envelope  SignedEnvelope `json:"envelope"`
			Signature string         `json:"signature"`
		} `json:"envelopes"`
	}
	raw, err = os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatal(err)
	}
	baseline := valid.Envelopes[len(valid.Envelopes)-1]
	baselineBytes, err := BuildSignedBytes(baseline.Envelope)
	if err != nil {
		t.Fatal(err)
	}

	for _, vector := range corpus.Cases {
		t.Run(vector.ID, func(t *testing.T) {
			switch vector.Operation {
			case "decode-base64url":
				if _, err := decodeBase64URL(fmt.Sprint(vector.Value), uint64(vector.ExpectedByteCount)); err == nil {
					t.Fatal("accepted malformed base64url")
				}
			case "validate-public-key":
				if _, err := decodeP256PublicKey(fmt.Sprint(vector.Value)); err == nil {
					t.Fatal("accepted invalid public key")
				}
			case "validate-signature":
				if _, _, err := decodeP1363Signature(fmt.Sprint(vector.Value)); err == nil {
					t.Fatal("accepted invalid signature")
				}
			case "parse-signed-bytes":
				value, err := hex.DecodeString(vector.ValueHex)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseSignedBytes(value); err == nil {
					t.Fatal("accepted malformed frame")
				}
			case "substitute":
				candidate := baseline.Envelope
				switch vector.Field {
				case "proofKind":
					candidate.ProofKind = fmt.Sprint(vector.Value)
				case "challenge":
					candidate.Challenge = fmt.Sprint(vector.Value)
				case "challengeId":
					candidate.ChallengeID = fmt.Sprint(vector.Value)
				case "deviceId":
					candidate.DeviceID = fmt.Sprint(vector.Value)
				case "keyId":
					candidate.KeyID = fmt.Sprint(vector.Value)
				case "method":
					candidate.Method = fmt.Sprint(vector.Value)
				case "registeredRoute":
					candidate.RegisteredRoute = fmt.Sprint(vector.Value)
				case "issuedAt":
					candidate.IssuedAt = uint64(vector.Value.(float64))
				case "expiresAt":
					candidate.ExpiresAt = uint64(vector.Value.(float64))
				case "bodyDigest":
					candidate.BodyDigest = fmt.Sprint(vector.Value)
				default:
					t.Fatalf("unknown substitution field %s", vector.Field)
				}
				changed, err := BuildSignedBytes(candidate)
				if err == nil && bytes.Equal(changed, baselineBytes) {
					t.Fatal("substitution preserved signed bytes")
				}
			case "expiry-equality":
				candidate := baseline.Envelope
				candidate.ExpiresAt = candidate.IssuedAt
				if _, err := BuildSignedBytes(candidate); err == nil {
					t.Fatal("accepted expiry equality")
				}
			case "decode-authentication-raw", "decode-enrollment-raw":
				value := invalidRawV2(t, vector.Source.Kind, vector.Source.File, vector.Source.Hex, vector.Source.Text, vector.Source.EncodedBytes, vector.Source.Depth, vector.Source.ScalarNodes)
				if vector.Operation == "decode-authentication-raw" {
					_, err = DecodeDeviceAuthenticationTransportV2(value)
				} else {
					_, err = DecodeDeviceEnrollmentTransportV2(value)
				}
				if err == nil {
					t.Fatal("accepted invalid raw transport")
				}
			case "reject-verification-uri":
				message := enrollmentCreatedV2(baseline.Envelope)
				message["verificationUri"] = vector.Value
				if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, message)); err == nil {
					t.Fatal("accepted invalid verification URI")
				}
			case "mutate-instance-id":
				candidate := baseline.Envelope
				candidate.InstanceID = vector.InstanceID
				if verified, _ := VerifySignature(valid.PublicKey, baseline.Signature, candidate); verified {
					t.Fatal("instance substitution verified")
				}
			case "reject-authentication-transport":
				message := authenticationChallengeV2(baseline.Envelope)
				delete(message, "instanceId")
				if _, err := DecodeDeviceAuthenticationTransportV2(mustTransportJSON(t, message)); err == nil {
					t.Fatal("accepted missing instance")
				}
			case "reject-enrollment-proof-transport":
				message := enrollmentChallengeV2(baseline.Envelope)
				delete(message, "instanceId")
				if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, message)); err == nil {
					t.Fatal("accepted missing instance")
				}
			case "reject-owner-projection-transport":
				message := ownerProjectionV2(baseline.Envelope)
				delete(message, "instanceId")
				message["organizationId"] = baseline.Envelope.InstanceID
				if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, message)); err == nil {
					t.Fatal("accepted organization identity")
				}
			case "duplicate-authentication-key":
				raw := mustTransportJSON(t, authenticationChallengeV2(baseline.Envelope))
				raw = bytes.Replace(raw, []byte(`"instanceId":"`), []byte(`"instanceId":"`), 1)
				text := string(raw)
				marker := fmt.Sprintf(`"instanceId":"%s",`, baseline.Envelope.InstanceID)
				text = strings.Replace(text, marker, marker+marker, 1)
				if _, err := DecodeDeviceAuthenticationTransportV2([]byte(text)); err == nil {
					t.Fatal("accepted duplicate instance key")
				}
			case "extra-frame":
				value, err := hex.DecodeString(vector.ValueHex)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseSignedBytes(value); err == nil {
					t.Fatal("accepted extra frame")
				}
			default:
				t.Fatalf("unknown operation %s", vector.Operation)
			}
		})
	}
}

func TestSignedEnvelopeMatchesRepositoryVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PublicKey string `json:"publicKey"`
		Envelopes []struct {
			Envelope       SignedEnvelope `json:"envelope"`
			SignedBytesHex string         `json:"signedBytesHex"`
			Signature      string         `json:"signature"`
		} `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, item := range vector.Envelopes {
		signed, err := BuildSignedBytes(item.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", signed); got != item.SignedBytesHex {
			t.Fatalf("signed bytes differ\nwant %s\ngot  %s", item.SignedBytesHex, got)
		}
		parsed, err := ParseSignedBytes(signed)
		if err != nil || parsed.InstanceID != item.Envelope.InstanceID {
			t.Fatalf("parse signed envelope: %v", err)
		}
		verified, err := VerifySignature(vector.PublicKey, item.Signature, item.Envelope)
		if err != nil || !verified {
			t.Fatalf("verify signed envelope: %v", err)
		}
	}
}

func TestV2TransportDecodersValidateSharedIdentityVectors(t *testing.T) {
	envelope := sharedV2Envelope(t)
	authentication := map[string]any{
		"messageType": "proof-challenge", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"instanceId": envelope.InstanceID, "proofKind": envelope.ProofKind, "challenge": envelope.Challenge,
		"challengeId": envelope.ChallengeID, "deviceId": envelope.DeviceID, "keyId": envelope.KeyID,
		"method": envelope.Method, "registeredRoute": envelope.RegisteredRoute, "issuedAt": envelope.IssuedAt,
		"expiresAt": envelope.ExpiresAt, "bodyDigest": envelope.BodyDigest,
	}
	if _, err := DecodeDeviceAuthenticationTransportV2(mustTransportJSON(t, authentication)); err != nil {
		t.Fatalf("decode valid authentication transport: %v", err)
	}
	submission := map[string]any{
		"messageType": "proof-submission", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"challenge": envelope.Challenge, "challengeId": envelope.ChallengeID,
		"deviceId": envelope.DeviceID, "keyId": envelope.KeyID, "bodyDigest": envelope.BodyDigest,
		"signature": "kxG4oPi4phkLPPVGB5HN1d1YIlkqPn72m8EWuS274YNGTQkLoaBQPy5DDjZmu9nXmjMBKLvAr0y_5Wti36DjqQ",
	}
	if _, err := DecodeDeviceAuthenticationTransportV2(mustTransportJSON(t, submission)); err != nil {
		t.Fatalf("decode valid proof submission: %v", err)
	}
	delete(submission, "challenge")
	if _, err := DecodeDeviceAuthenticationTransportV2(mustTransportJSON(t, submission)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("proof submission without raw challenge was accepted: %v", err)
	}

	enrollment := map[string]any{
		"messageType": "claim-consumption-challenge", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"claimId": envelope.DeviceID, "instanceId": envelope.InstanceID, "proofKind": "enrollment-key-possession",
		"challenge": envelope.Challenge, "challengeId": envelope.ChallengeID, "deviceId": envelope.DeviceID,
		"keyId": envelope.KeyID, "method": "POST", "registeredRoute": "/agent/v1/enrollment/complete",
		"issuedAt": envelope.IssuedAt, "challengeExpiresAt": envelope.ExpiresAt, "bodyDigest": envelope.BodyDigest,
	}
	if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, enrollment)); err != nil {
		t.Fatalf("decode valid enrollment transport: %v", err)
	}

	delete(authentication, "instanceId")
	if _, err := DecodeDeviceAuthenticationTransportV2(mustTransportJSON(t, authentication)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("missing authentication instance identity was accepted: %v", err)
	}
	delete(enrollment, "instanceId")
	if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, enrollment)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("missing enrollment instance identity was accepted: %v", err)
	}
}

func TestV2TransportDecodersRejectsNonCanonicalIngress(t *testing.T) {
	envelope := sharedV2Envelope(t)
	valid := map[string]any{
		"messageType": "proof-challenge", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"instanceId": envelope.InstanceID, "proofKind": envelope.ProofKind, "challenge": envelope.Challenge,
		"challengeId": envelope.ChallengeID, "deviceId": envelope.DeviceID, "keyId": envelope.KeyID,
		"method": envelope.Method, "registeredRoute": envelope.RegisteredRoute, "issuedAt": envelope.IssuedAt,
		"expiresAt": envelope.ExpiresAt, "bodyDigest": envelope.BodyDigest,
	}
	validJSON := mustTransportJSON(t, valid)
	for _, raw := range [][]byte{
		append([]byte("\xef\xbb\xbf"), validJSON...),
		[]byte(`{"messageType":"proof-challenge","messageType":"proof-challenge"}`),
		append(validJSON, 0xff),
	} {
		if _, err := DecodeDeviceAuthenticationTransportV2(raw); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("non-canonical ingress was accepted: %q: %v", raw, err)
		}
	}
	tooLarge := append([]byte(nil), validJSON...)
	tooLarge = append(tooLarge, []byte(strings.Repeat(" ", int(DeviceAuthenticationV2AuthenticationIngressBytes)-len(tooLarge)+1))...)
	if _, err := DecodeDeviceAuthenticationTransportV2(tooLarge); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("oversized authentication ingress was accepted: %v", err)
	}
}

func TestV2ClaimInitiationRequiresClosedEndpointUpdateVariant(t *testing.T) {
	initiation := map[string]any{
		"messageType": "interactive-claim-initiation", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"endpointUpdateVariant": string(EndpointUpdateVariantV1Test), "proposedDeviceName": "mac",
		"proposedPlacement": nil, "publicKey": sharedV2PublicKey(t),
	}
	for _, variant := range []EndpointUpdateVariantV1{EndpointUpdateVariantV1Test, EndpointUpdateVariantV1Production} {
		initiation["endpointUpdateVariant"] = string(variant)
		if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, initiation)); err != nil {
			t.Fatalf("decode %s claim initiation: %v", variant, err)
		}
	}
	for _, variant := range []any{nil, "development"} {
		if variant == nil {
			delete(initiation, "endpointUpdateVariant")
		} else {
			initiation["endpointUpdateVariant"] = variant
		}
		if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, initiation)); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("accepted endpoint update variant %v: %v", variant, err)
		}
	}
}

func TestV2OwnerProjectionUsesInstanceIdentity(t *testing.T) {
	envelope := sharedV2Envelope(t)
	projection := map[string]any{
		"messageType": "owner-approval-projection", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"claimId": envelope.ChallengeID, "locatorCode": strings.Repeat("0", int(DeviceAuthenticationV2LocatorCodeCharacters)), "instanceId": envelope.InstanceID,
		"deviceId": envelope.DeviceID, "keyId": envelope.KeyID, "keyFingerprint": envelope.BodyDigest,
		"approvedDeviceName": "mac", "approvedPlacement": nil, "expiresAt": envelope.ExpiresAt,
	}
	if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, projection)); err != nil {
		t.Fatalf("decode valid owner projection: %v", err)
	}
	delete(projection, "instanceId")
	projection["organizationId"] = envelope.InstanceID
	if _, err := DecodeDeviceEnrollmentTransportV2(mustTransportJSON(t, projection)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("organization identity substitution was accepted: %v", err)
	}
}

func TestV2JSONPreflightHonoursGeneratedDepthAndNodeLimits(t *testing.T) {
	for depth, wantValid := range map[int]bool{
		int(DeviceAuthenticationV2NestingDepth):     true,
		int(DeviceAuthenticationV2NestingDepth) + 1: false,
	} {
		raw := []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
		if got := (&deviceJSONPreflightV2{raw: raw}).run() == nil; got != wantValid {
			t.Fatalf("depth %d validity = %t, want %t", depth, got, wantValid)
		}
	}
	for scalarNodes, wantValid := range map[int]bool{
		int(DeviceAuthenticationV2AggregateJsonNodes) - 1: true,
		int(DeviceAuthenticationV2AggregateJsonNodes):     false,
	} {
		raw := []byte("[" + strings.Repeat("0,", scalarNodes-1) + "0]")
		if got := (&deviceJSONPreflightV2{raw: raw}).run() == nil; got != wantValid {
			t.Fatalf("scalar nodes %d validity = %t, want %t", scalarNodes, got, wantValid)
		}
	}
}

func sharedV2Envelope(t *testing.T) SignedEnvelope {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Envelopes []struct {
			Envelope SignedEnvelope `json:"envelope"`
		} `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Envelopes) == 0 {
		t.Fatal("shared v2 vector has no envelopes")
	}
	return vector.Envelopes[0].Envelope
}

func sharedV2PublicKey(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector.PublicKey
}

func mustTransportJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func authenticationChallengeV2(envelope SignedEnvelope) map[string]any {
	return map[string]any{
		"messageType": "proof-challenge", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"instanceId": envelope.InstanceID, "proofKind": envelope.ProofKind, "challenge": envelope.Challenge,
		"challengeId": envelope.ChallengeID, "deviceId": envelope.DeviceID, "keyId": envelope.KeyID,
		"method": envelope.Method, "registeredRoute": envelope.RegisteredRoute, "issuedAt": envelope.IssuedAt,
		"expiresAt": envelope.ExpiresAt, "bodyDigest": envelope.BodyDigest,
	}
}

func enrollmentChallengeV2(envelope SignedEnvelope) map[string]any {
	return map[string]any{
		"messageType": "claim-consumption-challenge", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"claimId": envelope.ChallengeID, "instanceId": envelope.InstanceID, "proofKind": "enrollment-key-possession",
		"challenge": envelope.Challenge, "challengeId": envelope.ChallengeID, "deviceId": envelope.DeviceID,
		"keyId": envelope.KeyID, "method": "POST", "registeredRoute": "/agent/v1/enrollment/complete",
		"issuedAt": envelope.IssuedAt, "challengeExpiresAt": envelope.ExpiresAt, "bodyDigest": envelope.BodyDigest,
	}
}

func enrollmentCreatedV2(envelope SignedEnvelope) map[string]any {
	message := enrollmentChallengeV2(envelope)
	message["messageType"] = "interactive-claim-created"
	message["claimSecret"] = envelope.Challenge
	message["locatorCode"] = "01ABCDEF"
	message["verificationUri"] = "https://brewmdm.example/claim/01ABCDEF"
	message["expiresAt"] = envelope.ExpiresAt
	return message
}

func ownerProjectionV2(envelope SignedEnvelope) map[string]any {
	return map[string]any{
		"messageType": "owner-approval-projection", "protocolVersion": DeviceAuthenticationV2ProtocolVersion,
		"claimId": envelope.ChallengeID, "locatorCode": "01ABCDEF", "instanceId": envelope.InstanceID,
		"deviceId": envelope.DeviceID, "keyId": envelope.KeyID, "keyFingerprint": envelope.BodyDigest,
		"approvedDeviceName": "Mac", "approvedPlacement": nil, "expiresAt": envelope.ExpiresAt,
	}
}

func invalidRawV2(t *testing.T, kind, file, hexValue, text string, encodedBytes, depth, scalarNodes int) []byte {
	t.Helper()
	switch kind {
	case "raw-file":
		value, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", file))
		if err != nil {
			t.Fatal(err)
		}
		return value
	case "hex-bytes":
		value, err := hex.DecodeString(hexValue)
		if err != nil {
			t.Fatal(err)
		}
		return value
	case "inline-text":
		return []byte(text)
	case "generated-spaces":
		return []byte(strings.Repeat(" ", encodedBytes))
	case "nested-arrays":
		return []byte(strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth))
	case "flat-zero-array":
		return []byte("[" + strings.Repeat("0,", scalarNodes-1) + "0]")
	default:
		t.Fatalf("unknown raw source %s", kind)
		return nil
	}
}
