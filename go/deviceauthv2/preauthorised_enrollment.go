package deviceauthv2

// Dedicated pre-authorised enrollment codecs deliberately do not call BuildSignedBytes.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"strconv"
)

const PreauthorisedPrepareRouteV2 = "/agent/v1/enrollment/preauthorized/prepare"
const PreauthorisedReconcileRouteV2 = "/agent/v1/enrollment/preauthorized/reconcile"
const preauthorisedPrepareDomainV2 = "brewmdm.pre-authorisation-prepare.v1"
const preauthorisedReconcileDomainV2 = "brewmdm.pre-authorisation-reconciliation-request.v1"
const preauthorisedResponseDomainV2 = "brewmdm.pre-authorisation-response.v1"

type PreauthorisedRequestV2 map[string]any
type PreauthorisedResponseV2 map[string]any

func preauthText(v any) (string, bool) { s, ok := v.(string); return s, ok && s != "" }
func preauthUUID(v any) ([]byte, bool) {
	s, ok := preauthText(v)
	if !ok {
		return nil, false
	}
	b, e := decodeUUID(s)
	return b, e == nil
}
func preauthFixed(v any, n uint64) ([]byte, bool) {
	s, ok := preauthText(v)
	if !ok {
		return nil, false
	}
	b, e := decodeBase64URL(s, n)
	return b, e == nil
}
func preauthEpochs(v any) ([]byte, bool) {
	a, ok := v.([]any)
	if !ok || len(a) == 0 {
		return nil, false
	}
	p := uint64(DeviceAuthenticationV2MaximumSafeInteger) + 1
	for _, x := range a {
		n, ok := x.(json.Number)
		if !ok {
			return nil, false
		}
		q, e := strconv.ParseUint(string(n), 10, 64)
		if e != nil || q < 1 || q >= p || q > DeviceAuthenticationV2MaximumSafeInteger {
			return nil, false
		}
		p = q
	}
	b, e := json.Marshal(a)
	return b, e == nil
}
func preauthCommon(v map[string]any, mode string) ([][]byte, bool) {
	if v["protocolVersion"] != json.Number("2") || v["serializerVersion"] != json.Number("1") {
		return nil, false
	}
	inst, ok := preauthUUID(v["instanceId"])
	if !ok {
		return nil, false
	}
	auth, ok := preauthUUID(v["authorizationId"])
	if !ok {
		return nil, false
	}
	fp, ok := preauthFixed(v["keyFingerprint"], 32)
	if !ok {
		return nil, false
	}
	attempt, ok := preauthFixed(v["prepareAttemptNonce"], 32)
	if !ok {
		return nil, false
	}
	nonce, ok := preauthFixed(v["requestNonce"], 32)
	if !ok {
		return nil, false
	}
	variant, ok := preauthText(v["endpointUpdateVariant"])
	if !ok || (variant != "test" && variant != "production") {
		return nil, false
	}
	name, ok := preauthText(v["proposedDeviceName"])
	if !ok {
		return nil, false
	}
	key, ok := preauthFixed(v["publicKey"], 65)
	if !ok {
		return nil, false
	}
	epochs, ok := preauthEpochs(v["trustedResponseSigningEpochs"])
	if !ok {
		return nil, false
	}
	route, domain := PreauthorisedPrepareRouteV2, preauthorisedPrepareDomainV2
	if mode == "reconcile" {
		route, domain = PreauthorisedReconcileRouteV2, preauthorisedReconcileDomainV2
	}
	cap := []byte{}
	if mode == "first" {
		cap, ok = preauthFixed(v["preAuthorization"], 32)
		if !ok {
			return nil, false
		}
	} else if _, found := v["preAuthorization"]; found {
		return nil, false
	}
	return [][]byte{[]byte(domain), {2}, {1}, []byte("POST"), []byte(route), []byte(mode), inst, auth, fp, attempt, nonce, []byte(variant), []byte(name), key, epochs, cap}, true
}
func BuildPreauthorisedRequestSignedBytesV2(v PreauthorisedRequestV2) ([]byte, error) {
	mode, ok := preauthText(v["prepareMode"])
	if !ok {
		if v["messageType"] == "preauthorized-reconciliation-request" {
			mode = "reconcile"
		} else {
			return nil, ErrInvalidProtocol
		}
	}
	if mode != "first" && mode != "recover" && mode != "reconcile" {
		return nil, ErrInvalidProtocol
	}
	signature, ok := preauthText(v["signature"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	if _, _, err := decodeP1363Signature(signature); err != nil {
		return nil, ErrInvalidProtocol
	}
	f, ok := preauthCommon(v, mode)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return concatenateFrames(f)
}
func preauthUint64(v uint64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}
func BuildPreauthorisedResponseSignedBytesV2(v PreauthorisedResponseV2) ([]byte, error) {
	mode, ok := preauthText(v["requestMode"])
	if !ok || (mode != "first" && mode != "recover" && mode != "reconcile") || v["protocolVersion"] != json.Number("2") || v["serializerVersion"] != json.Number("1") {
		return nil, ErrInvalidProtocol
	}
	inst, ok := preauthUUID(v["instanceId"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	auth, ok := preauthUUID(v["authorizationId"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	fp, ok := preauthFixed(v["keyFingerprint"], 32)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	attempt, ok := preauthFixed(v["prepareAttemptNonce"], 32)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	nonce, ok := preauthFixed(v["requestNonce"], 32)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	variant, ok := preauthText(v["endpointUpdateVariant"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	name, ok := preauthText(v["proposedDeviceName"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	key, ok := preauthFixed(v["publicKey"], 65)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	typ, ok := preauthText(v["messageType"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	out := []byte{}
	if mode != "reconcile" {
		s, ok := preauthText(v["prepareOutcome"])
		if !ok {
			return nil, ErrInvalidProtocol
		}
		out = []byte(s)
	}
	disp, ok := preauthText(v["disposition"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	epoch, ok := v["signingKeyEpoch"].(json.Number)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	n, e := strconv.ParseUint(string(epoch), 10, 64)
	if e != nil || n < 1 || n > DeviceAuthenticationV2MaximumSafeInteger {
		return nil, ErrInvalidProtocol
	}
	cont := []byte{}
	if x, found := v["continuation"]; found {
		cont, e = json.Marshal(x)
		if e != nil {
			return nil, ErrInvalidProtocol
		}
	}
	repair := []byte{}
	if x, found := v["repair"]; found {
		repair, e = json.Marshal(x)
		if e != nil {
			return nil, ErrInvalidProtocol
		}
	}
	if (disp == "replayable") != (len(cont) > 0) || (len(repair) > 0 && disp != "terminal-consumed") {
		return nil, ErrInvalidProtocol
	}
	serverSignature, ok := preauthText(v["serverSignature"])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	if _, _, err := decodeP1363Signature(serverSignature); err != nil {
		return nil, ErrInvalidProtocol
	}
	route := PreauthorisedPrepareRouteV2
	if mode == "reconcile" {
		route = PreauthorisedReconcileRouteV2
	}
	return concatenateFrames([][]byte{[]byte(preauthorisedResponseDomainV2), {2}, {1}, []byte(route), []byte(mode), inst, auth, fp, attempt, nonce, []byte(variant), []byte(name), key, []byte(typ), out, []byte(disp), preauthUint64(n), cont, repair})
}

func validPreauthorisedEnrollmentTransportV2(v map[string]any) bool {
	t, ok := preauthText(v["messageType"])
	if !ok {
		return false
	}
	exact := func(keys ...string) bool { return exactKeysV2(v, keys...) }
	switch t {
	case "preauthorized-claim-initiation":
		return exact("messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName", "publicKey", "preAuthorization") && protocolVersionV2(v) && validEndpointUpdateVariantV2(v["endpointUpdateVariant"]) && validTextKeyV2(v, "proposedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes) && validPublicKeyFieldV2(v, "publicKey") && validFixedFieldV2(v, "preAuthorization", DeviceAuthenticationV2CredentialBytes)
	case "preauthorized-claim-created":
		return exactKeysV2(v, append([]string{"messageType", "protocolVersion", "instanceId", "claimId", "authorizationUseId", "claimSecret", "expiresAt"}, enrollmentProofKeysV2("challengeExpiresAt")...)...) && protocolVersionV2(v) && validUUIDFieldV2(v, "claimId") && validUUIDFieldV2(v, "authorizationUseId") && validFixedFieldV2(v, "claimSecret", DeviceAuthenticationV2CredentialBytes) && validUnixFieldV2(v, "expiresAt") && validEnrollmentProofV2(v, "challengeExpiresAt")
	case "preauthorized-claim-refused":
		return exact("messageType", "protocolVersion", "reason") && protocolVersionV2(v) && v["reason"] == "authorization-refused"
	case "preauthorized-prepare-initiation":
		mode, ok := preauthText(v["prepareMode"])
		if !ok || (mode != "first" && mode != "recover") {
			return false
		}
		keys := []string{"messageType", "protocolVersion", "serializerVersion", "prepareMode", "instanceId", "authorizationId", "keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant", "proposedDeviceName", "publicKey", "trustedResponseSigningEpochs", "signature"}
		if mode == "first" {
			keys = append(keys, "preAuthorization")
		}
		_, e := BuildPreauthorisedRequestSignedBytesV2(v)
		return exactKeysV2(v, keys...) && e == nil
	case "preauthorized-reconciliation-request":
		return exact("messageType", "protocolVersion", "serializerVersion", "instanceId", "authorizationId", "keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant", "proposedDeviceName", "publicKey", "trustedResponseSigningEpochs", "signature") && func() bool { _, e := BuildPreauthorisedRequestSignedBytesV2(v); return e == nil }()
	case "preauthorized-prepare-created", "preauthorized-reconciliation-disposition":
		_, e := BuildPreauthorisedResponseSignedBytesV2(v)
		return e == nil
	default:
		return false
	}
}

func VerifyPreauthorisedRequestV2(v PreauthorisedRequestV2) (bool, error) {
	raw, err := BuildPreauthorisedRequestSignedBytesV2(v)
	if err != nil {
		return false, err
	}
	keyText, ok := preauthText(v["publicKey"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	key, err := decodeP256PublicKey(keyText)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	signature, ok := preauthText(v["signature"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	sum := sha256.Sum256(raw)
	return ecdsa.Verify(key, sum[:], r, s), nil
}
func VerifyPreauthorisedResponseV2(publicKey string, v PreauthorisedResponseV2) (bool, error) {
	raw, err := BuildPreauthorisedResponseSignedBytesV2(v)
	if err != nil {
		return false, err
	}
	key, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	signature, ok := preauthText(v["serverSignature"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	sum := sha256.Sum256(raw)
	return ecdsa.Verify(key, sum[:], r, s), nil
}

// ParsePreauthorisedRequestSignedBytesV2 strictly decodes the dedicated 16-frame request codec.
func ParsePreauthorisedRequestSignedBytesV2(raw []byte) (PreauthorisedRequestV2, error) {
	f, err := parseFrames(raw)
	if err != nil || len(f) != 16 || string(f[0]) != preauthorisedPrepareDomainV2 && string(f[0]) != preauthorisedReconcileDomainV2 || len(f[1]) != 1 || f[1][0] != 2 || len(f[2]) != 1 || f[2][0] != 1 || string(f[3]) != "POST" {
		return nil, ErrInvalidProtocol
	}
	reconcile := string(f[0]) == preauthorisedReconcileDomainV2
	mode := string(f[5])
	route := PreauthorisedPrepareRouteV2
	if reconcile {
		route = PreauthorisedReconcileRouteV2
	}
	if string(f[4]) != route || (!reconcile && mode != "first" && mode != "recover") || (reconcile && mode != "reconcile") {
		return nil, ErrInvalidProtocol
	}
	uuidAt := func(i int) (string, error) { return encodeUUID(f[i]) }
	fixed := func(i int, n uint64) (string, error) { return encodeBase64URL(f[i], n) }
	inst, e := uuidAt(6)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	auth, e := uuidAt(7)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	fp, e := fixed(8, 32)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	attempt, e := fixed(9, 32)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	nonce, e := fixed(10, 32)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	key, e := fixed(13, 65)
	if e != nil {
		return nil, ErrInvalidProtocol
	}
	var epochs []any
	decoder := json.NewDecoder(bytes.NewReader(f[14]))
	decoder.UseNumber()
	if decoder.Decode(&epochs) != nil {
		return nil, ErrInvalidProtocol
	}
	canonicalEpochs, ok := preauthEpochs(epochs)
	if !ok || !bytes.Equal(canonicalEpochs, f[14]) {
		return nil, ErrInvalidProtocol
	}
	v := PreauthorisedRequestV2{"messageType": "preauthorized-prepare-initiation", "protocolVersion": json.Number("2"), "serializerVersion": json.Number("1"), "prepareMode": mode, "instanceId": inst, "authorizationId": auth, "keyFingerprint": fp, "prepareAttemptNonce": attempt, "requestNonce": nonce, "endpointUpdateVariant": string(f[11]), "proposedDeviceName": string(f[12]), "publicKey": key, "trustedResponseSigningEpochs": epochs}
	if reconcile {
		v["messageType"] = "preauthorized-reconciliation-request"
		delete(v, "prepareMode")
	}
	if mode == "first" {
		cap, e := fixed(15, 32)
		if e != nil {
			return nil, ErrInvalidProtocol
		}
		v["preAuthorization"] = cap
	} else if len(f[15]) != 0 {
		return nil, ErrInvalidProtocol
	}
	return v, nil
}
