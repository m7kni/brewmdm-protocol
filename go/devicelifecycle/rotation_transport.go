package devicelifecycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

type RotationInitiation struct{ ProposedPublicKey string }
type RotationProof struct{ ProofKind, ChallengeID, Signature string }
type RotationCompletion struct{ AuthorizeProof, PossessionProof RotationProof }

func DecodeDeviceKeyRotationInitiationV1(raw []byte) (RotationInitiation, error) {
	value, err := decodeRotationRequestJSON(raw)
	if err != nil || !rotationExactKeys(value, "messageType", "protocolVersion", "proposedPublicKey") || value["messageType"] != "device-key-rotation-initiation" || !rotationVersion(value) {
		return RotationInitiation{}, ErrInvalidProtocol
	}
	key, ok := rotationText(value, "proposedPublicKey")
	if !ok {
		return RotationInitiation{}, ErrInvalidProtocol
	}
	if _, err := decodeP256PublicKey(key); err != nil {
		return RotationInitiation{}, ErrInvalidProtocol
	}
	return RotationInitiation{ProposedPublicKey: key}, nil
}

func DecodeDeviceKeyRotationCompletionV1(raw []byte) (RotationCompletion, error) {
	value, err := decodeRotationRequestJSON(raw)
	if err != nil || !rotationExactKeys(value, "messageType", "protocolVersion", "authorizeProof", "possessionProof") || value["messageType"] != "device-key-rotation-completion" || !rotationVersion(value) {
		return RotationCompletion{}, ErrInvalidProtocol
	}
	authorize, ok := rotationProof(value["authorizeProof"], "device-key-rotation-authorize")
	if !ok {
		return RotationCompletion{}, ErrInvalidProtocol
	}
	possession, ok := rotationProof(value["possessionProof"], "device-key-rotation-possession")
	if !ok {
		return RotationCompletion{}, ErrInvalidProtocol
	}
	return RotationCompletion{AuthorizeProof: authorize, PossessionProof: possession}, nil
}

func decodeRotationRequestJSON(raw []byte) (map[string]any, error) {
	if uint64(len(raw)) > DeviceLifecycleV1RotationIngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return nil, ErrInvalidProtocol
	}
	rules := strictjson.Preflight{MaximumDepth: DeviceLifecycleV1NestingDepth, MaximumNodes: DeviceLifecycleV1AggregateJsonNodes}
	if !rules.Valid(raw) {
		return nil, ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, ErrInvalidProtocol
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidProtocol
	}
	value, ok := decoded.(map[string]any)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}

func rotationProof(raw any, kind string) (RotationProof, bool) {
	value, ok := raw.(map[string]any)
	if !ok || !rotationExactKeys(value, "proofKind", "challengeId", "signature") || value["proofKind"] != kind {
		return RotationProof{}, false
	}
	challengeID, ok := rotationText(value, "challengeId")
	if !ok {
		return RotationProof{}, false
	}
	if _, err := decodeUUID(challengeID); err != nil {
		return RotationProof{}, false
	}
	signature, ok := rotationText(value, "signature")
	if !ok {
		return RotationProof{}, false
	}
	if _, _, err := decodeP1363Signature(signature); err != nil {
		return RotationProof{}, false
	}
	return RotationProof{ProofKind: kind, ChallengeID: challengeID, Signature: signature}, true
}
func rotationVersion(value map[string]any) bool {
	number, ok := value["protocolVersion"].(json.Number)
	if !ok {
		return false
	}
	parsed, err := strconv.ParseFloat(number.String(), 64)
	return err == nil && !math.IsInf(parsed, 0) && !math.IsNaN(parsed) && math.Trunc(parsed) == parsed && parsed >= 0 &&
		parsed <= float64(DeviceLifecycleV1MaximumSafeInteger) && uint64(parsed) == DeviceLifecycleV1ProtocolVersion
}
func rotationText(value map[string]any, key string) (string, bool) {
	field, ok := value[key].(string)
	if !ok || field == "" || uint64(len(field)) > DeviceLifecycleV1RegisteredRouteUTF8Bytes {
		return "", false
	}
	for _, scalar := range field {
		if scalar <= 0x1f || (scalar >= 0x7f && scalar <= 0x9f) {
			return "", false
		}
	}
	return field, true
}
func rotationExactKeys(value map[string]any, expected ...string) bool {
	if len(value) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}
