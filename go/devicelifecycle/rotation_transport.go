package devicelifecycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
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
	if uint64(len(raw)) > DeviceLifecycleV1RotationIngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) || (&rotationJSONPreflight{raw: raw}).run() != nil {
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

type rotationJSONPreflight struct {
	raw             []byte
	position, nodes int
}

func (p *rotationJSONPreflight) run() error {
	p.space()
	if err := p.value(0); err != nil {
		return err
	}
	p.space()
	if p.position != len(p.raw) {
		return ErrInvalidProtocol
	}
	return nil
}
func (p *rotationJSONPreflight) value(depth int) error {
	p.nodes++
	if uint64(p.nodes) > DeviceLifecycleV1AggregateJsonNodes || p.position >= len(p.raw) {
		return ErrInvalidProtocol
	}
	switch p.raw[p.position] {
	case '{':
		return p.object(depth + 1)
	case '[':
		return p.array(depth + 1)
	case '"':
		_, err := p.string()
		return err
	case 't':
		return p.literal("true")
	case 'f':
		return p.literal("false")
	case 'n':
		return p.literal("null")
	default:
		return p.number()
	}
}
func (p *rotationJSONPreflight) object(depth int) error {
	if uint64(depth) > DeviceLifecycleV1NestingDepth {
		return ErrInvalidProtocol
	}
	p.position++
	p.space()
	if p.take('}') {
		return nil
	}
	keys := map[string]struct{}{}
	for {
		key, err := p.string()
		if err != nil {
			return err
		}
		if _, exists := keys[key]; exists {
			return ErrInvalidProtocol
		}
		keys[key] = struct{}{}
		p.space()
		if !p.take(':') {
			return ErrInvalidProtocol
		}
		p.space()
		if err := p.value(depth); err != nil {
			return err
		}
		p.space()
		if p.take('}') {
			return nil
		}
		if !p.take(',') {
			return ErrInvalidProtocol
		}
		p.space()
	}
}
func (p *rotationJSONPreflight) array(depth int) error {
	if uint64(depth) > DeviceLifecycleV1NestingDepth {
		return ErrInvalidProtocol
	}
	p.position++
	p.space()
	if p.take(']') {
		return nil
	}
	for {
		if err := p.value(depth); err != nil {
			return err
		}
		p.space()
		if p.take(']') {
			return nil
		}
		if !p.take(',') {
			return ErrInvalidProtocol
		}
		p.space()
	}
}
func (p *rotationJSONPreflight) string() (string, error) {
	start := p.position
	if !p.take('"') {
		return "", ErrInvalidProtocol
	}
	for p.position < len(p.raw) {
		b := p.raw[p.position]
		if b == '"' {
			p.position++
			var value string
			if json.Unmarshal(p.raw[start:p.position], &value) != nil {
				return "", ErrInvalidProtocol
			}
			return value, nil
		}
		if b < 0x20 {
			return "", ErrInvalidProtocol
		}
		if b == '\\' {
			p.position++
			if p.position >= len(p.raw) {
				return "", ErrInvalidProtocol
			}
			escaped := p.raw[p.position]
			if escaped == 'u' {
				unit, err := p.hexUnit(p.position + 1)
				if err != nil {
					return "", err
				}
				p.position += 5
				if unit >= 0xd800 && unit <= 0xdbff {
					if p.position+6 > len(p.raw) || p.raw[p.position] != '\\' || p.raw[p.position+1] != 'u' {
						return "", ErrInvalidProtocol
					}
					low, err := p.hexUnit(p.position + 2)
					if err != nil || low < 0xdc00 || low > 0xdfff {
						return "", ErrInvalidProtocol
					}
					p.position += 6
				} else if unit >= 0xdc00 && unit <= 0xdfff {
					return "", ErrInvalidProtocol
				}
			} else if !bytes.ContainsRune([]byte{'"', '\\', '/', 'b', 'f', 'n', 'r', 't'}, rune(escaped)) {
				return "", ErrInvalidProtocol
			} else {
				p.position++
			}
		} else {
			p.position++
		}
	}
	return "", ErrInvalidProtocol
}
func (p *rotationJSONPreflight) hexUnit(start int) (uint16, error) {
	if start+4 > len(p.raw) {
		return 0, ErrInvalidProtocol
	}
	var result uint16
	for _, b := range p.raw[start : start+4] {
		var digit byte
		switch {
		case b >= '0' && b <= '9':
			digit = b - '0'
		case b >= 'a' && b <= 'f':
			digit = b - 'a' + 10
		case b >= 'A' && b <= 'F':
			digit = b - 'A' + 10
		default:
			return 0, ErrInvalidProtocol
		}
		result = result<<4 | uint16(digit)
	}
	return result, nil
}
func (p *rotationJSONPreflight) literal(expected string) error {
	if len(p.raw)-p.position < len(expected) || string(p.raw[p.position:p.position+len(expected)]) != expected {
		return ErrInvalidProtocol
	}
	p.position += len(expected)
	return nil
}
func (p *rotationJSONPreflight) number() error {
	start := p.position
	if p.take('-') && p.position == len(p.raw) {
		return ErrInvalidProtocol
	}
	if p.take('0') {
		if p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
			return ErrInvalidProtocol
		}
	} else {
		if p.position >= len(p.raw) || p.raw[p.position] < '1' || p.raw[p.position] > '9' {
			return ErrInvalidProtocol
		}
		p.position++
		for p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
			p.position++
		}
	}
	if p.take('.') && !p.digits() {
		return ErrInvalidProtocol
	}
	if p.position < len(p.raw) && (p.raw[p.position] == 'e' || p.raw[p.position] == 'E') {
		p.position++
		p.take('+')
		p.take('-')
		if !p.digits() {
			return ErrInvalidProtocol
		}
	}
	if p.position == start {
		return ErrInvalidProtocol
	}
	return nil
}
func (p *rotationJSONPreflight) digits() bool {
	start := p.position
	for p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
		p.position++
	}
	return p.position > start
}
func (p *rotationJSONPreflight) space() {
	for p.position < len(p.raw) && bytes.ContainsRune([]byte(" \t\r\n"), rune(p.raw[p.position])) {
		p.position++
	}
}
func (p *rotationJSONPreflight) take(want byte) bool {
	if p.position < len(p.raw) && p.raw[p.position] == want {
		p.position++
		return true
	}
	return false
}
