package upgradesafety

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	uuidV1     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestV1   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	identityV1 = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$`)
	blockerV1  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$`)
)

func DecodeStatusV1(raw []byte) (StatusV1, error) {
	var value StatusV1
	if uint64(len(raw)) > StatusIngressBytes || strictDecode(raw, &value) != nil || !ValidStatusV1(value) {
		return StatusV1{}, errors.New("invalid upgrade-safety status")
	}
	return value, nil
}

func DecodeReceiptV1(raw []byte) (ReceiptV1, error) {
	var value ReceiptV1
	if uint64(len(raw)) > ReceiptIngressBytes || strictDecode(raw, &value) != nil || !ValidReceiptV1(value) {
		return ReceiptV1{}, errors.New("invalid upgrade-safety receipt")
	}
	return value, nil
}

func ValidTransitionV1(from, to StateV1) bool { _, ok := TransitionsV1[from][to]; return ok }

func ValidStatusV1(v StatusV1) bool {
	if v.SchemaID != StatusSchemaIDV1 || v.ProtocolVersion != ProtocolVersion || !uuidV1.MatchString(v.DeferralID) || v.Sequence > MaximumStatusSequence || !uuidV1.MatchString(v.InstanceID) || !uuidV1.MatchString(v.DeviceID) || !uuidV1.MatchString(v.OperationID) || !uuidV1.MatchString(v.DeliveryAttemptID) || !validDigest(v.OfferDigest) || v.PolicyIdentity.EffectiveRevision > MaximumSafeInteger || !validDigest(v.PolicyIdentity.AuthenticatedEnvelopeDigest) || (v.Package.Kind != "formula" && v.Package.Kind != "cask") || uint64(len(v.Package.Identity)) > 229 || !identityV1.MatchString(v.Package.Identity) || len(v.TargetVersion) == 0 || uint64(len(v.TargetVersion)) > 8192 || !utf8.ValidString(v.TargetVersion) || !uuidV1.MatchString(v.UpgradeRequirementID) || v.DeadlineAt != nil && *v.DeadlineAt > MaximumUnixSeconds || !validDisposition(v.DeadlineDisposition) || !validState(v.State) || v.DeferralCount > MaximumDeferralCount || v.ObservedAt > MaximumUnixSeconds || !validOptionalUnix(v.NextEvaluationAt) || !validOptionalUnix(v.NotificationGraceStartedAt) || !validOptionalUnix(v.OperationStartReceiptAcceptedAt) || !validDigest(v.StatusDigest) {
		return false
	}
	if v.Sequence == 0 {
		if v.PreviousStatusDigest != nil || v.State != StateV1Evaluating {
			return false
		}
	} else if v.PreviousStatusDigest == nil || !validDigest(*v.PreviousStatusDigest) {
		return false
	}
	if v.DeadlineAt == nil && (v.DeadlineDisposition != DeadlineDispositionV1NotReached || v.State == StateV1DeadlineForced || v.State == StateV1DeadlineBlockedDetectionUnavailable) {
		return false
	}
	noObservation := v.State == StateV1Evaluating || v.State == StateV1DetectionUnavailable || v.State == StateV1DeadlineBlockedDetectionUnavailable || v.State == StateV1SupersededPolicyChanged || v.State == StateV1CancelledRequirementRemoved || v.State == StateV1SupersededOperationInvalidated
	if noObservation {
		if v.ObservedBlockingProcesses != nil || v.ObservedBlockingProcessCount != nil {
			return false
		}
	} else if !validObserved(v.ObservedBlockingProcesses, v.ObservedBlockingProcessCount) {
		return false
	}
	if (v.State == StateV1DeferredBlockingProcess || v.State == StateV1NotificationGrace) && (v.ObservedBlockingProcesses == nil || len(*v.ObservedBlockingProcesses) == 0) {
		return false
	}
	needsNext := v.State == StateV1DeferredBlockingProcess || v.State == StateV1NotificationGrace || v.State == StateV1DetectionUnavailable || v.State == StateV1DeadlineBlockedDetectionUnavailable
	if needsNext {
		if v.NextEvaluationAt == nil || *v.NextEvaluationAt <= v.ObservedAt {
			return false
		}
	} else if v.NextEvaluationAt != nil {
		return false
	}
	if v.State == StateV1NotificationGrace && (v.NotificationGraceStartedAt == nil || *v.NotificationGraceStartedAt != v.ObservedAt || v.NextEvaluationAt == nil || *v.NextEvaluationAt != *v.NotificationGraceStartedAt+NotifyThenProceedGraceSeconds) {
		return false
	}
	if v.State == StateV1DeferredBlockingProcess && v.NotificationGraceStartedAt != nil || v.State == StateV1DeadlineForced && v.DeadlineDisposition != DeadlineDispositionV1Forced || v.State == StateV1DeadlineBlockedDetectionUnavailable && v.DeadlineDisposition == DeadlineDispositionV1NotReached {
		return false
	}
	if (v.State == StateV1Started) != (v.OperationStartReceiptAcceptedAt != nil) {
		return false
	}
	_, expected, err := StatusDigestV1(v)
	return err == nil && expected == v.StatusDigest
}

func ValidReceiptV1(v ReceiptV1) bool {
	if v.SchemaID != ReceiptSchemaIDV1 || v.ProtocolVersion != ProtocolVersion || !uuidV1.MatchString(v.DeferralID) || v.Sequence > MaximumStatusSequence || !validDigest(v.StatusDigest) || !validState(v.AcceptedState) || v.AcceptedAt > MaximumUnixSeconds || !validDigest(v.ReceiptDigest) {
		return false
	}
	_, expected, err := ReceiptDigestV1(v)
	return err == nil && expected == v.ReceiptDigest
}

func StatusDigestV1(v StatusV1) ([]byte, string, error)   { return recordDigest(v, "statusDigest") }
func ReceiptDigestV1(v ReceiptV1) ([]byte, string, error) { return recordDigest(v, "receiptDigest") }

func recordDigest(value any, omitted string) ([]byte, string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, "", err
	}
	delete(object, omitted)
	var out bytes.Buffer
	if err := canonical(&out, object); err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(out.Bytes())
	return out.Bytes(), base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func canonical(out *bytes.Buffer, value any) error {
	switch value := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if value {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		raw, _ := json.Marshal(value)
		writeCanonicalJSONString(out, raw)
	case json.Number:
		if strings.ContainsAny(value.String(), ".eE+-") && value.String() != "0" {
			return errors.New("non-canonical integer")
		}
		integer, err := strconv.ParseUint(value.String(), 10, 64)
		if err != nil || integer > MaximumSafeInteger {
			return errors.New("invalid integer")
		}
		out.WriteString(value.String())
	case []any:
		out.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := canonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := canonical(out, key); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := canonical(out, value[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical value %T", value)
	}
	return nil
}

func writeCanonicalJSONString(out *bytes.Buffer, encoded []byte) {
	for index := 0; index < len(encoded); {
		if encoded[index] != '\\' {
			out.WriteByte(encoded[index])
			index++
			continue
		}
		start := index
		for index < len(encoded) && encoded[index] == '\\' {
			index++
		}
		runLength := index - start
		if runLength%2 == 1 && index+5 <= len(encoded) && encoded[index] == 'u' {
			var replacement string
			switch string(encoded[index+1 : index+5]) {
			case "003c":
				replacement = "<"
			case "003e":
				replacement = ">"
			case "0026":
				replacement = "&"
			case "2028":
				replacement = " "
			case "2029":
				replacement = " "
			}
			if replacement != "" {
				out.Write(encoded[start : index-1])
				out.WriteString(replacement)
				index += 5
				continue
			}
		}
		out.Write(encoded[start:index])
	}
}

func strictDecode(raw []byte, target any) error {
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return errors.New("invalid utf8")
	}
	if !validJSONStructure(raw) {
		return errors.New("invalid json structure")
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing json")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return errors.New("not object")
	}
	var expected int
	switch target.(type) {
	case *StatusV1:
		expected = 25
	case *ReceiptV1:
		expected = 8
	}
	if len(object) != expected {
		return errors.New("missing member")
	}
	return nil
}

func validJSONStructure(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if err := walkJSONValue(decoder, 0, &nodes); err != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

func walkJSONValue(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	depth := parentDepth + 1
	if depth > NestingDepth {
		return errors.New("json nesting depth exceeded")
	}
	*nodes++
	if *nodes > AggregateJsonNodes {
		return errors.New("json aggregate node limit exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		if number, isNumber := token.(json.Number); isNumber && !validCanonicalUnsignedInteger(number.String()) {
			return errors.New("non-canonical unsigned integer")
		}
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return keyErr
			}
			key, isString := keyToken.(string)
			if !isString {
				return errors.New("invalid object member")
			}
			if _, duplicate := seen[key]; duplicate {
				return errors.New("duplicate object member")
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := walkJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected json delimiter")
	}
	_, err = decoder.Token()
	return err
}

func validCanonicalUnsignedInteger(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value[0] < '1' || value[0] > '9' {
		return false
	}
	for index := 1; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed <= MaximumSafeInteger
}

func rejectDuplicateMembers(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := map[string]struct{}{}
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				if !ok {
					return errors.New("invalid member")
				}
				if _, found := keys[key]; found {
					return errors.New("duplicate member")
				}
				keys[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("unexpected delimiter")
		}
	}
	return walk()
}

func validDigest(value string) bool {
	if !digestV1.MatchString(value) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && uint64(len(raw)) == DigestBytes && base64.RawURLEncoding.EncodeToString(raw) == value
}
func validState(value StateV1) bool { _, ok := TransitionsV1[value]; return ok }
func validDisposition(value DeadlineDispositionV1) bool {
	return value == DeadlineDispositionV1NotReached || value == DeadlineDispositionV1BlockedDetectionUnavailable || value == DeadlineDispositionV1Forced
}
func validOptionalUnix(value *uint64) bool { return value == nil || *value <= MaximumUnixSeconds }
func validObserved(values *[]ObservedBlockingProcessV1, count *uint64) bool {
	if values == nil || count == nil || uint64(len(*values)) != *count || *count > 32 {
		return false
	}
	previous := ""
	for _, value := range *values {
		if value.Kind != "bundle-identifier" || len(value.Value) == 0 || len(value.Value) > 255 || !blockerV1.MatchString(value.Value) || value.Value <= previous {
			return false
		}
		previous = value.Value
	}
	return true
}
