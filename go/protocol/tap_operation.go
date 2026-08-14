package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const TapOperationDomainV1 = "brewmdm.tap-operation"

const (
	TapOperationRequestV1SchemaID = "urn:brewmdm:protocol:tap-operation-request:v1"
	TapOperationOfferV1SchemaID   = "urn:brewmdm:protocol:tap-operation-offer:v1"
)

const (
	TapConnectionTrustV1SystemPKISameOrigin = "https-system-pki-same-origin/v1"
	TapCredentialHandoffV1None              = "none"
)

type TapOperationV1 struct {
	Name              string `json:"name"`
	GitRemoteURL      string `json:"gitRemoteURL"`
	ConnectionTrust   string `json:"connectionTrust"`
	CredentialHandoff string `json:"credentialHandoff"`
}

type TapOperationRequestV1 struct {
	OperationBaseV1
	OperationID          string                    `json:"operationId"`
	Tap                  TapOperationV1            `json:"tap"`
	TargetSnapshotDigest string                    `json:"targetSnapshotDigest"`
	Creator              OperationRequestCreatorV1 `json:"creator"`
	CreatedAt            uint64                    `json:"createdAt"`
}

type TapOperationOfferV1 struct {
	OperationBaseV1
	OperationID       string           `json:"operationId"`
	DeliveryAttemptID string           `json:"deliveryAttemptId"`
	RequestDigest     string           `json:"requestDigest"`
	TargetBinding     TargetBindingV1  `json:"targetBinding"`
	Tap               TapOperationV1   `json:"tap"`
	PolicyIdentity    PolicyIdentityV1 `json:"policyIdentity"`
	OfferedAt         uint64           `json:"offeredAt"`
	LeaseExpiresAt    uint64           `json:"leaseExpiresAt"`
	OfferDigest       string           `json:"offerDigest"`
}

type TapOperationOfferDraftV1 struct {
	OperationID       string           `json:"operationId"`
	DeliveryAttemptID string           `json:"deliveryAttemptId"`
	RequestDigest     string           `json:"requestDigest"`
	TargetBinding     TargetBindingV1  `json:"targetBinding"`
	Tap               TapOperationV1   `json:"tap"`
	PolicyIdentity    PolicyIdentityV1 `json:"policyIdentity"`
	OfferedAt         uint64           `json:"offeredAt"`
	LeaseExpiresAt    uint64           `json:"leaseExpiresAt"`
}

var tapNameV1 = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$`)
var tapDNSLabelV1 = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func NewTapOperationRequestV1() TapOperationRequestV1 {
	return TapOperationRequestV1{OperationBaseV1: OperationBaseV1{SchemaID: TapOperationRequestV1SchemaID, ProtocolVersion: TapOperationV1ProtocolVersion}}
}

func BuildTapOperationBytesV1(value any) ([]byte, error) {
	schemaID, valid := validateTapOperationV1(value)
	if !valid {
		return nil, fmt.Errorf("invalid tap operation")
	}
	raw, err := canonicalOperationJSON(value)
	if err != nil {
		return nil, fmt.Errorf("invalid tap operation")
	}
	return frameOperationV1([][]byte{[]byte(TapOperationDomainV1), []byte(schemaID), raw}, OperationCommandFrameLengthBytes)
}

func HashTapOperationV1(value any) ([sha256.Size]byte, error) {
	raw, err := BuildTapOperationBytesV1(value)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func BuildTapOperationOfferBytesV1(value TapOperationOfferDraftV1) ([]byte, error) {
	if !validTapOfferDraftV1(value) {
		return nil, fmt.Errorf("invalid tap operation")
	}
	raw, err := canonicalOperationJSON(struct {
		OperationBaseV1
		TapOperationOfferDraftV1
	}{OperationBaseV1{TapOperationOfferV1SchemaID, TapOperationV1ProtocolVersion}, value})
	if err != nil {
		return nil, fmt.Errorf("invalid tap operation")
	}
	return frameOperationV1([][]byte{[]byte(TapOperationDomainV1), []byte(TapOperationOfferV1SchemaID), raw}, OperationCommandFrameLengthBytes)
}

func HashTapOperationOfferV1(value TapOperationOfferDraftV1) ([sha256.Size]byte, error) {
	raw, err := BuildTapOperationOfferBytesV1(value)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func BuildTapOperationOfferV1(value TapOperationOfferDraftV1) (TapOperationOfferV1, error) {
	digest, err := HashTapOperationOfferV1(value)
	if err != nil {
		return TapOperationOfferV1{}, err
	}
	offer := TapOperationOfferV1{
		OperationBaseV1: OperationBaseV1{TapOperationOfferV1SchemaID, TapOperationV1ProtocolVersion},
		OperationID:     value.OperationID, DeliveryAttemptID: value.DeliveryAttemptID,
		RequestDigest: value.RequestDigest, TargetBinding: value.TargetBinding, Tap: value.Tap,
		PolicyIdentity: value.PolicyIdentity, OfferedAt: value.OfferedAt,
		LeaseExpiresAt: value.LeaseExpiresAt, OfferDigest: EncodeOperationDigestV1(digest),
	}
	if _, valid := validateTapOperationV1(offer); !valid {
		return TapOperationOfferV1{}, fmt.Errorf("invalid tap operation")
	}
	return offer, nil
}

func VerifyTapOperationOfferDigestV1(value TapOperationOfferV1) bool {
	if _, valid := validateTapOperationV1(value); !valid {
		return false
	}
	digest, err := HashTapOperationOfferV1(TapOperationOfferDraftV1{
		OperationID: value.OperationID, DeliveryAttemptID: value.DeliveryAttemptID,
		RequestDigest: value.RequestDigest, TargetBinding: value.TargetBinding, Tap: value.Tap,
		PolicyIdentity: value.PolicyIdentity, OfferedAt: value.OfferedAt, LeaseExpiresAt: value.LeaseExpiresAt,
	})
	return err == nil && EncodeOperationDigestV1(digest) == value.OfferDigest
}

func DecodeTapOperationRequestV1(raw []byte) (TapOperationRequestV1, error) {
	return decodeTapOperationV1(raw, TapOperationRequestV1SchemaID, []string{"schemaId", "protocolVersion", "operationId", "tap", "targetSnapshotDigest", "creator", "createdAt"}, func(value TapOperationRequestV1) bool { _, valid := validateTapOperationV1(value); return valid })
}

func DecodeTapOperationOfferV1(raw []byte) (TapOperationOfferV1, error) {
	value, err := decodeTapOperationV1(raw, TapOperationOfferV1SchemaID, []string{"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "tap", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest"}, func(value TapOperationOfferV1) bool { _, valid := validateTapOperationV1(value); return valid })
	if err != nil || !VerifyTapOperationOfferDigestV1(value) {
		return TapOperationOfferV1{}, fmt.Errorf("invalid tap operation")
	}
	return value, nil
}

func decodeTapOperationV1[T any](raw []byte, schema string, fields []string, valid func(T) bool) (T, error) {
	var zero T
	if uint64(len(raw)) > TapOperationV1OuterIngressBytes || !utf8.Valid(raw) || !validOperationJSONStructureV1(raw, TapOperationV1NestingDepth, TapOperationV1AggregateJsonNodes) || hasDuplicateOperationJSONKeys(raw) {
		return zero, fmt.Errorf("invalid tap operation")
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || !exactOperationRawKeysV1(root, fields) || string(root["schemaId"]) != `"`+schema+`"` {
		return zero, fmt.Errorf("invalid tap operation")
	}
	for _, field := range fields {
		if operationRawNullV1(root[field]) {
			return zero, fmt.Errorf("invalid tap operation")
		}
	}
	var tap map[string]json.RawMessage
	if json.Unmarshal(root["tap"], &tap) != nil || !exactOperationRawKeysV1(tap, []string{"name", "gitRemoteURL", "connectionTrust", "credentialHandoff"}) {
		return zero, fmt.Errorf("invalid tap operation")
	}
	for _, value := range tap {
		if operationRawNullV1(value) {
			return zero, fmt.Errorf("invalid tap operation")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value T
	if decoder.Decode(&value) != nil || !valid(value) {
		return zero, fmt.Errorf("invalid tap operation")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return zero, fmt.Errorf("invalid tap operation")
	}
	return value, nil
}

func validateTapOperationV1(value any) (string, bool) {
	switch v := value.(type) {
	case TapOperationRequestV1:
		return TapOperationRequestV1SchemaID, v.SchemaID == TapOperationRequestV1SchemaID && v.ProtocolVersion == TapOperationV1ProtocolVersion && operationUUIDV1.MatchString(v.OperationID) && validTapV1(v.Tap) && validDigestV1(v.TargetSnapshotDigest) && ValidOperationRequestCreatorV1(v.Creator) && safeOperationIntegerV1(v.CreatedAt)
	case TapOperationOfferV1:
		return TapOperationOfferV1SchemaID, v.SchemaID == TapOperationOfferV1SchemaID && v.ProtocolVersion == TapOperationV1ProtocolVersion && validTapOfferDraftV1(TapOperationOfferDraftV1{v.OperationID, v.DeliveryAttemptID, v.RequestDigest, v.TargetBinding, v.Tap, v.PolicyIdentity, v.OfferedAt, v.LeaseExpiresAt}) && validDigestV1(v.OfferDigest)
	default:
		return "", false
	}
}

func validTapOfferDraftV1(value TapOperationOfferDraftV1) bool {
	return operationUUIDV1.MatchString(value.OperationID) && operationUUIDV1.MatchString(value.DeliveryAttemptID) && validDigestV1(value.RequestDigest) && validateBindingV1(value.TargetBinding) == nil && validTapV1(value.Tap) && validPolicyV1(value.PolicyIdentity) && safeOperationIntegerV1(value.OfferedAt) && safeOperationIntegerV1(value.LeaseExpiresAt) && value.LeaseExpiresAt > value.OfferedAt && value.LeaseExpiresAt-value.OfferedAt <= OperationTransportOfferLeaseSeconds
}

func validTapV1(value TapOperationV1) bool {
	return uint64(len(value.Name)) <= TapOperationV1TapNameUTF8Bytes && tapNameV1.MatchString(value.Name) && uint64(len(value.GitRemoteURL)) <= TapOperationV1GitRemoteURLUTF8Bytes && canonicalPublicGitRemoteURLV1(value.GitRemoteURL) && value.ConnectionTrust == TapConnectionTrustV1SystemPKISameOrigin && value.CredentialHandoff == TapCredentialHandoffV1None
}

func canonicalPublicGitRemoteURLV1(value string) bool {
	if !strings.HasPrefix(value, "https://") || !isASCIIStringV1(value) {
		return false
	}
	pathStart := strings.IndexByte(value[len("https://"):], '/')
	if pathStart < 0 {
		return false
	}
	authority := value[len("https://") : len("https://")+pathStart]
	if authority == "" || strings.ContainsAny(authority, "@:") || authority != strings.ToLower(authority) || strings.HasSuffix(authority, ".") || net.ParseIP(authority) != nil || authority == "localhost" || strings.HasSuffix(authority, ".local") {
		return false
	}
	labels := strings.Split(authority, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !tapDNSLabelV1.MatchString(label) {
			return false
		}
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host != authority || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Port() != "" || parsed.Opaque != "" || parsed.RawPath != "" || parsed.String() != value {
		return false
	}
	if !strings.HasPrefix(parsed.Path, "/") || parsed.Path == "/" || strings.HasSuffix(parsed.Path, "/") || strings.Contains(parsed.Path, "\\") || strings.Contains(parsed.Path, "%") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func isASCIIStringV1(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] >= 0x80 {
			return false
		}
	}
	return true
}
