package protocol

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"unicode/utf8"
)

// TapTrustEntryV1 is one effective-policy v8 tapTrust entry: the issued
// identity and remote pair and the sources that produced it.
type TapTrustEntryV1 struct {
	Identity string   `json:"identity"`
	Remote   string   `json:"remote"`
	Sources  []string `json:"sources"`
}

// TapTrustPairV1 is one applied pair in a tap trust application report.
type TapTrustPairV1 struct {
	Identity string `json:"identity"`
	Remote   string `json:"remote"`
}

// TapTrustApplicationReportV1 is authenticated evidence for one exact issued
// v8 policy. AppliedTaps is non-nil (possibly empty) exactly when State is
// verified, and nil when State is unavailable.
type TapTrustApplicationReportV1 struct {
	SchemaID        string           `json:"schemaId"`
	ProtocolVersion uint64           `json:"protocolVersion"`
	InstanceID      string           `json:"instanceId"`
	DeviceID        string           `json:"deviceId"`
	PolicyIdentity  PolicyIdentityV1 `json:"policyIdentity"`
	ObservedAt      uint64           `json:"observedAt"`
	State           string           `json:"state"`
	AppliedTaps     []TapTrustPairV1 `json:"appliedTaps,omitempty"`
}

// MarshalJSON keeps an empty verified readback as an explicit empty array,
// which the omitempty tag alone would drop.
func (value TapTrustApplicationReportV1) MarshalJSON() ([]byte, error) {
	type wire TapTrustApplicationReportV1
	if value.AppliedTaps == nil {
		return json.Marshal(wire(value))
	}
	return json.Marshal(struct {
		wire
		AppliedTaps []TapTrustPairV1 `json:"appliedTaps"`
	}{wire(value), value.AppliedTaps})
}

// DecodeTapTrustV1 strictly decodes the original bytes of an effective-policy
// v8 tapTrust array. Unknown or differently cased members, null, duplicate
// members and every semantic rule of ValidateTapTrustV1 are refused. It does
// not authenticate the policy that carried the list.
func DecodeTapTrustV1(raw []byte) ([]TapTrustEntryV1, error) {
	if !tapTrustPreflightV1(raw) {
		return nil, ErrInvalidProtocol
	}
	var entries []TapTrustEntryV1
	if !validPolicyShapeV4(raw, reflect.TypeOf(entries), false) || json.Unmarshal(raw, &entries) != nil || ValidateTapTrustV1(entries) != nil {
		return nil, ErrInvalidProtocol
	}
	return entries, nil
}

// ValidateTapTrustV1 checks a tapTrust list: at most the tap-trust-limits
// count, ascending bytewise identity with no repeat, a valid tap identity, a
// canonical public remote within the tap-operation byte limit and one of the
// admitted sources arrays. An empty (or nil) list is a valid withdrawal.
func ValidateTapTrustV1(entries []TapTrustEntryV1) error {
	if uint64(len(entries)) > TapTrustV1MaximumTaps {
		return ErrInvalidProtocol
	}
	for index, entry := range entries {
		if !validTapTrustPairV1(entry.Identity, entry.Remote) || !validTapTrustSourcesV1(entry.Sources) || (index > 0 && entries[index-1].Identity >= entry.Identity) {
			return ErrInvalidProtocol
		}
	}
	return nil
}

// DecodeTapTrustApplicationReportV1 strictly decodes a report from its
// original bytes under the effective-policy ingress, depth, node and safe
// integer limits. It does not bind the report to an issued policy; call
// VerifyTapTrustApplicationReportBindingV1 for that.
func DecodeTapTrustApplicationReportV1(raw []byte) (TapTrustApplicationReportV1, error) {
	var value TapTrustApplicationReportV1
	if err := decodeStrictJSON(raw, &value); err != nil || !canonicalUnsignedJSONNumbersV1(raw) {
		return TapTrustApplicationReportV1{}, ErrInvalidProtocol
	}
	if !validPolicyShapeV4(raw, reflect.TypeOf(value), false) || ValidateTapTrustApplicationReportV1(value) != nil {
		return TapTrustApplicationReportV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeTapTrustApplicationReportV1 validates and encodes a report.
func EncodeTapTrustApplicationReportV1(value TapTrustApplicationReportV1) ([]byte, error) {
	if ValidateTapTrustApplicationReportV1(value) != nil {
		return nil, ErrInvalidProtocol
	}
	return json.Marshal(value)
}

// ValidateTapTrustApplicationReportV1 checks the report on its own terms.
func ValidateTapTrustApplicationReportV1(value TapTrustApplicationReportV1) error {
	if value.SchemaID != TapTrustApplicationReportV1SchemaID || value.ProtocolVersion != TapTrustApplicationReportV1ProtocolVersion || !allSafe(value.ObservedAt, value.PolicyIdentity.EffectiveRevision) {
		return ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.InstanceID); err != nil {
		return ErrInvalidProtocol
	}
	if _, err := decodeUUID(value.DeviceID); err != nil {
		return ErrInvalidProtocol
	}
	if _, err := decodeBase64URL32(value.PolicyIdentity.AuthenticatedEnvelopeDigest); err != nil {
		return ErrInvalidProtocol
	}
	switch value.State {
	case TapTrustApplicationReportV1StateVerified:
		if value.AppliedTaps == nil || uint64(len(value.AppliedTaps)) > TapTrustV1MaximumTaps {
			return ErrInvalidProtocol
		}
	case TapTrustApplicationReportV1StateUnavailable:
		if value.AppliedTaps != nil {
			return ErrInvalidProtocol
		}
	default:
		return ErrInvalidProtocol
	}
	for index, pair := range value.AppliedTaps {
		if !validTapTrustPairV1(pair.Identity, pair.Remote) || (index > 0 && value.AppliedTaps[index-1].Identity >= pair.Identity) {
			return ErrInvalidProtocol
		}
	}
	return nil
}

// VerifyTapTrustApplicationReportBindingV1 accepts a report only as evidence
// for the exact issued policy: the same instance and device, a policy identity
// equal to the issued one, and every applied pair present with the same
// identity and remote in that policy's tapTrust list.
func VerifyTapTrustApplicationReportBindingV1(report TapTrustApplicationReportV1, instanceID, deviceID string, issued PolicyIdentityV1, tapTrust []TapTrustEntryV1) error {
	if ValidateTapTrustApplicationReportV1(report) != nil || ValidateTapTrustV1(tapTrust) != nil || report.InstanceID != instanceID || report.DeviceID != deviceID || report.PolicyIdentity != issued {
		return ErrInvalidProtocol
	}
	for _, pair := range report.AppliedTaps {
		index, found := slices.BinarySearchFunc(tapTrust, pair.Identity, func(entry TapTrustEntryV1, identity string) int {
			return compareTapTrustIdentityV1(entry.Identity, identity)
		})
		if !found || tapTrust[index].Remote != pair.Remote {
			return ErrInvalidProtocol
		}
	}
	return nil
}

func compareTapTrustIdentityV1(left, right string) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	}
	return 0
}

func validTapTrustPairV1(identity, remote string) bool {
	return uint64(len(identity)) <= TapOperationV1TapNameUTF8Bytes && tapNameV1.MatchString(identity) && uint64(len(remote)) <= TapOperationV1GitRemoteURLUTF8Bytes && canonicalPublicGitRemoteURLV1(remote)
}

func validTapTrustSourcesV1(sources []string) bool {
	for _, admitted := range tapTrustV1SourceSets {
		if slices.Equal(sources, admitted) {
			return true
		}
	}
	return false
}

// canonicalUnsignedJSONNumbersV1 requires every number token to be a plain
// unsigned decimal, as the Swift and TypeScript readers do. The shared strict
// decoder alone would accept an integral spelling such as 1.0 or 1e0.
func canonicalUnsignedJSONNumbersV1(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if number, ok := token.(json.Number); ok && !canonicalUnsignedDecimalV1(number.String()) {
			return false
		}
	}
}

func canonicalUnsignedDecimalV1(text string) bool {
	if text == "0" {
		return true
	}
	if text == "" || text[0] < '1' || text[0] > '9' {
		return false
	}
	for index := 1; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}
	return true
}

// tapTrustPreflightV1 applies the effective-policy original-byte budget and
// strict JSON grammar to a bare tapTrust array.
func tapTrustPreflightV1(raw []byte) bool {
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return false
	}
	preflight := jsonPreflight{raw: raw}
	return preflight.run() == nil
}
