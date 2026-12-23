package enrollmentcommitment

import (
	"encoding/json"
	"unicode"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

// SessionV2 is the credential issued with a first completion. It is the
// device-session message of device authentication v2.
type SessionV2 struct {
	MessageType         string `json:"messageType"`
	ProtocolVersion     uint8  `json:"protocolVersion"`
	AuthorizationScheme string `json:"authorizationScheme"`
	SessionToken        string `json:"sessionToken"`
	IssuedAt            uint64 `json:"issuedAt"`
	IdleExpiresAt       uint64 `json:"idleExpiresAt"`
	ExpiresAt           uint64 `json:"expiresAt"`
}

// CompletionV2 is the answer to a completed commitment v2 claim. Session is
// present only when CredentialState is issued. A replay returns the stored
// receipt and never a second credential.
type CompletionV2 struct {
	CredentialState string     `json:"credentialState"`
	Receipt         ReceiptV2  `json:"receipt"`
	Session         *SessionV2 `json:"session,omitempty"`
}

// HeldClaimV2 is what a client already holds when a completion arrives. Fill it
// from the claim and the challenge the client signed, never from the response.
//
// Placement has one exception. For a pre-authorised claim the token fixes the
// placement and no earlier message tells the client, so take it from the decoded
// receipt. That comparison then always passes and proves nothing: the placement
// is only what the server reports, so a client decides nothing from it. The
// server takes it from the token's own record. All other checks still hold.
type HeldClaimV2 struct {
	ClaimID    string
	DeviceName string
	Placement  *string
	Commitment SignedEnvelopeV2
}

// DecodeReceiptV2 validates a stored receipt. It does not match the receipt to a claim.
func DecodeReceiptV2(raw []byte) (ReceiptV2, error) {
	object, err := strictReceiptObject(raw)
	if err != nil {
		return ReceiptV2{}, err
	}
	return receiptFromObject(object)
}

// DecodeCompletionV2 validates a completion response. Select this revision from
// the held claim, not from the shape of the response, and then call
// RequireReceiptMatchesClaimV2 before using it.
func DecodeCompletionV2(raw []byte) (CompletionV2, error) {
	object, err := strictReceiptObject(raw)
	if err != nil {
		return CompletionV2{}, err
	}
	members := []string{"credentialState", "receipt"}
	if object["credentialState"] == CredentialStateIssuedV2 {
		members = append(members, "session")
	}
	receiptObject, ok := object["receipt"].(map[string]any)
	if !ok || !exactKeys(object, members...) {
		return CompletionV2{}, ErrInvalidProtocol
	}
	receipt, err := receiptFromObject(receiptObject)
	if err != nil {
		return CompletionV2{}, err
	}
	state, _ := object["credentialState"].(string)
	value := CompletionV2{CredentialState: state, Receipt: receipt}
	if state == CredentialStateIssuedV2 {
		sessionObject, ok := object["session"].(map[string]any)
		if !ok || !exactKeys(sessionObject, completionSessionMembersV2...) || !numberMembers(sessionObject, "issuedAt", "idleExpiresAt", "expiresAt") {
			return CompletionV2{}, ErrInvalidProtocol
		}
		encoded, _ := json.Marshal(sessionObject)
		value.Session = &SessionV2{}
		if json.Unmarshal(encoded, value.Session) != nil {
			return CompletionV2{}, ErrInvalidProtocol
		}
	}
	if err := value.Validate(); err != nil {
		return CompletionV2{}, err
	}
	return value, nil
}

// Validate refuses a typed receipt that is not a complete, valid record. Run it
// before a receipt is stored and on every receipt filled without a decoder.
func (r ReceiptV2) Validate() error {
	if r.ProtocolVersion != DeviceEnrollmentReceiptV2ProtocolVersion ||
		!validReceiptText(r.DeviceName, deviceauthv2.DeviceAuthenticationV2DeviceNameUTF8Bytes) ||
		(r.Placement != nil && !validReceiptText(*r.Placement, deviceauthv2.DeviceAuthenticationV2PlacementUTF8Bytes)) ||
		!validPolicyVersions(r.DeviceAuthorityVersion, r.ExpectedPolicyKeyEpoch) ||
		!validTripleV2(r.Platform, r.DeviceIdentityCustody, r.HomebrewPrefix) ||
		r.SessionAbsoluteExpiresAt > DeviceEnrollmentCommitmentV1MaximumUnixSeconds ||
		r.EnrolledAt > r.SessionAbsoluteExpiresAt ||
		r.SessionIdleExpiresAt != r.EnrolledAt+deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds ||
		r.SessionAbsoluteExpiresAt != r.EnrolledAt+deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds {
		return ErrInvalidProtocol
	}
	return validUUIDs(r.InstanceID, r.ClaimID, r.DeviceID, r.KeyID, r.SessionID)
}

// Validate refuses a completion whose credential does not fit its receipt.
func (c CompletionV2) Validate() error {
	if err := c.Receipt.Validate(); err != nil {
		return err
	}
	switch c.CredentialState {
	case CredentialStateNotReissuedV2:
		if c.Session != nil {
			return ErrInvalidProtocol
		}
		return nil
	case CredentialStateIssuedV2:
		s := c.Session
		if s == nil || s.MessageType != "device-session" || s.AuthorizationScheme != "Bearer" ||
			uint64(s.ProtocolVersion) != deviceauthv2.DeviceAuthenticationV2ProtocolVersion ||
			s.IssuedAt != c.Receipt.EnrolledAt || s.IdleExpiresAt != c.Receipt.SessionIdleExpiresAt ||
			s.ExpiresAt != c.Receipt.SessionAbsoluteExpiresAt {
			return ErrInvalidProtocol
		}
		_, err := decodeBase64(s.SessionToken, deviceauthv2.DeviceAuthenticationV2CredentialBytes)
		return err
	default:
		return ErrInvalidProtocol
	}
}

// RequireReceiptMatchesClaimV2 refuses a receipt that does not repeat the held
// claim and the commitment signed for it. Run it on a first answer and on every
// replay, before writing a local binding or using a session credential.
func RequireReceiptMatchesClaimV2(held HeldClaimV2, receipt ReceiptV2) error {
	commitment := held.Commitment
	if !validEnvelopeV2(commitment) || receipt.Validate() != nil {
		return ErrInvalidProtocol
	}
	if receipt.ClaimID != held.ClaimID || receipt.InstanceID != commitment.InstanceID ||
		receipt.DeviceID != commitment.DeviceID || receipt.KeyID != commitment.KeyID ||
		receipt.DeviceName != held.DeviceName || !equalOptional(receipt.Placement, held.Placement) ||
		receipt.DeviceAuthorityVersion != commitment.DeviceAuthorityVersion ||
		!equalOptional(receipt.ExpectedPolicyKeyEpoch, commitment.ExpectedPolicyKeyEpoch) {
		return ErrInvalidProtocol
	}
	return RequireEqualCustodyV2(commitment.Platform, commitment.DeviceIdentityCustody,
		CustodyTripleV2{commitment.Platform, commitment.DeviceIdentityCustody, commitment.HomebrewPrefix},
		CustodyTripleV2{receipt.Platform, receipt.DeviceIdentityCustody, receipt.HomebrewPrefix})
}

func strictReceiptObject(raw []byte) (map[string]any, error) {
	object, err := strictObject(raw)
	if err != nil || strictjson.HasUnpairedSurrogateEscape(raw) {
		return nil, ErrInvalidProtocol
	}
	return object, nil
}

func receiptFromObject(object map[string]any) (ReceiptV2, error) {
	if !exactKeys(object, receiptMembersV2...) || !numberMembers(object, "enrolledAt", "sessionIdleExpiresAt", "sessionAbsoluteExpiresAt") {
		return ReceiptV2{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var value ReceiptV2
	if json.Unmarshal(encoded, &value) != nil || value.Validate() != nil {
		return ReceiptV2{}, ErrInvalidProtocol
	}
	return value, nil
}

// numberMembers refuses null, which would otherwise decode to zero, a valid Unix second.
func numberMembers(object map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := object[key].(json.Number); !ok {
			return false
		}
	}
	return true
}

func validReceiptText(value string, maximumBytes uint64) bool {
	if value == "" || uint64(len(value)) > maximumBytes || !utf8.ValidString(value) {
		return false
	}
	for _, scalar := range value {
		if unicode.IsControl(scalar) {
			return false
		}
	}
	return true
}

func validPolicyVersions(authority uint64, epoch *uint64) bool {
	safe := func(value uint64) bool {
		return value >= DeviceEnrollmentCommitmentV1MinimumPositiveInteger && value <= DeviceEnrollmentCommitmentV1MaximumSafeInteger
	}
	return safe(authority) && (epoch == nil || safe(*epoch))
}

func validUUIDs(values ...string) error {
	for _, value := range values {
		if _, err := decodeUUID(value); err != nil {
			return err
		}
	}
	return nil
}

func equalOptional[T comparable](left, right *T) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}
