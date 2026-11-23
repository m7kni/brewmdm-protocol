package endpointupdate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	ManifestDomainV1 = "brewmdm.endpoint-update-manifest"
	RollbackDomainV1 = "brewmdm.rollback-directive"
	manifestSchemaV1 = "urn:brewmdm:protocol:endpoint-update-manifest:v1"
	rollbackSchemaV1 = "urn:brewmdm:protocol:rollback-directive:v1"
	rolloutSchemaV1  = "urn:brewmdm:protocol:endpoint-update-rollout:v1"
)

var (
	ErrInvalidProtocol     = errors.New("invalid endpoint update protocol")
	uuidPattern            = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	packagePattern         = regexp.MustCompile(`^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$`)
	teamPattern            = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	versionPattern         = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]*$`)
	unsignedIntegerPattern = regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)
)

func DecodeManifestV1(raw []byte) (ManifestV1, error) {
	if !validEndpointUpdateTransport(raw) {
		return ManifestV1{}, ErrInvalidProtocol
	}
	if !validManifestTransport(raw) {
		return ManifestV1{}, ErrInvalidProtocol
	}
	var value ManifestV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil || !validManifest(value, true) {
		return ManifestV1{}, ErrInvalidProtocol
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return ManifestV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeRollbackDirectiveV1(raw []byte) (RollbackDirectiveV1, error) {
	if !validEndpointUpdateTransport(raw) {
		return RollbackDirectiveV1{}, ErrInvalidProtocol
	}
	if !validRollbackTransport(raw) {
		return RollbackDirectiveV1{}, ErrInvalidProtocol
	}
	var value RollbackDirectiveV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil || !validRollback(value, true) {
		return RollbackDirectiveV1{}, ErrInvalidProtocol
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return RollbackDirectiveV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeRolloutV1(raw []byte) (RolloutV1, error) {
	if !validEndpointUpdateTransport(raw) || !validRolloutTransport(raw) {
		return RolloutV1{}, ErrInvalidProtocol
	}
	var value RolloutV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil || !validRollout(value) {
		return RolloutV1{}, ErrInvalidProtocol
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return RolloutV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeResolveResponseV1(raw []byte) (ResolveResponseV1, error) {
	if !validDeliveryTransport(raw) {
		return ResolveResponseV1{}, ErrInvalidProtocol
	}
	root, ok := rawObject(raw, []string{"assignment", "rollbackAssignment", "pollAfterSeconds"})
	if !ok {
		return ResolveResponseV1{}, ErrInvalidProtocol
	}
	var pollAfterSeconds uint64
	pollAfterSecondsRaw := bytes.TrimSpace(root["pollAfterSeconds"])
	if !unsignedIntegerPattern.Match(pollAfterSecondsRaw) || json.Unmarshal(pollAfterSecondsRaw, &pollAfterSeconds) != nil || pollAfterSeconds != EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds {
		return ResolveResponseV1{}, ErrInvalidProtocol
	}
	value := ResolveResponseV1{PollAfterSeconds: pollAfterSeconds}
	if string(root["assignment"]) != "null" {
		assignment, ok := rawObject(root["assignment"], []string{"manifest"})
		if !ok {
			return ResolveResponseV1{}, ErrInvalidProtocol
		}
		manifest, err := DecodeManifestV1(assignment["manifest"])
		if err != nil {
			return ResolveResponseV1{}, ErrInvalidProtocol
		}
		value.Assignment = &AssignmentV1{Manifest: manifest}
	}
	if string(root["rollbackAssignment"]) != "null" {
		assignment, ok := rawObject(root["rollbackAssignment"], []string{"directive", "destinationManifest"})
		if !ok {
			return ResolveResponseV1{}, ErrInvalidProtocol
		}
		directive, directiveErr := DecodeRollbackDirectiveV1(assignment["directive"])
		manifest, manifestErr := DecodeManifestV1(assignment["destinationManifest"])
		if directiveErr != nil || manifestErr != nil {
			return ResolveResponseV1{}, ErrInvalidProtocol
		}
		value.RollbackAssignment = &RollbackAssignmentV1{Directive: directive, DestinationManifest: manifest}
	}
	if value.Assignment != nil && value.RollbackAssignment != nil {
		return ResolveResponseV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeStageRequestV1(raw []byte) (StageRequestV1, error) {
	if !validDeliveryTransport(raw) {
		return StageRequestV1{}, ErrInvalidProtocol
	}
	_, ok := rawObject(raw, []string{"manifestId"})
	if !ok {
		return StageRequestV1{}, ErrInvalidProtocol
	}
	var value StageRequestV1
	if err := json.Unmarshal(raw, &value); err != nil || !validUUID(value.ManifestID) {
		return StageRequestV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeRefusalRequestV1 reads a pre-terminal refusal: an assignment the
// endpoint is repeatedly declining, which without this report is indistinguishable
// from one the device has not attempted yet.
func DecodeRefusalRequestV1(raw []byte) (RefusalRequestV1, error) {
	if !validDeliveryTransport(raw) {
		return RefusalRequestV1{}, ErrInvalidProtocol
	}
	if _, ok := rawObject(raw, []string{"manifestId", "stage", "cause"}); !ok {
		return RefusalRequestV1{}, ErrInvalidProtocol
	}
	var value RefusalRequestV1
	if err := json.Unmarshal(raw, &value); err != nil ||
		!validUUID(value.ManifestID) ||
		!ValidFailureStageV1(value.Stage) ||
		!ValidFailureCauseV1(value.Cause) {
		return RefusalRequestV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeTerminalOutcomeRequestV1(raw []byte) (TerminalOutcomeRequestV1, error) {
	if !validDeliveryTransport(raw) {
		return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
	}
	fields, ok := rawObject(raw, []string{"manifestId", "outcome", "failure"})
	if !ok {
		return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
	}
	var value TerminalOutcomeRequestV1
	if err := json.Unmarshal(raw, &value); err != nil || !validUUID(value.ManifestID) || (value.Outcome != TerminalOutcomeV1Applied && value.Outcome != TerminalOutcomeV1Failed) {
		return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
	}
	// `failure` is required and explicitly null on `applied`, never omitted, so
	// a decoder that only checked the typed value could not tell an absent key
	// from a present null. rawObject already proved the key is there.
	if !json.Valid(fields["failure"]) {
		return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
	}
	// An `applied` carrying a failure, or a `failed` carrying none, reads as
	// attributed when it is not -- worse than the boolean this replaces.
	switch value.Outcome {
	case TerminalOutcomeV1Applied:
		if value.Failure != nil {
			return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
		}
	case TerminalOutcomeV1Failed:
		if value.Failure == nil ||
			!ValidFailureStageV1(value.Failure.Stage) ||
			!ValidFailureCauseV1(value.Failure.Cause) {
			return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
		}
		if _, ok := rawObject(fields["failure"], []string{"stage", "cause"}); !ok {
			return TerminalOutcomeRequestV1{}, ErrInvalidProtocol
		}
	}
	return value, nil
}

// ValidFailureStageV1 reports whether the value is a member of the frozen
// stage vocabulary.
func ValidFailureStageV1(value FailureStageV1) bool {
	return slices.Contains(failureStagesV1, value)
}

// ValidFailureCauseV1 reports whether the value is a member of the frozen
// cause vocabulary.
func ValidFailureCauseV1(value FailureCauseV1) bool {
	return slices.Contains(failureCausesV1, value)
}

// validEndpointUpdateJSONStructure walks the encoded tree before typed decoding:
// encoding/json otherwise keeps only the last duplicate object member, and its
// ordinary decoder does not impose the endpoint-update depth or node ceilings.
func validEndpointUpdateJSONStructure(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if err := walkEndpointUpdateJSONValue(decoder, 0, &nodes); err != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func walkEndpointUpdateJSONValue(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	(*nodes)++
	if *nodes > EndpointUpdateV1AggregateJsonNodes {
		return ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	depth := parentDepth + 1
	if depth > EndpointUpdateV1NestingDepth {
		return ErrInvalidProtocol
	}
	switch delimiter {
	case '{':
		keys := map[string]struct{}{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return ErrInvalidProtocol
			}
			if _, exists := keys[name]; exists {
				return ErrInvalidProtocol
			}
			keys[name] = struct{}{}
			if err := walkEndpointUpdateJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkEndpointUpdateJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	default:
		return ErrInvalidProtocol
	}
}

func validRolloutTransport(raw []byte) bool {
	root, ok := rawObject(raw, []string{"schemaId", "protocolVersion", "releaseId", "releaseVersion", "manifests", "rings", "promotionHistory"})
	if !ok {
		return false
	}
	manifests, ok := rawObject(root["manifests"], []string{"canary", "early", "broad"})
	if !ok {
		return false
	}
	for _, ring := range []string{"canary", "early", "broad"} {
		if _, ok := rawObject(manifests[ring], []string{"manifestId", "manifestDigest"}); !ok {
			return false
		}
	}
	if _, ok := rawObject(root["rings"], []string{"canary", "early", "broad"}); !ok {
		return false
	}
	var history []json.RawMessage
	if err := json.Unmarshal(root["promotionHistory"], &history); err != nil {
		return false
	}
	for _, entry := range history {
		if _, ok := rawObject(entry, []string{"ring", "fromState", "toState", "reason", "actorUserId", "occurredAt"}); !ok {
			return false
		}
	}
	return true
}

// validManifestTransport requires the exact member set, matched case-sensitively and never null,
// because encoding/json would otherwise match keys case-insensitively and leave an absent or null
// member at its zero value.
func validManifestTransport(raw []byte) bool {
	root, ok := rawObject(raw, []string{"schemaId", "protocolVersion", "manifestId", "projectTrustRootId", "packageIdentifier", "developerTeamIdentifier", "releaseVersion", "packageSizeBytes", "packageSha256", "compatibility", "channel", "rolloutRing", "rollbackFloor", "issuedAt", "expiresAt", "signature"})
	if !ok || !noNullMembers(root) {
		return false
	}
	compatibility, ok := rawObject(root["compatibility"], []string{"minimumAgentVersion", "maximumAgentVersion", "minimumMacOSVersion", "maximumMacOSVersion"})
	return ok && noNullMembers(compatibility)
}

func validRollbackTransport(raw []byte) bool {
	root, ok := rawObject(raw, []string{"schemaId", "protocolVersion", "directiveId", "rollbackTrustRootId", "fromManifestDigest", "toManifestDigest", "rollbackFloor", "issuedAt", "expiresAt", "signature"})
	return ok && noNullMembers(root)
}

func noNullMembers(members map[string]json.RawMessage) bool {
	for _, member := range members {
		if bytes.Equal(bytes.TrimSpace(member), []byte("null")) {
			return false
		}
	}
	return true
}

func rawObject(raw []byte, fields []string) (map[string]json.RawMessage, bool) {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || len(value) != len(fields) {
		return nil, false
	}
	for _, field := range fields {
		if _, ok := value[field]; !ok {
			return nil, false
		}
	}
	return value, true
}

func validDeliveryTransport(raw []byte) bool {
	return validEndpointUpdateTransport(raw)
}

func validEndpointUpdateTransport(raw []byte) bool {
	return uint64(len(raw)) <= EndpointUpdateV1OuterIngressBytes && utf8.Valid(raw) && validEndpointUpdateJSONStructure(raw)
}

func BuildManifestSignedBytesV1(value ManifestV1) ([]byte, error) {
	if !validManifest(value, false) {
		return nil, ErrInvalidProtocol
	}
	return framed([][]byte{
		[]byte(ManifestDomainV1), {byte(EndpointUpdateV1ProtocolVersion)}, mustUUID(value.ManifestID), []byte(value.ProjectTrustRootID), []byte(value.PackageIdentifier), []byte(value.DeveloperTeamIdentifier), []byte(value.ReleaseVersion), unsigned(value.PackageSizeBytes), mustDigest(value.PackageSHA256), []byte(value.Compatibility.MinimumAgentVersion), []byte(value.Compatibility.MaximumAgentVersion), []byte(value.Compatibility.MinimumMacOSVersion), []byte(value.Compatibility.MaximumMacOSVersion), []byte(value.Channel), []byte(value.RolloutRing), unsigned(value.RollbackFloor), unsigned(value.IssuedAt), unsigned(value.ExpiresAt),
	})
}

func BuildRollbackDirectiveSignedBytesV1(value RollbackDirectiveV1) ([]byte, error) {
	if !validRollback(value, false) {
		return nil, ErrInvalidProtocol
	}
	return framed([][]byte{
		[]byte(RollbackDomainV1), {byte(EndpointUpdateV1ProtocolVersion)}, mustUUID(value.DirectiveID), []byte(value.RollbackTrustRootID), mustDigest(value.FromManifestDigest), mustDigest(value.ToManifestDigest), unsigned(value.RollbackFloor), unsigned(value.IssuedAt), unsigned(value.ExpiresAt),
	})
}

func ManifestDigestV1(value ManifestV1) (string, error) {
	bytes, err := BuildManifestSignedBytesV1(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(bytes)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func VerifyManifestV1(value ManifestV1) (bool, error) {
	if !validManifest(value, true) {
		return false, ErrInvalidProtocol
	}
	root, ok := trustRoot(projectReleaseTrustRootsV1, value.ProjectTrustRootID, "production")
	if !ok {
		return false, nil
	}
	bytes, err := BuildManifestSignedBytesV1(value)
	if err != nil {
		return false, err
	}
	return verify(root.PublicKey, value.Signature, bytes)
}

func VerifyRollbackDirectiveV1(value RollbackDirectiveV1) (bool, error) {
	if !validRollback(value, true) {
		return false, ErrInvalidProtocol
	}
	root, ok := trustRoot(rollbackTrustRootsV1, value.RollbackTrustRootID, "production")
	if !ok {
		return false, nil
	}
	bytes, err := BuildRollbackDirectiveSignedBytesV1(value)
	if err != nil {
		return false, err
	}
	return verify(root.PublicKey, value.Signature, bytes)
}

// VerifyManifestTestVectorV1 verifies only roots explicitly marked test-only.
func VerifyManifestTestVectorV1(value ManifestV1) (bool, error) {
	if !validManifest(value, true) {
		return false, ErrInvalidProtocol
	}
	root, ok := trustRoot(projectReleaseTrustRootsV1, value.ProjectTrustRootID, "test-only")
	if !ok {
		return false, nil
	}
	bytes, err := BuildManifestSignedBytesV1(value)
	if err != nil {
		return false, err
	}
	return verify(root.PublicKey, value.Signature, bytes)
}

func VerifyRollbackDirectiveTestVectorV1(value RollbackDirectiveV1) (bool, error) {
	if !validRollback(value, true) {
		return false, ErrInvalidProtocol
	}
	root, ok := trustRoot(rollbackTrustRootsV1, value.RollbackTrustRootID, "test-only")
	if !ok {
		return false, nil
	}
	bytes, err := BuildRollbackDirectiveSignedBytesV1(value)
	if err != nil {
		return false, err
	}
	return verify(root.PublicKey, value.Signature, bytes)
}

func trustRoot(roots []TrustRootV1, id, eligibility string) (TrustRootV1, bool) {
	for _, root := range roots {
		if root.ID == id && (eligibility == "" || root.Eligibility == eligibility) {
			return root, true
		}
	}
	return TrustRootV1{}, false
}

func validManifest(value ManifestV1, signature bool) bool {
	_, knownRoot := trustRoot(projectReleaseTrustRootsV1, value.ProjectTrustRootID, "")
	return value.SchemaID == manifestSchemaV1 && value.ProtocolVersion == uint8(EndpointUpdateV1ProtocolVersion) && validUUID(value.ManifestID) && knownRoot && validText(value.PackageIdentifier, packagePattern, EndpointUpdateV1PackageIdentifierUTF8Bytes) && validText(value.DeveloperTeamIdentifier, teamPattern, EndpointUpdateV1DeveloperTeamIdentifierAsciiBytes) && validText(value.ReleaseVersion, versionPattern, EndpointUpdateV1ReleaseVersionUTF8Bytes) && value.PackageSizeBytes >= EndpointUpdateV1MinimumPackageSizeBytes && value.PackageSizeBytes <= EndpointUpdateV1MaximumPackageSizeBytes && validDigest(value.PackageSHA256) && validText(value.Compatibility.MinimumAgentVersion, versionPattern, EndpointUpdateV1CompatibilityVersionUTF8Bytes) && validText(value.Compatibility.MaximumAgentVersion, versionPattern, EndpointUpdateV1CompatibilityVersionUTF8Bytes) && validText(value.Compatibility.MinimumMacOSVersion, versionPattern, EndpointUpdateV1CompatibilityVersionUTF8Bytes) && validText(value.Compatibility.MaximumMacOSVersion, versionPattern, EndpointUpdateV1CompatibilityVersionUTF8Bytes) && (value.Channel == ChannelV1Stable || value.Channel == ChannelV1Beta) && validRolloutRing(value.RolloutRing) && value.RollbackFloor <= EndpointUpdateV1MaximumSafeInteger && validTimes(value.IssuedAt, value.ExpiresAt) && (!signature || validSignature(value.Signature))
}

func validRollout(value RolloutV1) bool {
	return value.SchemaID == rolloutSchemaV1 &&
		value.ProtocolVersion == uint8(EndpointUpdateV1ProtocolVersion) &&
		validUUID(value.ReleaseID) &&
		validText(value.ReleaseVersion, versionPattern, EndpointUpdateV1ReleaseVersionUTF8Bytes) &&
		validRolloutManifest(value.Manifests.Canary) &&
		validRolloutManifest(value.Manifests.Early) &&
		validRolloutManifest(value.Manifests.Broad) &&
		validRolloutState(value.Rings.Canary) &&
		validRolloutState(value.Rings.Early) &&
		validRolloutState(value.Rings.Broad) &&
		uint64(len(value.PromotionHistory)) <= EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum &&
		allPromotionHistoryEntriesValid(value.PromotionHistory)
}

func validRolloutManifest(value RolloutManifestV1) bool {
	return validUUID(value.ManifestID) && validDigest(value.ManifestDigest)
}

func allPromotionHistoryEntriesValid(entries []RolloutPromotionHistoryEntryV1) bool {
	for _, entry := range entries {
		if !validPromotionHistoryEntry(entry) {
			return false
		}
	}
	return true
}

func validPromotionHistoryEntry(value RolloutPromotionHistoryEntryV1) bool {
	if value.ActorUserID != nil && !validUUID(*value.ActorUserID) {
		return false
	}
	_, occurredAtError := time.Parse(time.RFC3339, value.OccurredAt)
	return validRolloutRing(value.Ring) &&
		validRolloutState(value.FromState) &&
		validRolloutState(value.ToState) &&
		(value.Reason == RolloutPromotionReasonV1ManualPromotion || value.Reason == RolloutPromotionReasonV1ManualHalt || value.Reason == RolloutPromotionReasonV1AutomaticFailureThreshold) &&
		occurredAtError == nil
}

func validRolloutRing(value RolloutRingV1) bool {
	return value == RolloutRingV1Canary || value == RolloutRingV1Early || value == RolloutRingV1Broad
}

func validRolloutState(value RolloutStateV1) bool {
	return value == RolloutStateV1Pending || value == RolloutStateV1Active || value == RolloutStateV1Halted || value == RolloutStateV1Complete
}

func validRollback(value RollbackDirectiveV1, signature bool) bool {
	_, knownRoot := trustRoot(rollbackTrustRootsV1, value.RollbackTrustRootID, "")
	return value.SchemaID == rollbackSchemaV1 && value.ProtocolVersion == uint8(EndpointUpdateV1ProtocolVersion) && validUUID(value.DirectiveID) && knownRoot && validDigest(value.FromManifestDigest) && validDigest(value.ToManifestDigest) && value.FromManifestDigest != value.ToManifestDigest && value.RollbackFloor <= EndpointUpdateV1MaximumSafeInteger && validTimes(value.IssuedAt, value.ExpiresAt) && (!signature || validSignature(value.Signature))
}

func validUUID(value string) bool {
	return len(value) == int(EndpointUpdateV1UuidTextBytes) && uuidPattern.MatchString(value)
}
func validText(value string, pattern *regexp.Regexp, maximum uint64) bool {
	return utf8.ValidString(value) && uint64(len([]byte(value))) <= maximum && pattern.MatchString(value)
}
func validTimes(issuedAt, expiresAt uint64) bool {
	return issuedAt <= EndpointUpdateV1MaximumSafeInteger && expiresAt <= EndpointUpdateV1MaximumSafeInteger && expiresAt > issuedAt && expiresAt-issuedAt <= EndpointUpdateV1ManifestValiditySeconds
}
func validDigest(value string) bool { return validEncoded(value, int(EndpointUpdateV1DigestBytes)) }
func validSignature(value string) bool {
	return validEncoded(value, int(EndpointUpdateV1SignatureBytes))
}
func validEncoded(value string, bytes int) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == int(bytes) && base64.RawURLEncoding.EncodeToString(decoded) == value
}
func mustDigest(value string) []byte {
	decoded, _ := base64.RawURLEncoding.DecodeString(value)
	return decoded
}
func mustUUID(value string) []byte {
	decoded, _ := hex.DecodeString(value[:8] + value[9:13] + value[14:18] + value[19:23] + value[24:])
	return decoded
}
func unsigned(value uint64) []byte {
	bytes := make([]byte, EndpointUpdateV1UnsignedIntegerFrameBytes)
	binary.BigEndian.PutUint64(bytes, value)
	return bytes
}
func framed(parts [][]byte) ([]byte, error) {
	if len(parts) != int(EndpointUpdateV1EndpointUpdateManifestSignedFrames) && len(parts) != int(EndpointUpdateV1RollbackDirectiveSignedFrames) {
		return nil, ErrInvalidProtocol
	}
	output := make([]byte, 0)
	for _, part := range parts {
		if len(part) > 65535 {
			return nil, ErrInvalidProtocol
		}
		length := make([]byte, 2)
		binary.BigEndian.PutUint16(length, uint16(len(part)))
		output = append(output, length...)
		output = append(output, part...)
	}
	return output, nil
}
func verify(publicKey, signature string, signed []byte) (bool, error) {
	key, err := base64.RawURLEncoding.DecodeString(publicKey)
	if err != nil || len(key) != int(EndpointUpdateV1PublicKeyBytes) || key[0] != 4 || base64.RawURLEncoding.EncodeToString(key) != publicKey {
		return false, ErrInvalidProtocol
	}
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(raw) != int(EndpointUpdateV1SignatureBytes) || base64.RawURLEncoding.EncodeToString(raw) != signature {
		return false, ErrInvalidProtocol
	}
	curve := elliptic.P256()
	x, y := elliptic.Unmarshal(curve, key)
	if x == nil || y == nil {
		return false, ErrInvalidProtocol
	}
	r := new(big.Int).SetBytes(raw[:32])
	s := new(big.Int).SetBytes(raw[32:])
	lowSMaximum := new(big.Int).Rsh(new(big.Int).Set(curve.Params().N), 1)
	if s.Cmp(lowSMaximum) > 0 {
		return false, nil
	}
	digest := sha256.Sum256(signed)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest[:], r, s), nil
}
