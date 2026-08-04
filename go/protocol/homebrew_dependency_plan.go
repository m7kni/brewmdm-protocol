package protocol

import (
	"crypto/sha256"
	"sort"
)

// BuildHomebrewDependencyPlanBytesV1 returns the exact bytes authorized by a plan.
func BuildHomebrewDependencyPlanBytesV1(operation HomebrewPolicyOperationV1, target string, identities []string) ([]byte, error) {
	if !validHomebrewPolicyOperationV1(operation) || !validIdentity(target) || len(identities) == 0 || !containsIdentity(identities, target) {
		return nil, ErrInvalidProtocol
	}
	for index, identity := range identities {
		if !validIdentity(identity) || (index > 0 && identities[index-1] >= identity) {
			return nil, ErrInvalidProtocol
		}
	}
	frames := make([][]byte, 0, len(identities)+3)
	frames = append(frames, []byte(homebrewDependencyPlanDomainV1), []byte{homebrewDependencyPlanProtocolVersionV1}, []byte(operation), []byte(target))
	for _, identity := range identities {
		frames = append(frames, []byte(identity))
	}
	return concatenateFrames(frames)
}

func HashHomebrewDependencyPlanV1(operation HomebrewPolicyOperationV1, target string, identities []string) ([sha256.Size]byte, error) {
	bytes, err := BuildHomebrewDependencyPlanBytesV1(operation, target, identities)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(bytes), nil
}

func validHomebrewPolicyOperationV1(value HomebrewPolicyOperationV1) bool {
	return value == HomebrewPolicyOperationV1Install || value == HomebrewPolicyOperationV1Upgrade || value == HomebrewPolicyOperationV1Uninstall
}
func containsIdentity(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}
