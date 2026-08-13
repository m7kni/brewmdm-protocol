package protocol

import (
	"crypto/sha256"
	"slices"
	"sort"
)

// BuildHomebrewDependencyPlanBytesV1 returns the exact bytes authorized by a plan.
func BuildHomebrewDependencyPlanBytesV1(operation HomebrewPolicyOperationV1, target string, identities []string) ([]byte, error) {
	if !validHomebrewPackageOperationV1(operation) || !validIdentity(target) || len(identities) == 0 || !containsIdentity(identities, target) {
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

func CanonicalizeHomebrewPackageReferencesV1(references []HomebrewPackageReferenceV1) ([]HomebrewPackageReferenceV1, error) {
	canonical := slices.Clone(references)
	sort.Slice(canonical, func(left, right int) bool {
		return compareHomebrewPackageReferenceV1(canonical[left], canonical[right]) < 0
	})
	for index, reference := range canonical {
		if !validHomebrewPackageReferenceV1(reference) || index > 0 && compareHomebrewPackageReferenceV1(canonical[index-1], reference) == 0 {
			return nil, ErrInvalidProtocol
		}
	}
	return canonical, nil
}

func BuildHomebrewDependencyPlanBytesV2(operation HomebrewPolicyOperationV1, target HomebrewPackageReferenceV1, references []HomebrewPackageReferenceV1) ([]byte, error) {
	if !validHomebrewPackageOperationV1(operation) || !validHomebrewPackageReferenceV1(target) {
		return nil, ErrInvalidProtocol
	}
	targetSeen := false
	for index, reference := range references {
		if !validHomebrewPackageReferenceV1(reference) || index > 0 && compareHomebrewPackageReferenceV1(references[index-1], reference) >= 0 {
			return nil, ErrInvalidProtocol
		}
		targetSeen = targetSeen || compareHomebrewPackageReferenceV1(reference, target) == 0
	}
	if !targetSeen {
		return nil, ErrInvalidProtocol
	}
	frames := make([][]byte, 0, len(references)*2+5)
	frames = append(frames, []byte(homebrewDependencyPlanDomainV1), []byte{homebrewDependencyPlanProtocolVersionV2}, []byte(operation), []byte(target.Kind), []byte(target.Identity))
	for _, reference := range references {
		frames = append(frames, []byte(reference.Kind), []byte(reference.Identity))
	}
	return concatenateFrames(frames)
}

func HashHomebrewDependencyPlanV2(operation HomebrewPolicyOperationV1, target HomebrewPackageReferenceV1, references []HomebrewPackageReferenceV1) ([sha256.Size]byte, error) {
	bytes, err := BuildHomebrewDependencyPlanBytesV2(operation, target, references)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(bytes), nil
}

func BuildHomebrewDependencyPlanBytesV3(operation HomebrewPolicyOperationV1, target HomebrewDependencyPlanTargetV1, references []HomebrewPackageReferenceV1) ([]byte, error) {
	if !validHomebrewPolicyOperationV1(operation) || !validHomebrewDependencyPlanTargetV1(target) {
		return nil, ErrInvalidProtocol
	}
	if operation == HomebrewPolicyOperationV1TapAdd {
		if target.Kind != HomebrewDependencyPlanTargetKindV1Tap || !tapNameV1.MatchString(target.Identity) || uint64(len(target.Identity)) > TapOperationV1TapNameUTF8Bytes || len(references) != 0 {
			return nil, ErrInvalidProtocol
		}
	} else {
		if target.Kind == HomebrewDependencyPlanTargetKindV1Tap || !validIdentity(target.Identity) {
			return nil, ErrInvalidProtocol
		}
		targetSeen := false
		for index, reference := range references {
			if !validHomebrewPackageReferenceV1(reference) || index > 0 && compareHomebrewPackageReferenceV1(references[index-1], reference) >= 0 {
				return nil, ErrInvalidProtocol
			}
			targetSeen = targetSeen || string(target.Kind) == string(reference.Kind) && target.Identity == reference.Identity
		}
		if !targetSeen {
			return nil, ErrInvalidProtocol
		}
	}
	frames := make([][]byte, 0, len(references)*2+5)
	frames = append(frames, []byte(homebrewDependencyPlanDomainV1), []byte{homebrewDependencyPlanProtocolVersionV3}, []byte(operation), []byte(target.Kind), []byte(target.Identity))
	for _, reference := range references {
		frames = append(frames, []byte(reference.Kind), []byte(reference.Identity))
	}
	return concatenateFrames(frames)
}

func HashHomebrewDependencyPlanV3(operation HomebrewPolicyOperationV1, target HomebrewDependencyPlanTargetV1, references []HomebrewPackageReferenceV1) ([sha256.Size]byte, error) {
	bytes, err := BuildHomebrewDependencyPlanBytesV3(operation, target, references)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(bytes), nil
}

func validHomebrewPackageReferenceV1(reference HomebrewPackageReferenceV1) bool {
	return (reference.Kind == HomebrewPackageKindV1Formula || reference.Kind == HomebrewPackageKindV1Cask) && validIdentity(reference.Identity)
}

func compareHomebrewPackageReferenceV1(left, right HomebrewPackageReferenceV1) int {
	if left.Kind < right.Kind {
		return -1
	}
	if left.Kind > right.Kind {
		return 1
	}
	if left.Identity < right.Identity {
		return -1
	}
	if left.Identity > right.Identity {
		return 1
	}
	return 0
}

func HashHomebrewDependencyPlanV1(operation HomebrewPolicyOperationV1, target string, identities []string) ([sha256.Size]byte, error) {
	bytes, err := BuildHomebrewDependencyPlanBytesV1(operation, target, identities)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(bytes), nil
}

func validHomebrewPolicyOperationV1(value HomebrewPolicyOperationV1) bool {
	return validHomebrewPackageOperationV1(value) || value == HomebrewPolicyOperationV1TapAdd
}
func validHomebrewPackageOperationV1(value HomebrewPolicyOperationV1) bool {
	return value == HomebrewPolicyOperationV1Install || value == HomebrewPolicyOperationV1Upgrade || value == HomebrewPolicyOperationV1Uninstall
}
func validHomebrewDependencyPlanTargetV1(value HomebrewDependencyPlanTargetV1) bool {
	return value.Kind == HomebrewDependencyPlanTargetKindV1Formula || value.Kind == HomebrewDependencyPlanTargetKindV1Cask || value.Kind == HomebrewDependencyPlanTargetKindV1Tap
}
func containsIdentity(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}
