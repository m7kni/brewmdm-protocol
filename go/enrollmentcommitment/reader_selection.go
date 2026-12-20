package enrollmentcommitment

import "encoding/json"

// DecodeReaderSelection validates the interactive 200 response. The caller must
// check the held claim, reservation, occurrence and live expiry before use.
func DecodeReaderSelection(raw []byte) (ReaderSelection, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, readerSelectionMembers...) || object["schemaId"] != DeviceEnrollmentReaderSelectionV1SchemaID {
		return ReaderSelection{}, ErrInvalidProtocol
	}
	// A JSON null would otherwise silently decode to zero, a valid Unix second.
	if _, ok := object["expiresAt"].(json.Number); !ok {
		return ReaderSelection{}, ErrInvalidProtocol
	}
	var value ReaderSelection
	if json.Unmarshal(raw, &value) != nil || value.ExpiresAt < DeviceEnrollmentCommitmentV1MinimumUnixSeconds || value.ExpiresAt > DeviceEnrollmentCommitmentV1MaximumUnixSeconds {
		return ReaderSelection{}, ErrInvalidProtocol
	}
	for _, id := range []string{value.InstanceID, value.ClaimID, value.DeviceID, value.KeyID, value.EnrolmentID, value.AuthenticationGeneration, value.OccurrenceID} {
		if _, err := decodeUUID(id); err != nil || id == nilReaderPairUUID {
			return ReaderSelection{}, ErrInvalidProtocol
		}
	}
	return value, nil
}
