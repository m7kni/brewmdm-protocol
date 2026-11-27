package enrollmentrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

var errInvalidRecordV2 = errors.New("invalid BrewMDM device enrollment record v2")

// DecodeDeviceEnrollmentRecordV2 checks the record shape only. It does not
// verify that custody came from a completed v2 commitment.
func DecodeDeviceEnrollmentRecordV2(raw []byte) (DeviceEnrollmentRecordV2, error) {
	if uint64(len(raw)) > deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes || !utf8.Valid(raw) {
		return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
	}
	var record DeviceEnrollmentRecordV2
	fields := map[string]*string{
		"platform":                   &record.Platform,
		"deviceIdentityCustody":      &record.DeviceIdentityCustody,
		"deviceIdentityCustodyClass": &record.DeviceIdentityCustodyClass,
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, _ := key.(string)
		destination := fields[name]
		if err != nil || destination == nil {
			return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
		}
		delete(fields, name) // An escaped spelling of the same member is a duplicate too.
		token, err := decoder.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
		}
		*destination = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
	}
	if _, err := decoder.Token(); err != io.EOF || len(fields) != 0 ||
		!matchesEnrollmentRecordV2(record.Platform, record.DeviceIdentityCustody, record.DeviceIdentityCustodyClass) {
		return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
	}
	return record, nil
}
