package enrollmentrecord

import "errors"

var errInvalidRecordV2 = errors.New("invalid BrewMDM device enrollment record v2")

// NewDeviceEnrollmentRecordV2 builds the record the server stores for a
// completed v2 commitment. Pass the platform and custody from that verified
// commitment: the class comes from the pair table and cannot be supplied.
// The record is a typed value with no byte form, so it has no decoder and no
// byte bound; carrying it as bytes would need its own reviewed batch first.
// It does not verify where the key lives.
func NewDeviceEnrollmentRecordV2(platform, deviceIdentityCustody string) (DeviceEnrollmentRecordV2, error) {
	custodyClass, ok := enrollmentRecordV2CustodyClass(platform, deviceIdentityCustody)
	if !ok {
		return DeviceEnrollmentRecordV2{}, errInvalidRecordV2
	}
	return DeviceEnrollmentRecordV2{
		Platform:                   platform,
		DeviceIdentityCustody:      deviceIdentityCustody,
		DeviceIdentityCustodyClass: custodyClass,
	}, nil
}

// Validate refuses a typed record that is not exactly a row of the pair table.
// It is mandatory on every record read back from storage.
func (r DeviceEnrollmentRecordV2) Validate() error {
	if !matchesEnrollmentRecordV2(r.Platform, r.DeviceIdentityCustody, r.DeviceIdentityCustodyClass) {
		return errInvalidRecordV2
	}
	return nil
}
