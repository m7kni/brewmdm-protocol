package enrollmentrecord

import "testing"

func TestDeviceEnrollmentRecordV1CustodyBinding(t *testing.T) {
	if DeviceEnrollmentRecordV1SchemaID != "urn:brewmdm:protocol:device-enrollment-record:v1" {
		t.Fatalf("unexpected schema ID: %q", DeviceEnrollmentRecordV1SchemaID)
	}
	if DeviceEnrollmentRecordV1DeviceIdentityCustody != "system-keychain-root-helper/v1" {
		t.Fatalf("unexpected device identity custody: %q", DeviceEnrollmentRecordV1DeviceIdentityCustody)
	}
}
