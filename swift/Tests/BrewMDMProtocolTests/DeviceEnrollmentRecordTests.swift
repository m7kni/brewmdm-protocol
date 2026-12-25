import Testing

@testable import BrewMDMProtocol

@Test("device enrollment record v1 custody binding")
func deviceEnrollmentRecordV1CustodyBinding() {
    #expect(DeviceEnrollmentRecordV1.schemaID == "urn:brewmdm:protocol:device-enrollment-record:v1")
    #expect(DeviceEnrollmentRecordV1.deviceIdentityCustody == "system-keychain-root-helper/v1")
}
