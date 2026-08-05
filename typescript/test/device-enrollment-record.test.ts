import { describe, expect, it } from "vitest";
import {
  deviceEnrollmentRecordSchemaIdV1,
  deviceIdentityCustodyV1,
  type DeviceEnrollmentRecordV1,
} from "../src/index.js";

describe("device enrollment record v1 bindings", () => {
  it("exposes the closed system-keychain root-helper custody declaration", () => {
    const record: DeviceEnrollmentRecordV1 = {
      deviceIdentityCustody: deviceIdentityCustodyV1,
    };
    expect(deviceEnrollmentRecordSchemaIdV1).toBe(
      "urn:brewmdm:protocol:device-enrollment-record:v1",
    );
    expect(record).toEqual({ deviceIdentityCustody: "system-keychain-root-helper/v1" });
  });
});
