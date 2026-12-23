import assert from "node:assert/strict";
import test from "node:test";
import { gzipSync } from "node:zlib";

import {
  expectedPackageEntries,
  expectedExports,
  packagePayloadEquals,
  validatePackageEntries,
  validatePackedManifest,
} from "./package-artifact.mjs";

test("compares package payloads independently of the gzip implementation", () => {
  const payload = Buffer.from("the exact package tar payload");
  const fast = gzipSync(payload, { level: 1 });
  const compact = gzipSync(payload, { level: 9 });

  assert.notDeepEqual(fast, compact);
  assert.equal(packagePayloadEquals(fast, compact), true);
  assert.equal(packagePayloadEquals(fast, gzipSync(Buffer.from("different payload"))), false);
});

test("accepts only the frozen runtime, declarations, vectors, and package metadata", () => {
  assert.deepEqual(validatePackageEntries(expectedPackageEntries), []);
  assert.ok(expectedPackageEntries.includes("package/dist/effective-policy-generated.d.ts"));
  assert.ok(expectedPackageEntries.includes("package/dist/effective-policy-generated.js"));
  assert.ok(expectedPackageEntries.includes("package/dist/homebrew-inventory-v2.d.ts"));
  assert.ok(
    expectedPackageEntries.includes(
      "package/dist/homebrew-containment-runtime-limits-v1-generated.d.ts",
    ),
  );
  assert.ok(
    expectedPackageEntries.includes("package/dist/companion-app-runtime-limits-v1-generated.d.ts"),
  );
  assert.ok(
    expectedPackageEntries.includes("package/dist/daemon-runtime-limits-v1-generated.d.ts"),
  );
  assert.ok(
    expectedPackageEntries.includes("package/dist/endpoint-update-apply-limits-v1-generated.d.ts"),
  );
  assert.ok(
    expectedPackageEntries.includes(
      "package/dist/device-enrollment-runtime-limits-v1-generated.d.ts",
    ),
  );
  assert.ok(expectedPackageEntries.includes("package/dist/operation-generated.d.ts"));
  assert.ok(
    expectedPackageEntries.includes("package/dist/operation-campaign-limits-v1-generated.d.ts"),
  );
  assert.ok(expectedPackageEntries.includes("package/dist/operation.d.ts"));
  assert.ok(expectedPackageEntries.includes("package/dist/brew-command-telemetry.d.ts"));
  assert.ok(expectedPackageEntries.includes("package/dist/brew-configuration.d.ts"));
  assert.ok(
    expectedPackageEntries.includes("package/schema/runtime-surface-status-limits.v1.json"),
  );
  assert.ok(
    expectedPackageEntries.includes("package/schema/runtime-surface-status.v1.schema.json"),
  );
  assert.ok(expectedPackageEntries.includes("package/vectors/operation-offer-v1.json"));
  assert.ok(expectedPackageEntries.includes("package/vectors/command-result-v1.json"));
  assert.ok(expectedPackageEntries.includes("package/vectors/command-result-invalid-v1.json"));
  assert.ok(
    expectedPackageEntries.includes("package/dist/outbox-runtime-limits-v1-generated.d.ts"),
  );
  assert.ok(expectedPackageEntries.includes("package/dist/homebrew-dependency-plan.d.ts"));
  assert.deepEqual(validatePackageEntries([...expectedPackageEntries, "package/.env"]), [
    "package artifact contains unexpected entries: package/.env",
  ]);
});

test("rejects duplicate package members", () => {
  const duplicate = expectedPackageEntries[0];

  assert.deepEqual(validatePackageEntries([...expectedPackageEntries, duplicate]), [
    `package artifact contains duplicate entries: ${duplicate}`,
  ]);
});

test("requires the Apache NOTICE in the published package", () => {
  assert.deepEqual(
    validatePackageEntries(expectedPackageEntries.filter((entry) => entry !== "package/NOTICE")),
    ["package artifact is missing entries: package/NOTICE"],
  );
});

test("requires the exact package identity and public vector exports", () => {
  const manifest = {
    name: "@brewmdm/protocol",
    version: "1.6.0",
    license: "Apache-2.0",
    type: "module",
    sideEffects: false,
    exports: expectedExports,
  };
  assert.deepEqual(validatePackedManifest(manifest), []);
  assert.deepEqual(validatePackedManifest({ ...manifest, license: "AGPL-3.0-or-later" }), [
    "packed package must declare Apache-2.0",
  ]);
});
