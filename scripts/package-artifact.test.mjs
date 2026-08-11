import assert from "node:assert/strict";
import test from "node:test";
import { gzipSync } from "node:zlib";

import {
  expectedPackageEntries,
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
    version: "1.0.0",
    license: "Apache-2.0",
    type: "module",
    sideEffects: false,
    exports: {
      ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
      "./vectors/homebrew-inventory-v1.json": "./vectors/homebrew-inventory-v1.json",
      "./vectors/homebrew-inventory-v2.json": "./vectors/homebrew-inventory-v2.json",
      "./vectors/homebrew-dependency-plan-v1.json": "./vectors/homebrew-dependency-plan-v1.json",
      "./vectors/homebrew-dependency-plan-v2.json": "./vectors/homebrew-dependency-plan-v2.json",
      "./vectors/device-enrollment-commitment-v1.json":
        "./vectors/device-enrollment-commitment-v1.json",
      "./vectors/device-enrollment-record-v1.json": "./vectors/device-enrollment-record-v1.json",
      "./vectors/homebrew-containment-report-v1.json":
        "./vectors/homebrew-containment-report-v1.json",
      "./vectors/operation-offer-v1.json": "./vectors/operation-offer-v1.json",
      "./vectors/command-result-v1.json": "./vectors/command-result-v1.json",
      "./vectors/command-result-invalid-v1.json": "./vectors/command-result-invalid-v1.json",
      "./vectors/operation-output-summary-v1.json": "./vectors/operation-output-summary-v1.json",
      "./vectors/endpoint-update-v1.json": "./vectors/endpoint-update-v1.json",
      "./vectors/endpoint-update-invalid-v1.json": "./vectors/endpoint-update-invalid-v1.json",
      "./vectors/endpoint-update-package-size-boundaries.v1.json":
        "./vectors/endpoint-update-package-size-boundaries.v1.json",
      "./vectors/device-authentication-v1.json": "./vectors/device-authentication-v1.json",
      "./vectors/device-authentication-v2.json": "./vectors/device-authentication-v2.json",
      "./vectors/invalid-manifest.json": "./vectors/invalid-manifest.json",
      "./vectors/device-authentication-invalid-v1.json":
        "./vectors/device-authentication-invalid-v1.json",
      "./vectors/device-authentication-invalid-v2.json":
        "./vectors/device-authentication-invalid-v2.json",
      "./vectors/device-auth-duplicate-key.raw": "./vectors/device-auth-duplicate-key.raw",
      "./vectors/device-enrollment-unpaired-surrogate.raw":
        "./vectors/device-enrollment-unpaired-surrogate.raw",
      "./vectors/device-lifecycle-v1.json": "./vectors/device-lifecycle-v1.json",
      "./vectors/device-lifecycle-invalid-v1.json": "./vectors/device-lifecycle-invalid-v1.json",
      "./vectors/device-lifecycle-duplicate-key.raw":
        "./vectors/device-lifecycle-duplicate-key.raw",
      "./vectors/device-lifecycle-unpaired-surrogate.raw":
        "./vectors/device-lifecycle-unpaired-surrogate.raw",
      "./vectors/device-facts-v1.json": "./vectors/device-facts-v1.json",
      "./vectors/custom-attribute-definitions-v1.json":
        "./vectors/custom-attribute-definitions-v1.json",
      "./vectors/custom-attribute-values-v1.json": "./vectors/custom-attribute-values-v1.json",
      "./vectors/homebrew-dependency-edges-v1.json": "./vectors/homebrew-dependency-edges-v1.json",
      "./vectors/effective-policy-v2.json": "./vectors/effective-policy-v2.json",
      "./vectors/effective-policy-invalid-v2.json": "./vectors/effective-policy-invalid-v2.json",
      "./vectors/effective-policy-policy-terms-v2.json":
        "./vectors/effective-policy-policy-terms-v2.json",
      "./vectors/endpoint-secret-delivery-v1.json": "./vectors/endpoint-secret-delivery-v1.json",
      "./vectors/install-candidate-licence-evidence-v1.json":
        "./vectors/install-candidate-licence-evidence-v1.json",
      "./vectors/agent-diagnostics-level-v1.json": "./vectors/agent-diagnostics-level-v1.json",
      "./vectors/duplicate-content-key.raw": "./vectors/duplicate-content-key.raw",
      "./vectors/unpaired-surrogate.raw": "./vectors/unpaired-surrogate.raw",
    },
  };
  assert.deepEqual(validatePackedManifest(manifest), []);
  assert.deepEqual(validatePackedManifest({ ...manifest, license: "AGPL-3.0-or-later" }), [
    "packed package must declare Apache-2.0",
  ]);
});
