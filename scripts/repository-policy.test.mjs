import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { checkApacheRepository, findTrackedSecretRisks } from "./repository-policy.mjs";

test("accepts an Apache-only repository contract", async () => {
  const root = await fixture();
  assert.deepEqual(await checkApacheRepository(root), []);
});

test("reports a non-Apache package manifest", async () => {
  const root = await fixture();
  await writeFile(
    path.join(root, "typescript/package.json"),
    JSON.stringify({ license: "AGPL-3.0-or-later" }),
  );
  assert.deepEqual(await checkApacheRepository(root), [
    "typescript/package.json must declare Apache-2.0",
  ]);
});

test("reports forbidden credential files and assignments without printing values", async () => {
  const root = await fixture();
  await writeFile(path.join(root, ".env"), "TOKEN=do-not-print-this-value\n");
  await writeFile(
    path.join(root, "source.ts"),
    'const apiToken = "github_pat_not-a-real-secret";\n',
  );
  assert.deepEqual(await findTrackedSecretRisks(root, [".env", "source.ts"]), [
    ".env: forbidden credential-bearing filename",
    "source.ts:1: possible hard-coded credential assignment",
  ]);
});

test("does not treat conformance-test sentinel values as repository credentials", async () => {
  const root = await fixture();
  await mkdir(path.join(root, "swift/Tests"), { recursive: true });
  await writeFile(
    path.join(root, "swift/Tests/ProtocolTests.swift"),
    'let token = "github_pat_not-a-real-secret"\n',
  );
  assert.deepEqual(await findTrackedSecretRisks(root, ["swift/Tests/ProtocolTests.swift"]), []);
});

async function fixture() {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-policy-"));
  await mkdir(path.join(root, "typescript"));
  await writeFile(path.join(root, "LICENSE"), "Apache License\nVersion 2.0\n");
  await writeFile(path.join(root, "NOTICE"), "BrewMDM Protocol\n");
  await writeFile(path.join(root, "SECURITY.md"), "# Security policy\n");
  await writeFile(path.join(root, "CONTRIBUTING.md"), "# Contributing\n");
  await writeFile(path.join(root, "package.json"), JSON.stringify({ license: "Apache-2.0" }));
  await writeFile(
    path.join(root, "typescript/package.json"),
    JSON.stringify({ license: "Apache-2.0" }),
  );
  return root;
}
