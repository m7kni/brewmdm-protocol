import { execFileSync } from "node:child_process";
import { constants, copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { readerTierSchemas, readerTierVectors } from "./package-artifact.mjs";
import { normalizeGzipHeader, PACKAGE_ARCHIVE_NAME } from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const artifacts = path.join(root, "artifacts");
const packageLicense = path.join(root, "typescript", "LICENSE");
const packageSchema = path.join(root, "typescript", "schema");

await mkdir(artifacts, { recursive: true });
execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
  cwd: root,
  stdio: "inherit",
});
execFileSync("pnpm", ["--dir", "typescript", "build"], { cwd: root, stdio: "inherit" });
await copyFile(path.join(root, "LICENSE"), packageLicense);
await mkdir(packageSchema, { recursive: true });
await copyFile(
  path.join(root, "schema", "runtime-surface-status-limits.v1.json"),
  path.join(packageSchema, "runtime-surface-status-limits.v1.json"),
);
await copyFile(
  path.join(root, "schema", "runtime-surface-status.v1.schema.json"),
  path.join(packageSchema, "runtime-surface-status.v1.schema.json"),
);
for (const name of [
  "effective-policy.v3.schema.json",
  "effective-policy.v4.schema.json",
  "effective-policy.v5.schema.json",
  "managed-script.v1.schema.json",
  "managed-script-limits.v1.json",
  "managed-script-result.v1.schema.json",
  "custom-attributes.v1.schema.json",
  "reader-capability-candidate.v2.schema.json",
  "reader-capability-candidate.v3.schema.json",
  "reader-capability-candidate.v4.schema.json",
  "reader-capability-candidate.v5.schema.json",
  "device-authentication.v2.schema.json",
  "package-version-order-limits.v1.json",
  "version-lock-visibility-limits.v1.json",
  "version-lock-visibility-manifest.v1.schema.json",
  "version-lock-application-receipt.v1.schema.json",
  ...readerTierSchemas,
]) {
  await copyFile(path.join(root, "schema", name), path.join(packageSchema, name));
}
const stagedVectors = [];
try {
  for (const name of readerTierVectors) {
    const target = path.join(root, "typescript", "vectors", name);
    await copyFile(path.join(root, "vectors", name), target, constants.COPYFILE_EXCL);
    stagedVectors.push(target);
  }
  execFileSync("pnpm", ["--dir", "typescript", "pack", "--pack-destination", artifacts], {
    cwd: root,
    stdio: "inherit",
  });
} finally {
  await rm(packageLicense, { force: true });
  await rm(packageSchema, { force: true, recursive: true });
  for (const target of stagedVectors) await rm(target, { force: true });
}

const artifactPath = path.join(artifacts, PACKAGE_ARCHIVE_NAME);
await writeFile(artifactPath, normalizeGzipHeader(await readFile(artifactPath)));
