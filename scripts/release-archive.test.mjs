import assert from "node:assert/strict";
import { gunzipSync } from "node:zlib";
import { mkdtemp, mkdir, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  buildReleaseArchive,
  buildPortableGzip,
  collectReleaseInputs,
  formatChecksumManifest,
  sha256,
  verifyChecksumManifest,
} from "./release-archive.mjs";

test("uses a platform-independent stored gzip stream", () => {
  const archive = buildPortableGzip(Buffer.from("portable"));

  assert.equal(
    archive.toString("hex"),
    "1f8b08000000000004ff010800f7ff706f727461626c6564a66dc208000000",
  );
  assert.equal(gunzipSync(archive).toString("utf8"), "portable");
});

test("builds byte-identical archives from sorted paths and normalized metadata", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  await mkdir(path.join(root, "schema"));
  await writeFile(path.join(root, "schema/z.json"), "z\n");
  await writeFile(path.join(root, "schema/a.json"), "a\n");

  const first = await buildReleaseArchive(root, ["schema/z.json", "schema/a.json"]);
  const second = await buildReleaseArchive(root, ["schema/a.json", "schema/z.json"]);

  assert.deepEqual(first, second);
  assert.equal(first[9], 255, "gzip archives must use the format-neutral OS identifier");
  assert.deepEqual(listTarPaths(gunzipSync(first)), [
    "brewmdm-protocol-v5.0.0/schema/a.json",
    "brewmdm-protocol-v5.0.0/schema/z.json",
  ]);
  assert.match(sha256(first), /^[0-9a-f]{64}$/u);
});

test("archives a path of exactly 100 bytes", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  await mkdir(path.join(root, "schema"));
  await writeFile(path.join(root, "schema/a.json"), "a\n");
  const [shortPath] = listTarPaths(gunzipSync(await buildReleaseArchive(root, ["schema/a.json"])));
  const archiveRoot = shortPath.slice(0, -"schema/a.json".length);
  const relativePath = `schema/${"a".repeat(100 - archiveRoot.length - "schema/".length)}`;
  await writeFile(path.join(root, relativePath), "a\n");

  assert.deepEqual(listTarPaths(gunzipSync(await buildReleaseArchive(root, [relativePath]))), [
    `${archiveRoot}${relativePath}`,
  ]);
});

test("rejects paths that escape the repository root", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  await assert.rejects(buildReleaseArchive(root, ["../secret"]), /unsafe release path/u);
});

test("rejects a directly supplied symlink before reading its external target", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  const externalRoot = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-external-"));
  await mkdir(path.join(root, "schema"));
  await writeFile(path.join(externalRoot, "content.json"), '{"external":true}\n');
  await symlink(path.join(externalRoot, "content.json"), path.join(root, "schema/content.json"));

  await assert.rejects(
    buildReleaseArchive(root, ["schema/content.json"]),
    /release input is not a regular file/u,
  );
});

test("rejects a root allow-list symlink before reading its external target", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  const externalRoot = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-external-"));
  for (const directory of [
    "artifacts",
    "docs",
    "schema",
    "vectors",
    "typescript/scripts",
    "typescript/src",
    "go",
    "swift/Scripts",
    "swift/Sources",
  ]) {
    await mkdir(path.join(root, directory), { recursive: true });
  }
  for (const relativePath of [
    "CONTRIBUTING.md",
    "LICENSE",
    "NOTICE",
    "Package.swift",
    "SECURITY.md",
    "artifacts/brewmdm-protocol-5.0.0.tgz",
    "typescript/package.json",
  ]) {
    await writeFile(path.join(root, relativePath), `${relativePath}\n`);
  }
  await writeFile(path.join(externalRoot, "README.md"), "external readme\n");
  await symlink(path.join(externalRoot, "README.md"), path.join(root, "README.md"));

  const releaseInputs = await collectReleaseInputs(root);
  await assert.rejects(
    buildReleaseArchive(root, releaseInputs),
    /release input is not a regular file/u,
  );
});

test("collects only the public release surface", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-release-"));
  for (const directory of [
    "docs",
    "artifacts",
    "schema",
    "vectors/valid",
    "typescript/scripts",
    "typescript/src",
    "typescript/test",
    "go/protocol",
    "swift/Sources/BrewMDMProtocol",
    "swift/Scripts",
    "swift/Tests/BrewMDMProtocolTests",
  ]) {
    await mkdir(path.join(root, directory), { recursive: true });
  }
  for (const relativePath of [
    "README.md",
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "Package.swift",
  ]) {
    await writeFile(path.join(root, relativePath), `${relativePath}\n`);
  }
  await writeFile(path.join(root, "docs/compatibility.md"), "compatibility\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-0.1.0.tgz"), "old package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-0.2.0.tgz"), "package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.0.0.tgz"), "previous package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.1.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.2.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.3.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.4.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-1.6.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-4.6.0.tgz"), "older package\n");
  await writeFile(path.join(root, "artifacts/brewmdm-protocol-5.0.0.tgz"), "current package\n");
  await writeFile(path.join(root, "schema/content.json"), "{}\n");
  await writeFile(path.join(root, "schema/conformance.test.mjs"), "test\n");
  await writeFile(path.join(root, "vectors/valid/content.json"), "{}\n");
  await writeFile(path.join(root, "typescript/package.json"), "{}\n");
  await writeFile(path.join(root, "typescript/scripts/generate.mts"), "generator\n");
  await writeFile(path.join(root, "typescript/src/generated.ts"), "generated\n");
  await writeFile(path.join(root, "typescript/test/reference.test.ts"), "test\n");
  await writeFile(path.join(root, "go/go.mod"), "module example.com/protocol\n");
  await writeFile(path.join(root, "go/protocol/effective_policy.go"), "package protocol\n");
  await writeFile(path.join(root, "swift/Sources/BrewMDMProtocol/Generated.swift"), "generated\n");
  await writeFile(path.join(root, "swift/Scripts/generate.swift"), "generator\n");
  await writeFile(path.join(root, "swift/Tests/BrewMDMProtocolTests/Test.swift"), "test\n");

  // CONTRIBUTING.md is vended from the shared repository on every sync, so it
  // is written above but must stay out of the release file set.
  assert.deepEqual(await collectReleaseInputs(root), [
    "LICENSE",
    "NOTICE",
    "Package.swift",
    "README.md",
    "SECURITY.md",
    "artifacts/brewmdm-protocol-5.0.0.tgz",
    "docs/compatibility.md",
    "go/go.mod",
    "go/protocol/effective_policy.go",
    "schema/content.json",
    "swift/Scripts/generate.swift",
    "swift/Sources/BrewMDMProtocol/Generated.swift",
    "typescript/package.json",
    "typescript/scripts/generate.mts",
    "typescript/src/generated.ts",
    "vectors/valid/content.json",
  ]);
});

test("formats and verifies one exact release artifact checksum", () => {
  const entries = [
    { digest: "b".repeat(64), name: "brewmdm-protocol-v1.1.0.tar.gz" },
    { digest: "a".repeat(64), name: "brewmdm-protocol-1.1.0.tgz" },
  ];
  const manifest = formatChecksumManifest(entries);
  assert.equal(
    manifest,
    `${"a".repeat(64)}  brewmdm-protocol-1.1.0.tgz\n${"b".repeat(64)}  brewmdm-protocol-v1.1.0.tar.gz\n`,
  );
  assert.doesNotThrow(() => verifyChecksumManifest(manifest, entries));
  assert.throws(
    () =>
      verifyChecksumManifest(manifest, [
        { digest: "c".repeat(64), name: "brewmdm-protocol-1.1.0.tgz" },
        entries[0],
      ]),
    /release checksum manifest is stale/u,
  );
});

function listTarPaths(archive) {
  const paths = [];
  for (let offset = 0; offset + 512 <= archive.length; ) {
    const header = archive.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      break;
    }
    const name = readString(header.subarray(0, 100));
    const prefix = readString(header.subarray(345, 500));
    paths.push(prefix ? `${prefix}/${name}` : name);
    const size = Number.parseInt(readString(header.subarray(124, 136)).trim(), 8);
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return paths;
}

function readString(buffer) {
  const terminator = buffer.indexOf(0);
  return buffer.subarray(0, terminator === -1 ? buffer.length : terminator).toString("utf8");
}
