import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import {
  expectedPackageEntries,
  validatePackageEntries,
  validatePackedManifest,
} from "./package-artifact.mjs";
import { normalizeGzipHeader, PACKAGE_ARCHIVE_NAME } from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const committedPath = path.join(root, "artifacts", PACKAGE_ARCHIVE_NAME);
const temporaryDirectory = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-pack-"));
const consumerDirectory = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-consumer-"));
if (
  path.dirname(temporaryDirectory) !== tmpdir() ||
  !path.basename(temporaryDirectory).startsWith("brewmdm-protocol-pack-") ||
  path.dirname(consumerDirectory) !== tmpdir() ||
  !path.basename(consumerDirectory).startsWith("brewmdm-protocol-consumer-")
) {
  throw new Error("package check created an unexpected temporary directory");
}

try {
  execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
    cwd: root,
    stdio: "inherit",
  });
  execFileSync("pnpm", ["--dir", "typescript", "build"], { cwd: root, stdio: "inherit" });
  execFileSync("pnpm", ["--dir", "typescript", "pack", "--pack-destination", temporaryDirectory], {
    cwd: root,
    stdio: "ignore",
  });

  const committed = await readFile(committedPath);
  const reproduced = normalizeGzipHeader(
    await readFile(path.join(temporaryDirectory, PACKAGE_ARCHIVE_NAME)),
  );
  const findings = [];
  if (!committed.equals(normalizeGzipHeader(committed))) {
    findings.push("committed TypeScript package artifact has a platform-specific gzip header");
  }
  if (!committed.equals(reproduced)) {
    findings.push("committed TypeScript package artifact is stale or non-deterministic");
  }

  const entries = execFileSync("tar", ["-tzf", committedPath], { encoding: "utf8" })
    .split("\n")
    .filter(Boolean);
  findings.push(...validatePackageEntries(entries));
  const manifest = JSON.parse(
    execFileSync("tar", ["-xOzf", committedPath, "package/package.json"], {
      encoding: "utf8",
    }),
  );
  findings.push(...validatePackedManifest(manifest));

  await writeFile(
    path.join(consumerDirectory, "package.json"),
    JSON.stringify({ name: "protocol-consumer-check", private: true, type: "module" }),
  );
  execFileSync("pnpm", ["add", "--ignore-scripts", committedPath], {
    cwd: consumerDirectory,
    stdio: "ignore",
  });
  execFileSync(
    "node",
    [
      "--input-type=module",
      "--eval",
      `
        import golden from "@brewmdm/protocol/vectors/homebrew-inventory-v1.json" with { type: "json" };
        import {
          canonicalizeHomebrewInventoryContentV1,
          hashHomebrewInventoryContentV1,
          parseHomebrewInventoryContentV1,
        } from "@brewmdm/protocol";
        const content = parseHomebrewInventoryContentV1(golden.content);
        if (canonicalizeHomebrewInventoryContentV1(content) !== golden.canonicalContent) {
          throw new Error("installed package canonical bytes differ from its fixed vector");
        }
        if (await hashHomebrewInventoryContentV1(content) !== golden.sha256Base64url) {
          throw new Error("installed package digest differs from its fixed vector");
        }
      `,
    ],
    { cwd: consumerDirectory, stdio: "inherit" },
  );

  if (findings.length > 0) {
    for (const finding of findings) {
      console.error(finding);
    }
    process.exitCode = 1;
  }
} finally {
  await rm(temporaryDirectory, { recursive: true, force: true });
  await rm(consumerDirectory, { recursive: true, force: true });
}

if (expectedPackageEntries.length === 0) {
  throw new Error("package artifact entry contract cannot be empty");
}
