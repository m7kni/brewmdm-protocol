import { execFileSync } from "node:child_process";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { normalizeGzipHeader, PACKAGE_ARCHIVE_NAME } from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const artifacts = path.join(root, "artifacts");
const packageLicense = path.join(root, "typescript", "LICENSE");

await mkdir(artifacts, { recursive: true });
execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
  cwd: root,
  stdio: "inherit",
});
execFileSync("pnpm", ["--dir", "typescript", "build"], { cwd: root, stdio: "inherit" });
await copyFile(path.join(root, "LICENSE"), packageLicense);
try {
  execFileSync("pnpm", ["--dir", "typescript", "pack", "--pack-destination", artifacts], {
    cwd: root,
    stdio: "inherit",
  });
} finally {
  await rm(packageLicense, { force: true });
}

const artifactPath = path.join(artifacts, PACKAGE_ARCHIVE_NAME);
await writeFile(artifactPath, normalizeGzipHeader(await readFile(artifactPath)));
