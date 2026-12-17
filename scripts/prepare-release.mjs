import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildReleaseArchive,
  collectReleaseInputs,
  formatChecksumManifest,
  PACKAGE_ARCHIVE_NAME,
  RELEASE_ARCHIVE_NAME,
  RELEASE_MANIFEST_DIRECTORY,
  sha256,
} from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const archiveDirectory = path.join(root, "dist/release");
const manifestDirectory = path.join(root, RELEASE_MANIFEST_DIRECTORY);
const packageArchive = await readFile(path.join(root, "artifacts", PACKAGE_ARCHIVE_NAME));
const archive = await buildReleaseArchive(root, await collectReleaseInputs(root));
const manifest = formatChecksumManifest([
  { digest: sha256(packageArchive), name: PACKAGE_ARCHIVE_NAME },
  { digest: sha256(archive), name: RELEASE_ARCHIVE_NAME },
]);

await mkdir(archiveDirectory, { recursive: true });
await mkdir(manifestDirectory, { recursive: true });
await writeFile(path.join(archiveDirectory, RELEASE_ARCHIVE_NAME), archive);
await writeFile(path.join(manifestDirectory, "SHA256SUMS"), manifest, "utf8");
