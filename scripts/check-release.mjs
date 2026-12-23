import { access, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildReleaseArchive,
  collectReleaseInputs,
  PACKAGE_ARCHIVE_NAME,
  RELEASE_ARCHIVE_NAME,
  RELEASE_MANIFEST_DIRECTORY,
  sha256,
  verifyChecksumManifest,
} from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const packageArchive = await readFile(path.join(root, "artifacts", PACKAGE_ARCHIVE_NAME));
const archive = await buildReleaseArchive(root, await collectReleaseInputs(root));
const manifest = await readFile(path.join(root, RELEASE_MANIFEST_DIRECTORY, "SHA256SUMS"), "utf8");

verifyChecksumManifest(manifest, [
  { digest: sha256(packageArchive), name: PACKAGE_ARCHIVE_NAME },
  { digest: sha256(archive), name: RELEASE_ARCHIVE_NAME },
]);

// release-please moves only its manifest and CHANGELOG.md, so its release pull request must not
// name a version that has not been cut.
const released = JSON.parse(
  await readFile(path.join(root, ".release-please-manifest.json"), "utf8"),
)["."];
await access(path.join(root, `release/v${released}/SHA256SUMS`)).catch(() => {
  throw new Error(
    `.release-please-manifest.json names ${released}, which has no release/v${released}/SHA256SUMS: cut that version first`,
  );
});
