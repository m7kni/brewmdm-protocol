import { createHash } from "node:crypto";
import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { gzipSync } from "node:zlib";

const ARCHIVE_ROOT = "brewmdm-protocol-v1.0.0";
export const RELEASE_ARCHIVE_NAME = `${ARCHIVE_ROOT}.tar.gz`;
export const PACKAGE_ARCHIVE_NAME = "brewmdm-protocol-1.0.0.tgz";
const BLOCK_SIZE = 512;
// CONTRIBUTING.md is vended from the shared repository and rewritten by every
// sync, so it is not part of the protocol contract and stays out of this set.
const ROOT_RELEASE_FILES = [
  "README.md",
  "LICENSE",
  "NOTICE",
  "SECURITY.md",
  "Package.swift",
  "typescript/package.json",
];
const RELEASE_DIRECTORIES = [
  "docs",
  "schema",
  "vectors",
  "typescript/scripts",
  "typescript/src",
  "go",
  "swift/Scripts",
  "swift/Sources",
];

export async function collectReleaseInputs(root) {
  const paths = [...ROOT_RELEASE_FILES, `artifacts/${PACKAGE_ARCHIVE_NAME}`];
  for (const directory of RELEASE_DIRECTORIES) {
    await collectFiles(root, directory, paths);
  }
  return paths.sort();
}

export async function buildReleaseArchive(root, relativePaths) {
  const chunks = [];

  for (const relativePath of [...new Set(relativePaths)].sort()) {
    assertSafeRelativePath(relativePath);
    const absolutePath = path.join(root, relativePath);
    const metadata = await lstat(absolutePath);
    if (!metadata.isFile()) {
      throw new Error(`release input is not a regular file: ${relativePath}`);
    }
    const content = await readFile(absolutePath);
    chunks.push(createHeader(`${ARCHIVE_ROOT}/${relativePath}`, content.length));
    chunks.push(content);
    const padding = (BLOCK_SIZE - (content.length % BLOCK_SIZE)) % BLOCK_SIZE;
    if (padding > 0) {
      chunks.push(Buffer.alloc(padding));
    }
  }

  chunks.push(Buffer.alloc(BLOCK_SIZE * 2));
  return buildPortableGzip(Buffer.concat(chunks));
}

export function buildPortableGzip(payload) {
  return normalizeGzipHeader(gzipSync(payload, { level: 0 }));
}

export function normalizeGzipHeader(archive) {
  if (archive.length < 10 || archive[0] !== 0x1f || archive[1] !== 0x8b || archive[2] !== 0x08) {
    throw new Error("artifact is not a supported gzip archive");
  }

  const normalized = Buffer.from(archive);
  normalized[9] = 0xff;
  return normalized;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function formatChecksumManifest(entries) {
  return [...entries]
    .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0))
    .map(({ digest, name }) => {
      if (!/^[0-9a-f]{64}$/u.test(digest)) {
        throw new Error("release digest must be lowercase SHA-256 hexadecimal");
      }
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(name)) {
        throw new Error(`unsafe release artifact name: ${name}`);
      }
      return `${digest}  ${name}\n`;
    })
    .join("");
}

export function verifyChecksumManifest(manifest, entries) {
  if (manifest !== formatChecksumManifest(entries)) {
    throw new Error("release checksum manifest is stale");
  }
}

async function collectFiles(root, relativeDirectory, paths) {
  const entries = await readdir(path.join(root, relativeDirectory), { withFileTypes: true });
  for (const entry of entries) {
    const relativePath = `${relativeDirectory}/${entry.name}`;
    if (entry.isDirectory()) {
      await collectFiles(root, relativePath, paths);
    } else if (entry.isFile() && includeReleaseFile(relativePath)) {
      paths.push(relativePath);
    } else if (entry.isSymbolicLink()) {
      throw new Error(`release inputs cannot contain symbolic links: ${relativePath}`);
    }
  }
}

function includeReleaseFile(relativePath) {
  if (relativePath.startsWith("schema/")) {
    return relativePath.endsWith(".json");
  }
  // docs/history/ is the verbatim archive of this repository's retired GitHub
  // issue tracker. It is internal recovery material, not part of the published
  // protocol contract, so consumers must never receive it. It also changes
  // whenever history is added, which would otherwise stale the release
  // checksum manifest on a commit that touches no schema, vector or binding.
  if (relativePath.startsWith("docs/history/")) {
    return false;
  }
  return true;
}

function assertSafeRelativePath(relativePath) {
  const segments = relativePath.split("/");
  if (
    path.isAbsolute(relativePath) ||
    relativePath.includes("\\") ||
    segments.some((segment) => segment === "" || segment === "." || segment === "..")
  ) {
    throw new Error(`unsafe release path: ${relativePath}`);
  }
}

function createHeader(archivePath, size) {
  const header = Buffer.alloc(BLOCK_SIZE);
  const { name, prefix } = splitArchivePath(archivePath);

  writeString(header, 0, 100, name);
  writeOctal(header, 100, 8, 0o644);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, 0);
  header.fill(0x20, 148, 156);
  header[156] = 0x30;
  writeString(header, 257, 6, "ustar");
  writeString(header, 263, 2, "00", false);
  writeString(header, 345, 155, prefix);

  const checksum = header.reduce((total, byte) => total + byte, 0);
  const checksumText = checksum.toString(8).padStart(6, "0");
  writeString(header, 148, 6, checksumText, false);
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

function splitArchivePath(archivePath) {
  if (Buffer.byteLength(archivePath, "utf8") <= 100) {
    return { name: archivePath, prefix: "" };
  }

  for (let separator = archivePath.lastIndexOf("/"); separator > 0; ) {
    const prefix = archivePath.slice(0, separator);
    const name = archivePath.slice(separator + 1);
    if (Buffer.byteLength(prefix, "utf8") <= 155 && Buffer.byteLength(name, "utf8") <= 100) {
      return { name, prefix };
    }
    separator = archivePath.lastIndexOf("/", separator - 1);
  }

  throw new Error(`release path is too long for ustar: ${archivePath}`);
}

function writeOctal(buffer, offset, width, value) {
  const text = value.toString(8).padStart(width - 1, "0");
  if (text.length >= width) {
    throw new Error(`tar numeric field overflow: ${value}`);
  }
  writeString(buffer, offset, width - 1, text, false);
  buffer[offset + width - 1] = 0;
}

function writeString(buffer, offset, width, value, terminate = true) {
  const encoded = Buffer.from(value, "utf8");
  const limit = terminate ? width - 1 : width;
  if (encoded.length > limit) {
    throw new Error(`tar text field overflow: ${value}`);
  }
  encoded.copy(buffer, offset);
  if (terminate && encoded.length < width) {
    buffer[offset + encoded.length] = 0;
  }
}
