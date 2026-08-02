import { readFile, stat } from "node:fs/promises";
import path from "node:path";

const REQUIRED_FILES = ["LICENSE", "NOTICE", "SECURITY.md", "CONTRIBUTING.md"];
const APACHE_MANIFESTS = ["package.json", "typescript/package.json"];
const FORBIDDEN_NAMES = new Set([
  ".env",
  ".npmrc",
  "id_dsa",
  "id_ed25519",
  "id_rsa",
  "credentials.json",
  "service-account.json",
]);

export async function checkApacheRepository(root) {
  const findings = [];

  for (const relativePath of REQUIRED_FILES) {
    if (!(await isFile(path.join(root, relativePath)))) {
      findings.push(`${relativePath} is required`);
    }
  }

  try {
    const license = await readFile(path.join(root, "LICENSE"), "utf8");
    if (!license.includes("Apache License") || !license.includes("Version 2.0")) {
      findings.push("LICENSE must contain the Apache License 2.0 text");
    }
  } catch {
    // The required-file finding already reports a missing licence.
  }

  for (const relativePath of APACHE_MANIFESTS) {
    try {
      const manifest = JSON.parse(await readFile(path.join(root, relativePath), "utf8"));
      if (manifest.license !== "Apache-2.0") {
        findings.push(`${relativePath} must declare Apache-2.0`);
      }
    } catch (error) {
      if (await isFile(path.join(root, relativePath))) {
        findings.push(`${relativePath} must contain valid JSON: ${error.message}`);
      } else {
        findings.push(`${relativePath} is required`);
      }
    }
  }

  return findings;
}

export async function findTrackedSecretRisks(root, relativePaths) {
  const findings = [];

  for (const relativePath of [...relativePaths].sort()) {
    const basename = path.basename(relativePath).toLowerCase();
    if (FORBIDDEN_NAMES.has(basename) || basename.startsWith(".env.")) {
      findings.push(`${relativePath}: forbidden credential-bearing filename`);
    }

    if (isContentScanExcluded(relativePath)) {
      continue;
    }

    let content;
    try {
      content = await readFile(path.join(root, relativePath), "utf8");
    } catch {
      continue;
    }

    for (const [index, line] of content.split("\n").entries()) {
      if (
        /(?:api[_-]?key|password|secret|access[_-]?token|auth[_-]?token|bearer[_-]?token|refresh[_-]?token)\s*[:=]\s*["'`][^"'`\s]{12,}/iu.test(
          line,
        ) ||
        /\b(?:github_pat_|gh[opsu]_|AKIA)[A-Za-z0-9_-]{8,}/u.test(line)
      ) {
        findings.push(`${relativePath}:${index + 1}: possible hard-coded credential assignment`);
      }
    }
  }

  return findings;
}

async function isFile(candidate) {
  try {
    return (await stat(candidate)).isFile();
  } catch {
    return false;
  }
}

function isContentScanExcluded(relativePath) {
  return (
    relativePath.includes("/.build/") ||
    relativePath.includes("/node_modules/") ||
    /(?:^|\/)Tests?\//u.test(relativePath) ||
    /(?:^|\/)pnpm-lock\.yaml$/u.test(relativePath) ||
    /\.test\.[cm]?[jt]s$/u.test(relativePath)
  );
}
