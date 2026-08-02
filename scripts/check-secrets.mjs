import { execFile as execFileCallback } from "node:child_process";
import process from "node:process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { findTrackedSecretRisks } from "./repository-policy.mjs";

const execFile = promisify(execFileCallback);
const root = fileURLToPath(new URL("..", import.meta.url));
const { stdout } = await execFile(
  "git",
  ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
  { cwd: root, encoding: "buffer", maxBuffer: 64 * 1024 * 1024 },
);
const paths = stdout.toString("utf8").split("\0").filter(Boolean);
const findings = await findTrackedSecretRisks(root, paths);

if (findings.length > 0) {
  for (const finding of findings) {
    console.error(finding);
  }
  process.exitCode = 1;
}
