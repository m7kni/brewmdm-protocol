import process from "node:process";
import { fileURLToPath } from "node:url";

import { checkApacheRepository } from "./repository-policy.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const findings = await checkApacheRepository(root);

if (findings.length > 0) {
  for (const finding of findings) {
    console.error(finding);
  }
  process.exitCode = 1;
}
