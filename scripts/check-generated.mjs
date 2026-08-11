import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
  cwd: root,
  stdio: "inherit",
});
execFileSync(
  "swift",
  ["swift/Scripts/generate-bindings.swift", "--check", "--repository-root", "."],
  { cwd: root, stdio: "inherit" },
);
execFileSync("node", ["scripts/generate-device-inventory.mjs", "--check"], {
  cwd: root,
  stdio: "inherit",
});
