import { execFileSync } from "node:child_process";
import { mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const artifacts = path.join(root, "artifacts");

await mkdir(artifacts, { recursive: true });
execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
  cwd: root,
  stdio: "inherit",
});
execFileSync("pnpm", ["--dir", "typescript", "build"], { cwd: root, stdio: "inherit" });
execFileSync("pnpm", ["--dir", "typescript", "pack", "--pack-destination", artifacts], {
  cwd: root,
  stdio: "inherit",
});
