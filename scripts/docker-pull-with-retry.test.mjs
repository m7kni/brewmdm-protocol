import assert from "node:assert/strict";
import { execFile as execFileCallback } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFile = promisify(execFileCallback);
const scriptPath = fileURLToPath(new URL("./docker-pull-with-retry.sh", import.meta.url));
const samplePlatform = "linux/amd64";
const sampleImage =
  "docker.io/library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0";

test("succeeds on the first attempt without sleeping", async () => {
  const harness = await createHarness({
    dockerOutcomes: [0],
    withStubTimeout: true,
  });

  try {
    const result = await runPull(harness);
    assert.equal(result.exitCode, 0);
    assert.deepEqual(await readLog(harness.dockerLog), [
      `pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.timeoutLog), [
      `-k 5 120 docker pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.sleepLog), []);
  } finally {
    await harness.cleanup();
  }
});

test("retries transient failures with growing waits before succeeding", async () => {
  const harness = await createHarness({
    dockerOutcomes: [1, 1, 0],
    withStubTimeout: true,
  });

  try {
    const result = await runPull(harness);
    assert.equal(result.exitCode, 0);
    assert.deepEqual(await readLog(harness.dockerLog), [
      `pull --platform ${samplePlatform} ${sampleImage}`,
      `pull --platform ${samplePlatform} ${sampleImage}`,
      `pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.sleepLog), ["5", "10"]);
    assert.match(result.stderr, /attempt 1\/3 failed .* retrying in 5s/u);
    assert.match(result.stderr, /attempt 2\/3 failed .* retrying in 10s/u);
  } finally {
    await harness.cleanup();
  }
});

test("fails with the final exit status when every attempt fails", async () => {
  const harness = await createHarness({
    dockerOutcomes: [17, 17, 17],
    withStubTimeout: true,
  });

  try {
    const result = await runPull(harness);
    assert.equal(result.exitCode, 17);
    assert.deepEqual(await readLog(harness.dockerLog), [
      `pull --platform ${samplePlatform} ${sampleImage}`,
      `pull --platform ${samplePlatform} ${sampleImage}`,
      `pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.sleepLog), ["5", "10"]);
    assert.match(result.stderr, /failed to pull .* after 3 attempts \(exit 17\)/u);
  } finally {
    await harness.cleanup();
  }
});

test("retries when timeout terminates an attempt before a subsequent success", async () => {
  const harness = await createHarness({
    dockerOutcomes: [0],
    timeoutOverrides: [124],
    withStubTimeout: true,
  });

  try {
    const result = await runPull(harness);
    assert.equal(result.exitCode, 0);
    assert.deepEqual(await readLog(harness.timeoutLog), [
      `-k 5 120 docker pull --platform ${samplePlatform} ${sampleImage}`,
      `-k 5 120 docker pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.dockerLog), [
      `pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.sleepLog), ["5"]);
    assert.match(result.stderr, /attempt 1\/3 failed .* exit 124\); retrying in 5s/u);
  } finally {
    await harness.cleanup();
  }
});

test("falls back to direct docker pull when timeout and gtimeout are absent", async () => {
  const harness = await createHarness({
    dockerOutcomes: [1, 0],
    withStubTimeout: false,
  });

  try {
    const result = await runPull(harness);
    assert.equal(result.exitCode, 0);
    assert.deepEqual(await readLog(harness.dockerLog), [
      `pull --platform ${samplePlatform} ${sampleImage}`,
      `pull --platform ${samplePlatform} ${sampleImage}`,
    ]);
    assert.deepEqual(await readLog(harness.sleepLog), ["5"]);
  } finally {
    await harness.cleanup();
  }
});

async function createHarness({ dockerOutcomes, timeoutOverrides = [], withStubTimeout }) {
  const root = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-docker-pull-"));
  const binDir = path.join(root, "bin");
  const stateDir = path.join(root, "state");
  const dockerLog = path.join(stateDir, "docker.log");
  const sleepLog = path.join(stateDir, "sleep.log");
  const timeoutLog = path.join(stateDir, "timeout.log");
  const dockerCountFile = path.join(stateDir, "docker.count");
  const timeoutCountFile = path.join(stateDir, "timeout.count");

  const bashPath = await resolveBash();

  await writeExecutable(
    path.join(binDir, "docker"),
    `#!${bashPath}
set -euo pipefail
printf '%s\\n' "$*" >> ${quoteShell(dockerLog)}
count=0
if [ -f ${quoteShell(dockerCountFile)} ]; then
  count="$(<${quoteShell(dockerCountFile)})"
fi
next=$((count + 1))
printf '%s' "$next" > ${quoteShell(dockerCountFile)}
outcomes=(${dockerOutcomes.join(" ")})
index=$((next - 1))
if [ "$index" -lt "\${#outcomes[@]}" ]; then
  exit "\${outcomes[$index]}"
fi
exit "\${outcomes[$(( \${#outcomes[@]} - 1 ))]}"
`,
    binDir,
    stateDir,
  );

  await writeExecutable(
    path.join(binDir, "sleep"),
    `#!${bashPath}
set -euo pipefail
printf '%s\\n' "$*" >> ${quoteShell(sleepLog)}
`,
    binDir,
    stateDir,
  );

  if (withStubTimeout) {
    await writeExecutable(
      path.join(binDir, "timeout"),
      `#!${bashPath}
set -euo pipefail
printf '%s\\n' "$*" >> ${quoteShell(timeoutLog)}
count=0
if [ -f ${quoteShell(timeoutCountFile)} ]; then
  count="$(<${quoteShell(timeoutCountFile)})"
fi
next=$((count + 1))
printf '%s' "$next" > ${quoteShell(timeoutCountFile)}
overrides=(${timeoutOverrides.join(" ")})
index=$((next - 1))
if [ "$index" -lt "\${#overrides[@]}" ]; then
  exit "\${overrides[$index]}"
fi
shift 3
exec "$@"
`,
      binDir,
      stateDir,
    );
  }

  return {
    binDir,
    bashPath,
    dockerLog,
    sleepLog,
    timeoutLog,
    withStubTimeout,
    cleanup: () => rm(root, { recursive: true, force: true }),
  };
}

async function writeExecutable(targetPath, content, binDir, stateDir) {
  await mkdir(binDir, { recursive: true });
  await mkdir(stateDir, { recursive: true });
  await writeFile(targetPath, content, "utf8");
  await chmod(targetPath, 0o755);
}

async function resolveBash() {
  const { stdout } = await execFile("which", ["bash"]);
  return stdout.trim();
}

async function runPull(harness) {
  const env = {
    ...process.env,
    PATH: harness.withStubTimeout ? `${harness.binDir}:${process.env.PATH ?? ""}` : harness.binDir,
  };
  const command = harness.withStubTimeout ? scriptPath : harness.bashPath;
  const args = harness.withStubTimeout
    ? [samplePlatform, sampleImage]
    : [scriptPath, samplePlatform, sampleImage];

  try {
    const { stdout, stderr } = await execFile(command, args, { env });
    return { exitCode: 0, stdout, stderr };
  } catch (error) {
    return {
      exitCode: typeof error?.code === "number" ? error.code : 1,
      stdout: String(error?.stdout ?? ""),
      stderr: String(error?.stderr ?? ""),
    };
  }
}

async function readLog(logPath) {
  try {
    const content = await readFile(logPath, "utf8");
    return content
      .split("\n")
      .map((line) => line.trimEnd())
      .filter((line) => line.length > 0);
  } catch {
    return [];
  }
}

function quoteShell(value) {
  return `'${value.replaceAll("'", "'\"'\"'")}'`;
}
