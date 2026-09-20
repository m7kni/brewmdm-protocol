import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import test from "node:test";

import {
  classifyInstallResult,
  formatInstallFailure,
  runInstall,
} from "./install-dependencies.mjs";

test("reports every rejected lockfile entry with its package, version, rule, and value", () => {
  const result = classifyInstallResult({
    exitCode: 1,
    stdout: `${JSON.stringify({
      level: "error",
      name: "pnpm",
      code: "ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION",
      err: {
        code: "ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION",
        message:
          "1 lockfile entries failed verification:\n  tsx@4.23.13 was published at 2026-08-30T00:44:58.000Z, within the minimumReleaseAge cutoff (2026-08-29T01:06:58.468Z)",
      },
    })}\n`,
    stderr: "",
  });

  assert.equal(result.kind, "policy");
  assert.deepEqual(result.violations, [
    {
      packageName: "tsx",
      version: "4.23.13",
      rule: "minimumReleaseAge",
      value: "publishedAt=2026-08-30T00:44:58.000Z; cutoff=2026-08-29T01:06:58.468Z",
      reason:
        "was published at 2026-08-30T00:44:58.000Z, within the minimumReleaseAge cutoff (2026-08-29T01:06:58.468Z)",
    },
  ]);

  const message = formatInstallFailure(result);
  assert.match(message, /supply-chain policy rejected 1 lockfile entry/u);
  assert.match(message, /tsx@4\.23\.13/u);
  assert.match(message, /rule=minimumReleaseAge/u);
  assert.match(
    message,
    /value=publishedAt=2026-08-30T00:44:58\.000Z; cutoff=2026-08-29T01:06:58\.468Z/u,
  );
  assert.match(message, /docs\/dependency-policy\.md/u);
});

test("preserves mixed policy violations and names each rule and value", () => {
  const result = classifyInstallResult({
    exitCode: 1,
    stdout: `${JSON.stringify({
      level: "error",
      name: "pnpm",
      code: "ERR_PNPM_LOCKFILE_RESOLUTION_VERIFICATION",
      err: {
        code: "ERR_PNPM_LOCKFILE_RESOLUTION_VERIFICATION",
        message:
          "2 lockfile entries failed verification:\n  @scope/one@1.2.3 [MINIMUM_RELEASE_AGE_VIOLATION] was published at 2026-08-30T00:00:00.000Z, within the minimumReleaseAge cutoff (2026-08-29T00:00:00.000Z)\n  two@2.0.0 [MISSING_TARBALL_INTEGRITY] tarball integrity is missing",
      },
    })}\n`,
    stderr: "",
  });

  assert.equal(result.kind, "policy");
  assert.deepEqual(
    result.violations.map(({ packageName, version, rule, value }) => ({
      packageName,
      version,
      rule,
      value,
    })),
    [
      {
        packageName: "@scope/one",
        version: "1.2.3",
        rule: "minimumReleaseAge",
        value: "publishedAt=2026-08-30T00:00:00.000Z; cutoff=2026-08-29T00:00:00.000Z",
      },
      {
        packageName: "two",
        version: "2.0.0",
        rule: "missingTarballIntegrity",
        value: "tarball integrity is missing",
      },
    ],
  );
});

test("classifies a pnpm infrastructure failure separately from policy rejection", () => {
  const result = classifyInstallResult({
    exitCode: 1,
    stdout: `${JSON.stringify({
      level: "error",
      name: "pnpm",
      code: "ERR_PNPM_META_FETCH_FAIL",
      err: {
        code: "ERR_PNPM_META_FETCH_FAIL",
        message: "GET https://registry.npmjs.org/tsx: request failed",
      },
    })}\n`,
    stderr: "",
  });

  assert.equal(result.kind, "infrastructure");
  const message = formatInstallFailure(result);
  assert.match(message, /dependency install infrastructure failure/u);
  assert.doesNotMatch(message, /supply-chain policy rejected/u);
});

test("accepts pnpm's observed lockfile-current reporter stream", () => {
  for (const exitCode of [0, 1]) {
    const result = classifyInstallResult({
      exitCode,
      stdout: "",
      stderr: "Lockfile is up to date, resolution step is skipped\n",
    });

    assert.equal(result.kind, "success");
    assert.deepEqual(result.parseErrors, ["Lockfile is up to date, resolution step is skipped"]);
  }
});

test("classifies malformed reporter output as infrastructure failure even with a zero exit code", () => {
  const result = classifyInstallResult({
    exitCode: 0,
    stdout: "pnpm: network connection reset\n",
    stderr: "",
  });

  assert.equal(result.kind, "infrastructure");
  assert.equal(result.parseErrors.length, 1);
  assert.match(formatInstallFailure(result), /reporter output could not be parsed/u);
});

test("does not let the lockfile-current reporter stream hide a supply-chain rejection", () => {
  const result = classifyInstallResult({
    exitCode: 0,
    stdout: `${JSON.stringify({
      level: "error",
      name: "pnpm",
      code: "ERR_PNPM_MISSING_TARBALL_INTEGRITY",
      err: {
        code: "ERR_PNPM_MISSING_TARBALL_INTEGRITY",
        message:
          "1 lockfile entries failed verification:\n  tsx@4.23.13 tarball integrity is missing",
      },
    })}\n`,
    stderr: "Lockfile is up to date, resolution step is skipped\n",
  });

  assert.equal(result.kind, "policy");
  assert.deepEqual(result.policyCodes, ["ERR_PNPM_MISSING_TARBALL_INTEGRITY"]);
});

test("does not let the lockfile-current exit-one exception hide structured diagnostics", () => {
  const result = classifyInstallResult({
    exitCode: 1,
    stdout: `${JSON.stringify({ level: "warn", name: "pnpm", message: "Structured warning" })}\n`,
    stderr: "Lockfile is up to date, resolution step is skipped\n",
  });

  assert.equal(result.kind, "infrastructure");
});

test("runs the frozen install with pnpm's structured reporter", async () => {
  const child = new EventEmitter();
  child.stdout = Readable.from([
    `${JSON.stringify({ level: "info", name: "pnpm", message: "Already up to date" })}\n`,
  ]);
  child.stderr = Readable.from([
    `${JSON.stringify({ level: "warn", name: "pnpm", message: "Structured warning" })}\n`,
    "Lockfile is up to date, resolution step is skipped\n",
  ]);
  let invocation;
  const stdoutChunks = [];
  const stderrChunks = [];
  const stdout = { write: (chunk) => stdoutChunks.push(chunk) };
  const stderr = { write: (chunk) => stderrChunks.push(chunk) };
  const resultPromise = runInstall({
    cwd: "/tmp/brewmdm-protocol-test",
    spawnImpl: (command, args, options) => {
      invocation = { command, args, options };
      setImmediate(() => child.emit("close", 0, null));
      return child;
    },
    stdout,
    stderr,
  });
  const result = await resultPromise;

  assert.deepEqual(invocation, {
    command: "pnpm",
    args: ["install", "--frozen-lockfile", "--reporter=ndjson"],
    options: {
      cwd: "/tmp/brewmdm-protocol-test",
      stdio: ["inherit", "pipe", "pipe"],
    },
  });
  assert.equal(result.kind, "success");
  assert.deepEqual(stdoutChunks, ["Already up to date\n"]);
  assert.deepEqual(stderrChunks, [
    "Structured warning\n",
    "Lockfile is up to date, resolution step is skipped\n",
  ]);
});
