import { spawn } from "node:child_process";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const POLICY_RULES = new Map([
  ["MINIMUM_RELEASE_AGE_VIOLATION", "minimumReleaseAge"],
  ["TRUST_DOWNGRADE", "trustPolicy"],
  ["TARBALL_URL_MISMATCH", "tarballUrl"],
  ["MISSING_TARBALL_INTEGRITY", "missingTarballIntegrity"],
  ["MISSING_NAMED_REGISTRY", "missingNamedRegistry"],
]);
const GENERIC_VERIFICATION_CODE = "LOCKFILE_RESOLUTION_VERIFICATION";
const LOCKFILE_CURRENT_REPORTER_MESSAGE = "Lockfile is up to date, resolution step is skipped";
const ENTRY_PATTERN =
  /^\s{2}(?<packageName>@[^@\s/]+\/[^@\s]+|[^@\s]+)@(?<version>\S+?)(?:\s+\[(?<code>[A-Z0-9_]+)\])?\s+(?<reason>.+)$/u;
const MINIMUM_RELEASE_AGE_REASON =
  /^was published at (?<publishedAt>\S+), within the minimumReleaseAge cutoff \((?<cutoff>[^)]+)\)$/u;
const INSTALL_ARGS = ["install", "--frozen-lockfile", "--reporter=ndjson"];
const ROOT = fileURLToPath(new URL("..", import.meta.url));

export function parsePnpmNdjson(output) {
  const events = [];
  const parseErrors = [];

  for (const line of String(output ?? "").split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;

    try {
      const event = JSON.parse(trimmed);
      if (event === null || typeof event !== "object" || Array.isArray(event)) {
        parseErrors.push(trimmed);
      } else {
        events.push(event);
      }
    } catch {
      parseErrors.push(trimmed);
    }
  }

  return { events, parseErrors };
}

export function classifyInstallResult({ exitCode, stdout = "", stderr = "" }) {
  const parsedStdout = parsePnpmNdjson(stdout);
  const parsedStderr = parsePnpmNdjson(stderr);
  const events = [...parsedStdout.events, ...parsedStderr.events];
  const parseErrors = [...parsedStdout.parseErrors, ...parsedStderr.parseErrors];
  const policyEvents = events.filter((event) => isPolicyCode(eventCode(event)));
  const violations = uniqueViolations(
    policyEvents.flatMap((event) => parsePolicyViolations(eventMessage(event), eventCode(event))),
  );
  const policyEntryCount = policyEvents.reduce(
    (total, event) => total + countVerificationEntries(eventMessage(event)),
    0,
  );
  const hasOnlyLockfileCurrentReporterMessage =
    parsedStdout.parseErrors.length === 0 &&
    parsedStderr.parseErrors.length === 1 &&
    parsedStderr.parseErrors[0] === LOCKFILE_CURRENT_REPORTER_MESSAGE;
  const result = {
    exitCode,
    events,
    parseErrors,
    violations,
    policyEntryCount,
  };

  if (policyEvents.length > 0) {
    return {
      ...result,
      kind: "policy",
      policyCodes: [...new Set(policyEvents.map((event) => eventCode(event)).filter(Boolean))],
    };
  }

  if (
    (exitCode === 0 && (parseErrors.length === 0 || hasOnlyLockfileCurrentReporterMessage)) ||
    (exitCode === 1 && events.length === 0 && hasOnlyLockfileCurrentReporterMessage)
  ) {
    return { ...result, kind: "success" };
  }

  return {
    ...result,
    kind: "infrastructure",
    detail: firstErrorMessage(events) ?? firstNonEmpty(stderr) ?? firstNonEmpty(stdout),
  };
}

export function formatInstallFailure(result) {
  if (result.kind === "policy") {
    const count = Math.max(result.violations.length, result.policyEntryCount ?? 0, 1);
    const noun = count === 1 ? "entry" : "entries";
    const lines = [`pnpm install: supply-chain policy rejected ${count} lockfile ${noun}.`];

    for (const violation of result.violations) {
      lines.push(
        `  - ${violation.packageName}@${violation.version}: rule=${violation.rule}; value=${violation.value}`,
      );
    }

    if (result.violations.length === 0 && result.policyCodes?.length > 0) {
      lines.push(
        `  - policy code=${result.policyCodes.join(", ")}; pnpm returned no entry details`,
      );
    }

    lines.push(
      "Remediation: inspect the lockfile change; if the dependency is expected, wait for the release to mature or rebuild it with `pnpm clean --lockfile` followed by `pnpm install` under the active policy. See docs/dependency-policy.md. Do not use `--trust-lockfile` to bypass this check.",
    );
    return lines.join("\n");
  }

  const lines = [
    `dependency install infrastructure failure (pnpm exit code ${formatExitCode(result.exitCode)}); no supply-chain verdict was made.`,
  ];
  if (result.parseErrors.length > 0) {
    lines.push(
      "pnpm reporter output could not be parsed; inspect the command output before retrying.",
    );
  }
  if (result.detail) lines.push(`pnpm: ${result.detail}`);
  return lines.join("\n");
}

export async function runInstall({
  cwd = ROOT,
  spawnImpl = spawn,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  let child;
  try {
    child = spawnImpl("pnpm", INSTALL_ARGS, {
      cwd,
      stdio: ["inherit", "pipe", "pipe"],
    });
  } catch (error) {
    const result = {
      kind: "infrastructure",
      exitCode: null,
      events: [],
      parseErrors: [],
      violations: [],
      detail: error instanceof Error ? error.message : String(error),
    };
    stderr.write(`${formatInstallFailure(result)}\n`);
    return result;
  }

  let childStdout = "";
  let childStderr = "";
  child.stdout?.setEncoding?.("utf8");
  child.stderr?.setEncoding?.("utf8");
  child.stdout?.on("data", (chunk) => {
    childStdout += chunk;
  });
  child.stderr?.on("data", (chunk) => {
    childStderr += chunk;
  });

  const { exitCode, signal, error } = await new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    child.once("error", (childError) =>
      finish({ exitCode: null, signal: null, error: childError }),
    );
    child.once("close", (code, childSignal) =>
      finish({ exitCode: code, signal: childSignal, error: null }),
    );
  });

  const result = classifyInstallResult({
    exitCode: error === null ? exitCode : null,
    stdout: childStdout,
    stderr: childStderr,
  });
  if (error !== null) {
    result.detail = error instanceof Error ? error.message : String(error);
  } else if (signal !== null && result.kind !== "success") {
    result.detail = `terminated by ${signal}`;
  }

  if (result.kind === "success") {
    renderSuccessfulOutput(result.events, stdout, stderr, childStderr);
  } else {
    stderr.write(`${formatInstallFailure(result)}\n`);
  }
  return result;
}

function parsePolicyViolations(message, fallbackCode) {
  if (typeof message !== "string") return [];

  const violations = [];
  let current;
  for (const sourceLine of message.split(/\r?\n/u)) {
    const line = sourceLine;
    const match = ENTRY_PATTERN.exec(line);
    if (match?.groups) {
      current = buildViolation(match.groups, fallbackCode);
      violations.push(current);
      continue;
    }
    if (
      current !== undefined &&
      line.trim().length > 0 &&
      !/^\d+ lockfile entries failed/u.test(line)
    ) {
      current.reason = `${current.reason} ${line.trim()}`;
      current.value = valueForViolation(current.rule, current.reason);
    }
  }
  return violations;
}

function countVerificationEntries(message) {
  if (typeof message !== "string") return 0;
  const match = /^(?<count>\d+) lockfile entries failed verification:/mu.exec(message);
  return match?.groups === undefined ? 0 : Number(match.groups.count);
}

function buildViolation({ packageName, version, code, reason }, fallbackCode) {
  const rule = policyRule(code ?? fallbackCode, reason);
  return {
    packageName,
    version,
    rule,
    value: valueForViolation(rule, reason),
    reason,
  };
}

function valueForViolation(rule, reason) {
  if (rule === "minimumReleaseAge") {
    const match = MINIMUM_RELEASE_AGE_REASON.exec(reason);
    if (match?.groups) {
      return `publishedAt=${match.groups.publishedAt}; cutoff=${match.groups.cutoff}`;
    }
  }
  return reason;
}

function policyRule(code, reason) {
  const bareCode = barePolicyCode(code);
  const directRule = POLICY_RULES.get(bareCode);
  if (directRule !== undefined) return directRule;

  const text = `${bareCode} ${reason}`.toLowerCase();
  if (text.includes("minimumreleaseage") || text.includes("minimum release age")) {
    return "minimumReleaseAge";
  }
  if (text.includes("trust")) return "trustPolicy";
  if (text.includes("integrity")) return "tarballIntegrity";
  if (text.includes("registry")) return "namedRegistry";
  if (text.includes("tarball") || text.includes("url")) return "tarballUrl";
  return camelCase(bareCode);
}

function eventCode(event) {
  if (event === null || typeof event !== "object") return undefined;
  return typeof event.code === "string"
    ? event.code
    : event.err !== null && typeof event.err === "object" && typeof event.err?.code === "string"
      ? event.err.code
      : undefined;
}

function eventMessage(event) {
  if (event === null || typeof event !== "object") return undefined;
  if (
    event.err !== null &&
    typeof event.err === "object" &&
    typeof event.err?.message === "string"
  ) {
    return event.err.message;
  }
  return typeof event.message === "string" ? event.message : undefined;
}

function isPolicyCode(code) {
  if (typeof code !== "string") return false;
  const bareCode = barePolicyCode(code);
  return (
    POLICY_RULES.has(bareCode) ||
    bareCode === GENERIC_VERIFICATION_CODE ||
    /(?:_VIOLATION|_DOWNGRADE)$/u.test(bareCode)
  );
}

function barePolicyCode(code) {
  return code.startsWith("ERR_PNPM_") ? code.slice("ERR_PNPM_".length) : code;
}

function camelCase(value) {
  return value.toLowerCase().replace(/_([a-z])/gu, (_match, letter) => letter.toUpperCase());
}

function uniqueViolations(violations) {
  const seen = new Set();
  return violations.filter((violation) => {
    const key = [
      violation.packageName,
      violation.version,
      violation.rule,
      violation.value,
      violation.reason,
    ].join("\0");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function firstErrorMessage(events) {
  for (const event of events) {
    const message = eventMessage(event);
    if (message !== undefined) return message;
  }
  return undefined;
}

function firstNonEmpty(value) {
  const text = String(value ?? "").trim();
  return text.length === 0 ? undefined : text;
}

function formatExitCode(exitCode) {
  return exitCode === null || exitCode === undefined ? "unknown" : String(exitCode);
}

function renderSuccessfulOutput(events, stdout, stderr, plainStderr) {
  for (const event of events) {
    const message = typeof event.msg === "string" ? event.msg : event.message;
    if (typeof message !== "string") continue;
    if (event.level === "warn" || event.level === "error") {
      stderr.write(`${message}\n`);
    } else if (event.level === "info") {
      stdout.write(`${message}\n`);
    }
  }
  for (const line of parsePnpmNdjson(plainStderr).parseErrors) {
    stderr.write(`${line}\n`);
  }
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const result = await runInstall();
  process.exitCode = result.kind === "success" ? 0 : (result.exitCode ?? 1);
}
