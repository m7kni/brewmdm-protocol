import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const captureRoot = path.join(root, "..", "vectors/captures/homebrew-catalogue-availability");
const vector = JSON.parse(
  await readFile(
    path.join(root, "..", "vectors/valid/homebrew-catalogue-availability-v2.json"),
    "utf8",
  ),
);
const vectorByFile = new Map(vector.captures.map((capture) => [capture.file, capture.entries]));
const bottleTags = new Map([
  ["arm64_tahoe", ["macos", "arm64"]],
  ["x86_64_tahoe", ["macos", "x86_64"]],
  ["arm64_linux", ["linux", "arm64"]],
  ["x86_64_linux", ["linux", "x86_64"]],
]);
const exactKeys = (value, keys) =>
  value !== null &&
  typeof value === "object" &&
  Object.keys(value).sort().join("\0") === [...keys].sort().join("\0");
function validEntry(entry) {
  if (
    !exactKeys(entry, [
      "kind",
      "identity",
      "displayName",
      "description",
      "homepage",
      "availableVersion",
      "availability",
    ]) ||
    !exactKeys(entry.availability, ["platform", "architecture", "status", "bottleTag"])
  )
    return false;
  const { platform, architecture, status, bottleTag } = entry.availability;
  if (
    !["formula", "cask"].includes(entry.kind) ||
    typeof entry.identity !== "string" ||
    typeof entry.displayName !== "string" ||
    ![entry.description, entry.homepage, entry.availableVersion].every(
      (value) => value === null || typeof value === "string",
    ) ||
    !["macos", "linux"].includes(platform) ||
    !["arm64", "x86_64"].includes(architecture) ||
    !["bottle", "no-bottle", "hard-refused"].includes(status) ||
    (bottleTag !== null && typeof bottleTag !== "string")
  )
    return false;
  const mapped = bottleTag === null ? undefined : bottleTags.get(bottleTag);
  if (status === "bottle" ? mapped === undefined : bottleTag !== null) return false;
  if (mapped !== undefined && (mapped[0] !== platform || mapped[1] !== architecture)) return false;
  if (entry.kind === "formula") return status !== "hard-refused";
  if (entry.kind === "cask" && platform === "linux") return status === "hard-refused";
  return entry.kind === "cask" && status !== "hard-refused";
}
for (const capture of vector.captures) {
  if (!capture.entries.every(validEntry))
    throw new Error(`invalid derived entries: ${capture.file}`);
}
for (const invalid of vector.invalidEntries) {
  if (validEntry(invalid.entry)) throw new Error(`invalid vector accepted: ${invalid.id}`);
}
const expected = {
  "linux-x86_64.json": [6023, "2ca6f6f67a519ccd50cec75effcd1abfe116a8e5b886df470fd7d8bb41604495"],
  "macos-arm64-tahoe.json": [
    7994,
    "e3a7398188017fe633920a62900765a0dfcd6216cb3c2f5d1068fd8c852feda1",
  ],
  "linux-x86_64-firefox-cask.json": [
    5204,
    "e4e24081241396db838e12d2f4f456bd0221c6cfd6b80ca6bffce886a0de08be",
  ],
};
const declaredCaptureFiles = vector.captures.map((capture) => capture.file);
const expectedCaptureFiles = Object.keys(expected);
if (
  new Set(declaredCaptureFiles).size !== declaredCaptureFiles.length ||
  declaredCaptureFiles.length !== expectedCaptureFiles.length ||
  declaredCaptureFiles.some((name) => !expectedCaptureFiles.includes(name))
)
  throw new Error("capture declaration mismatch");
for (const [name, [size, digest]] of Object.entries(expected)) {
  const bytes = await readFile(path.join(captureRoot, name));
  if (bytes.length !== size || createHash("sha256").update(bytes).digest("hex") !== digest)
    throw new Error(`capture mismatch: ${name}`);
  const value = JSON.parse(bytes);
  if (name.includes("firefox")) {
    const cask = value.casks?.find((x) => x.token === "firefox");
    if (cask === undefined || cask.depends_on?.macos === undefined)
      throw new Error("firefox hard-refusal evidence missing");
    const derived = [
      {
        kind: "cask",
        identity: `homebrew/cask/${cask.token}`,
        displayName: cask.name[0],
        description: cask.desc,
        homepage: cask.homepage,
        availableVersion: cask.version,
        availability: {
          platform: "linux",
          architecture: "x86_64",
          status: "hard-refused",
          bottleTag: null,
        },
      },
    ];
    if (JSON.stringify(derived) !== JSON.stringify(vectorByFile.get(name)))
      throw new Error(`capture-derived vector mismatch: ${name}`);
    continue;
  }
  if (value.formulae?.map((x) => x.name).join(",") !== "wget,mas")
    throw new Error(`formula capture mismatch: ${name}`);
  for (const formula of value.formulae) {
    const files = formula.bottle?.stable?.files ?? {};
    const tags = Object.keys(files);
    const expectedTag = name.startsWith("linux") ? "x86_64_linux" : "arm64_tahoe";
    const expectedStatus = formula.versions?.bottle === true ? "bottle" : "no-bottle";
    if (expectedStatus === "bottle" && tags.length !== 1)
      throw new Error(`missing bottle tag: ${formula.name}`);
    if (expectedStatus === "bottle" && tags[0] !== expectedTag)
      throw new Error(`wrong bottle tag: ${formula.name}`);
    if (expectedStatus === "no-bottle" && tags.length !== 0)
      throw new Error(`unexpected bottle tag: ${formula.name}`);
  }
  const platform = name.startsWith("linux") ? "linux" : "macos";
  const architecture = name.startsWith("linux") ? "x86_64" : "arm64";
  const derived = value.formulae
    .map((formula) => {
      const bottleTag = Object.keys(formula.bottle?.stable?.files ?? {})[0] ?? null;
      return {
        kind: "formula",
        identity: `homebrew/core/${formula.name}`,
        displayName: formula.name,
        description: formula.desc,
        homepage: formula.homepage,
        availableVersion: formula.versions.stable,
        availability: {
          platform,
          architecture,
          status: formula.versions.bottle ? "bottle" : "no-bottle",
          bottleTag,
        },
      };
    })
    .sort((left, right) => left.identity.localeCompare(right.identity));
  if (JSON.stringify(derived) !== JSON.stringify(vectorByFile.get(name)))
    throw new Error(`capture-derived vector mismatch: ${name}`);
}
console.log("catalogue availability captures verified");
