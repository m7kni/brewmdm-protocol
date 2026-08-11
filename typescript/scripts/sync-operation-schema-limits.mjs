import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const limitsPath = resolve(repositoryRoot, "schema/command-limits.v1.json");
const schemaPath = resolve(repositoryRoot, "schema/operation.v1.schema.json");
const limits = JSON.parse(readFileSync(limitsPath, "utf8"));
const source = readFileSync(schemaPath, "utf8");

if (!Number.isSafeInteger(limits.exitStatusMaximum) || limits.exitStatusMaximum < 0) {
  throw new Error("unsupported command exit-status maximum");
}

const recordStart = source.indexOf('    "commandResult": {');
const receiptStart = source.indexOf('    "commandResultReceipt": {', recordStart);
const propertyStart = source.indexOf('        "exitStatus": {', recordStart);
if (recordStart < 0 || receiptStart < 0 || propertyStart < 0 || propertyStart >= receiptStart) {
  throw new Error("command-result exit-status schema path is missing");
}

const prefix = source.slice(0, propertyStart);
const property = source.slice(propertyStart, receiptStart);
const suffix = source.slice(receiptStart);
const matches = [...property.matchAll(/"maximum": ([0-9]+)/g)];
if (matches.length !== 1 || matches[0]?.index === undefined) {
  throw new Error("command-result exit-status schema maximum is ambiguous");
}
const match = matches[0];
const valueStart = match.index + '"maximum": '.length;
const valueEnd = valueStart + match[1].length;
const synchronized =
  prefix +
  property.slice(0, valueStart) +
  String(limits.exitStatusMaximum) +
  property.slice(valueEnd) +
  suffix;

if (process.argv.includes("--check")) {
  if (synchronized !== source) {
    throw new Error("operation schema exit-status maximum is stale; run pnpm generate");
  }
} else if (synchronized !== source) {
  writeFileSync(schemaPath, synchronized);
}
