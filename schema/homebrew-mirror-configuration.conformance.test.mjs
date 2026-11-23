import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("homebrew-mirror-configuration-limits.v1.json");
const tapLimits = read("tap-operation-limits.v1.json");
const schema = read("homebrew-mirror-configuration.v1.schema.json");
const valid = read("../vectors/valid/homebrew-mirror-configuration-v1.json");
const invalid = read("../vectors/invalid/homebrew-mirror-configuration-v1.json");

function recipeValue(recipe) {
  return {
    ...valid,
    [recipe.field]: `${recipe.path}${recipe.repeat.repeat(recipe.count)}`,
  };
}

test("homebrew mirror configuration v1 is closed and uses the established bounds", () => {
  const validate = new Ajv2020({ strict: true }).compile(schema);
  const validVariants = [
    valid,
    {
      ...valid,
      apiBaseURL: "https://mirror.example.test/homebrew/api",
      artifactBaseURL: "https://mirror.example.test/homebrew/v2",
    },
    {
      ...valid,
      apiBaseURL: "https://mirror.internal.example:8443/api",
      artifactBaseURL: "https://[2001:db8::1]:9443/homebrew/v2",
    },
  ];
  for (const value of validVariants)
    assert.equal(validate(value), true, JSON.stringify(validate.errors));
  assert.equal(invalid.cases.length, 56);
  assert.equal(invalid.cases.filter((item) => item.classification === "strictDecoder").length, 2);
  for (const item of invalid.cases) {
    if (item.classification === "strictDecoder") continue;
    const value = item.value ?? recipeValue(item.recipe);
    assert.equal(validate(value), false, item.name);
  }
  assert.equal(limits.ingressBytes, tapLimits.outerIngressBytes);
  assert.equal(limits.nestingDepth, tapLimits.nestingDepth);
  assert.equal(limits.aggregateJsonNodes, tapLimits.aggregateJsonNodes);
  assert.equal(limits.apiBaseURLUTF8Bytes, tapLimits.gitRemoteURLUTF8Bytes);
  assert.equal(limits.artifactBaseURLUTF8Bytes, tapLimits.gitRemoteURLUTF8Bytes);
  assert.equal(schema.properties.apiBaseURL.maxLength, limits.apiBaseURLUTF8Bytes);
  assert.equal(schema.properties.artifactBaseURL.maxLength, limits.artifactBaseURLUTF8Bytes);
  assert.deepEqual(schema.required, [
    "schemaId",
    "protocolVersion",
    "apiBaseURL",
    "artifactBaseURL",
    "packageKind",
    "artifactDomainNoFallback",
    "publicAPIFallback",
    "publicEgress",
    "sourceBuildFallback",
  ]);
});
