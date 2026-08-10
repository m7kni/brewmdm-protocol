import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const { renderHomebrewDependencyPlanBindings } = await import(
  new URL("../scripts/generate-homebrew-dependency-plan.mts", import.meta.url).href
);

type JsonObject = Record<string, unknown>;

function readSource(name: string): JsonObject {
  return JSON.parse(
    readFileSync(new URL(`../../schema/${name}`, import.meta.url), "utf8"),
  ) as JsonObject;
}

function sources(): [JsonObject, JsonObject] {
  return [
    readSource("homebrew-dependency-plan.v1.json"),
    readSource("homebrew-dependency-plan.v2.json"),
  ];
}

describe("Homebrew dependency-plan generator source contract", () => {
  it("renders byte-identical bindings from the authoritative sources", () => {
    const rendered = renderHomebrewDependencyPlanBindings(...sources());

    expect(rendered.typescript).toBe(
      readFileSync(
        new URL("../src/homebrew-dependency-plan-generated.ts", import.meta.url),
        "utf8",
      ),
    );
    expect(rendered.swift).toBe(
      readFileSync(
        new URL(
          "../../swift/Sources/BrewMDMProtocol/Generated/HomebrewDependencyPlanV1.swift",
          import.meta.url,
        ),
        "utf8",
      ),
    );
    expect(execFileSync("gofmt", [], { input: rendered.go }).toString("utf8")).toBe(
      readFileSync(
        new URL("../../go/protocol/homebrew_dependency_plan_generated.go", import.meta.url),
        "utf8",
      ),
    );
  });

  it("rejects added, removed, reordered, duplicated, and non-string vocabularies", () => {
    const mutations: Array<(source: JsonObject, sourceV2: JsonObject) => void> = [
      (source) => {
        source.operations = ["install", "upgrade", "uninstall", "changed"];
      },
      (source) => {
        source.operations = ["install", "upgrade"];
      },
      (source) => {
        source.operations = ["upgrade", "install", "uninstall"];
      },
      (source) => {
        source.operations = ["install", "upgrade", "uninstall", "uninstall"];
      },
      (source) => {
        source.operations = ["install", "upgrade", 1];
      },
      (_source, sourceV2) => {
        sourceV2.packageKinds = ["formula", "cask", "changed"];
      },
      (_source, sourceV2) => {
        sourceV2.packageKinds = ["formula"];
      },
      (_source, sourceV2) => {
        sourceV2.packageKinds = ["cask", "formula"];
      },
      (_source, sourceV2) => {
        sourceV2.packageKinds = ["formula", "cask", "cask"];
      },
      (_source, sourceV2) => {
        sourceV2.packageKinds = ["formula", 1];
      },
    ];

    for (const mutate of mutations) {
      const [source, sourceV2] = sources();
      mutate(source, sourceV2);
      expect(() => renderHomebrewDependencyPlanBindings(source, sourceV2)).toThrow(
        "Unsupported Homebrew dependency-plan source",
      );
    }
  });

  it("rejects metadata drift", () => {
    const mutations: Array<(source: JsonObject, sourceV2: JsonObject) => void> = [
      (source, sourceV2) => {
        source.domain = "changed";
        sourceV2.domain = "changed";
      },
      (source) => {
        source.formatVersion = 2;
      },
      (_source, sourceV2) => {
        sourceV2.formatVersion = 2;
      },
      (source) => {
        source.protocolVersion = 2;
      },
      (_source, sourceV2) => {
        sourceV2.protocolVersion = 1;
      },
    ];

    for (const mutate of mutations) {
      const [source, sourceV2] = sources();
      mutate(source, sourceV2);
      expect(() => renderHomebrewDependencyPlanBindings(source, sourceV2)).toThrow(
        "Unsupported Homebrew dependency-plan source",
      );
    }
  });

  it("allows unrelated source keys", () => {
    const [source, sourceV2] = sources();
    source.unrelated = true;
    sourceV2.unrelated = true;

    expect(() => renderHomebrewDependencyPlanBindings(source, sourceV2)).not.toThrow();
  });
});
