import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const {
  renderPolicyGoSource,
  renderPolicyLimitBindings,
  renderPolicyModels,
  renderPolicySchemaBindings,
  renderBrowserAuthLimitBindings,
  renderCatalogueBindings,
  renderDeviceAdmissionLimitBindings,
  renderDeviceAuthenticationV2Bindings,
  renderDeviceLifecycleV1Bindings,
  renderDeviceEnrollmentRecordBindings,
  renderDestructiveOSFactLimitBindings,
  renderRuntimeSurfaceStatusBindings,
  renderRuntimeSurfaceStatusSchema,
  renderWave4AuthLimitBindings,
} = await import(new URL("../scripts/generate.mts", import.meta.url).href);
const { renderEndpointUpdateBindings } = await import(
  new URL("../scripts/generate-endpoint-update.mts", import.meta.url).href
);
const { renderEnrollmentResponseSigningRootsBindings } = await import(
  new URL("../scripts/generate-enrollment-response-signing-roots.mts", import.meta.url).href
);
const { renderOperationBindings } = await import(
  new URL("../scripts/generate-operation.mts", import.meta.url).href
);
const { renderHomebrewMirrorAssignmentBindings } = await import(
  new URL("../scripts/generate-homebrew-mirror-assignment.mts", import.meta.url).href
);

describe("deterministic TypeScript generation", () => {
  it("refuses a malformed destructive OS-fact limits record before generating bindings", () => {
    const source = {
      formatVersion: 1,
      osFactMaximumAgeSeconds: 12,
      osFactRefreshWaitSeconds: 3,
    };
    const { osFactRefreshWaitSeconds: _, ...missing } = source;
    for (const invalid of [
      missing,
      { ...source, unexpected: 1 },
      { ...source, formatVersion: 2 },
      { ...source, osFactMaximumAgeSeconds: 0 },
      { ...source, osFactMaximumAgeSeconds: "12" },
      { ...source, osFactRefreshWaitSeconds: 1.5 },
      { ...source, osFactRefreshWaitSeconds: Number.MAX_SAFE_INTEGER + 1 },
    ]) {
      expect(() => renderDestructiveOSFactLimitBindings(invalid)).toThrow(
        "unsupported destructive OS-fact limits",
      );
    }
  });

  it("binds runtime-surface status limits, schema shape, and closed states", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const limits = readSchema("runtime-surface-status-limits.v1.json");
    const schema = readSchema("runtime-surface-status.v1.schema.json");
    const baseline = renderRuntimeSurfaceStatusBindings(limits, schema);
    expect(JSON.parse(renderRuntimeSurfaceStatusSchema(limits))).toEqual(schema);
    expect(renderRuntimeSurfaceStatusSchema(limits)).toBe(
      readFileSync(
        new URL("../../schema/runtime-surface-status.v1.schema.json", import.meta.url),
        "utf8",
      ),
    );
    expect(baseline.typescript).toContain("maximumDocumentBytes: 512");
    expect(baseline.swift).toContain("maximumUnixMilliseconds: UInt64 = 253_402_300_799_000");
    expect(baseline.go).toContain("RuntimeSurfaceStatusMaximumFutureSkewMillisecondsV1");
    for (const [name, value] of Object.entries(limits)) {
      if (typeof value !== "number") throw new Error(`limit ${name} is not numeric`);
      const changed = structuredClone(limits) as Record<string, number>;
      changed[name] = value + 1;
      expect(() => renderRuntimeSurfaceStatusBindings(changed, schema)).toThrow();
    }
    expect(() =>
      renderRuntimeSurfaceStatusBindings({ ...limits, maximumDocumentBytes: 1.5 }, schema),
    ).toThrow();
    expect(() =>
      renderRuntimeSurfaceStatusBindings({ ...limits, maximumDocumentBytes: -1 }, schema),
    ).toThrow();
    const changedSchema = structuredClone(schema) as {
      properties: { state: { enum: string[] } };
    };
    changedSchema.properties.state.enum = ["changed"];
    expect(() => renderRuntimeSurfaceStatusBindings(limits, changedSchema)).toThrow();
  });

  it("asserts every homebrew mirror assignment limit and closed schema member", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const limits = readSchema("homebrew-mirror-assignment-limits.v1.json");
    const assignment = readSchema("homebrew-mirror-assignment.v1.schema.json");
    const receipt = readSchema("homebrew-mirror-assignment-receipt.v1.schema.json");
    const report = readSchema("homebrew-mirror-effective-report.v1.schema.json");
    const baseline = renderHomebrewMirrorAssignmentBindings(limits, assignment, receipt, report);
    expect(baseline.typescript).toContain('"assignmentAggregateJsonNodes": 8202');
    expect(baseline.swift).toContain("reportIngressBytes: UInt64 = 4_096");
    expect(baseline.go).toContain("HomebrewMirrorAssignmentV1MaximumSafeInteger");
    for (const key of Object.keys(limits)) {
      const changed = structuredClone(limits) as Record<string, number>;
      changed[key] = (changed[key] ?? Number.NaN) + 1;
      expect(() =>
        renderHomebrewMirrorAssignmentBindings(changed, assignment, receipt, report),
      ).toThrow();
    }
    const changedReport = structuredClone(report) as {
      properties: { effectiveState: { enum: string[] } };
    };
    changedReport.properties.effectiveState.enum = ["selected"];
    expect(() =>
      renderHomebrewMirrorAssignmentBindings(limits, assignment, receipt, changedReport),
    ).toThrow("unsupported homebrew mirror effective report members");
  });

  it("binds the catalogue package-identity limit into all generated validators", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const catalogueLimits = readSchema("catalogue-limits.v1.json");
    const catalogueEntry = readSchema("catalogue-entry.v1.schema.json");
    const catalogueRequest = readSchema("catalogue-request.v1.schema.json");
    const commandLimits = readSchema("command-limits.v1.json");
    const baseline = renderCatalogueBindings(
      catalogueLimits,
      catalogueEntry,
      catalogueRequest,
      commandLimits,
    );
    const changed = structuredClone(commandLimits);
    changed.packageIdentityUtf8Bytes = 230;
    const rendered = renderCatalogueBindings(
      catalogueLimits,
      catalogueEntry,
      catalogueRequest,
      changed,
    );
    const withoutFingerprint = (source: string) =>
      source.replace(/^\/\/ schema-fingerprint: [0-9a-f]+\n/m, "");

    expect(withoutFingerprint(rendered.typescript)).not.toBe(
      withoutFingerprint(baseline.typescript),
    );
    expect(withoutFingerprint(rendered.swift)).not.toBe(withoutFingerprint(baseline.swift));
    expect(withoutFingerprint(rendered.go)).not.toBe(withoutFingerprint(baseline.go));
    expect(rendered.typescript).toContain("catalogueTextV1(entry.identity, 230)");
    expect(rendered.typescript).toContain("catalogueTextV1(request.identity, 230)");
    expect(rendered.swift).toContain("value.utf8.count <= 230");
    expect(rendered.go).toContain("catalogueTextV1(value, 230, false)");
  });

  it("binds the output-summary schema identity and fingerprint into operation output", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const command = readSchema("command-limits.v1.json");
    const output = readSchema("operation-output-limits.v1.json");
    const transport = readSchema("operation-transport-limits.v1.json");
    const operation = readSchema("operation.v1.schema.json");
    const summary = readSchema("operation-output-summary.v1.schema.json");
    const baseline = renderOperationBindings(command, output, transport, operation, summary);
    expect(baseline.typescript).toContain(
      '"operation-output-summary": "urn:brewmdm:protocol:operation-output-summary:v1"',
    );
    const changed = structuredClone(summary);
    changed.title = "changed summary";
    const rendered = renderOperationBindings(command, output, transport, operation, changed);
    expect(rendered.typescript).not.toBe(baseline.typescript);
    expect(rendered.swift).not.toBe(baseline.swift);
    const changedCategories = structuredClone(summary) as {
      $defs: { categories: { items: { enum: string[] } } };
    };
    changedCategories.$defs.categories.items.enum = ["changed-category"];
    expect(
      renderOperationBindings(command, output, transport, operation, changedCategories).typescript,
    ).not.toBe(baseline.typescript);
  });

  it("mechanically binds the command-result exit-status schema maximum to command limits", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const command = readSchema("command-limits.v1.json");
    const output = readSchema("operation-output-limits.v1.json");
    const transport = readSchema("operation-transport-limits.v1.json");
    const operation = readSchema("operation.v1.schema.json");
    const summary = readSchema("operation-output-summary.v1.schema.json");
    const changedCommand = structuredClone(command);
    changedCommand.exitStatusMaximum = 254;

    expect(() =>
      renderOperationBindings(changedCommand, output, transport, operation, summary),
    ).toThrow("operation schema limit drift");

    const changedOperation = structuredClone(operation) as {
      $defs: { commandResult: { properties: { exitStatus: { allOf: unknown[] } } } };
    };
    (
      changedOperation.$defs.commandResult.properties.exitStatus.allOf[1] as Record<string, unknown>
    ).maximum = 254;
    const rendered = renderOperationBindings(
      changedCommand,
      output,
      transport,
      changedOperation,
      summary,
    );
    expect(rendered.typescript).toContain("exitStatusMaximum: 254");
    expect(rendered.swift).toContain("exitStatusMaximum: UInt64 = 254");
    expect(rendered.go).toContain("OperationCommandExitStatusMaximum");
  });

  it("binds every operation transport limit into all generated bindings", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const command = readSchema("command-limits.v1.json");
    const output = readSchema("operation-output-limits.v1.json");
    const transport = readSchema("operation-transport-limits.v1.json") as Record<string, number>;
    const operation = readSchema("operation.v1.schema.json");
    const summary = readSchema("operation-output-summary.v1.schema.json");
    const baseline = renderOperationBindings(command, output, transport, operation, summary);
    const withoutFingerprint = (source: string) =>
      source.replace(/^\/\/ source-fingerprint: [0-9a-f]+\n/m, "");

    for (const [name, value] of Object.entries(transport)) {
      const changed = structuredClone(transport);
      const changedValue = value + 1;
      changed[name] = changedValue;
      const rendered = renderOperationBindings(command, output, changed, operation, summary);
      const goName = `${name[0]?.toUpperCase()}${name.slice(1)}`;

      expect(withoutFingerprint(rendered.typescript)).not.toBe(
        withoutFingerprint(baseline.typescript),
      );
      expect(withoutFingerprint(rendered.swift)).not.toBe(withoutFingerprint(baseline.swift));
      expect(withoutFingerprint(rendered.go)).not.toBe(withoutFingerprint(baseline.go));
      expect(rendered.typescript).toContain(`${name}: ${changedValue},`);
      expect(rendered.swift).toContain(`public static let ${name}: UInt64 = ${changedValue}`);
      expect(rendered.go).toContain(`OperationTransport${goName} uint64 = ${changedValue}`);
    }
  });

  it("keeps generated Go output-summary vocabularies package-private", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const rendered = renderOperationBindings(
      readSchema("command-limits.v1.json"),
      readSchema("operation-output-limits.v1.json"),
      readSchema("operation-transport-limits.v1.json"),
      readSchema("operation.v1.schema.json"),
      readSchema("operation-output-summary.v1.schema.json"),
    );

    expect(rendered.go).toContain("var operationOutputSummaryCategoriesV1 = []string{");
    expect(rendered.go).toContain("var operationOutputSummaryTerminationsV1 = []string{");
    expect(rendered.go).not.toContain("var OperationOutputSummaryCategoriesV1");
    expect(rendered.go).not.toContain("var OperationOutputSummaryTerminationsV1");
  });

  it("renders the closed device enrollment record custody binding from its schema", () => {
    const schema = JSON.parse(
      readFileSync(
        new URL("../../schema/device-enrollment-record.v1.schema.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const baseline = renderDeviceEnrollmentRecordBindings(schema);
    expect(baseline.typescript).toContain(
      'deviceIdentityCustodyV1 = "system-keychain-root-helper/v1"',
    );
    expect(baseline.swift).toContain('deviceIdentityCustody = "system-keychain-root-helper/v1"');
    expect(baseline.go).toContain('DeviceIdentityCustody = "system-keychain-root-helper/v1"');

    const changed = structuredClone(schema) as {
      properties: Record<string, Record<string, unknown>>;
    };
    const changedCustody = changed.properties.deviceIdentityCustody;
    if (changedCustody === undefined) throw new Error("device identity custody is missing");
    changedCustody.const = "changed/v1";
    const rendered = renderDeviceEnrollmentRecordBindings(changed);
    expect(rendered.typescript).not.toBe(baseline.typescript);
    expect(rendered.swift).not.toBe(baseline.swift);
    expect(rendered.go).not.toBe(baseline.go);
  });

  it("binds the dedicated enrollment response signing roots and refuses every unsafe pin set", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const limits = readSchema("device-authentication-limits.v2.json");
    const updateRoots = readSchema("endpoint-update-trust-roots.v1.json");
    const shipped = readSchema("enrollment-response-signing-roots.v1.json");

    // Four genuine uncompressed SEC1 P-256 points. Nothing holds their private
    // halves and nothing verifies against them; they exist only to drive the
    // generator's acceptance and refusal rules.
    const pointA =
      "BHXdWVIk8_3siC-jkLWXPgkJtMgpAeBwzkeDF5B3D4SrnErU1MwLijIOnJuwDueosEBxkIMt-KVxcIZzaJ-U4lc";
    const pointB =
      "BPEL0kBOvK7oFMua3KfnIeOSCfuIvFkmIEqWU8IMCilMvuRblCH8Am7KY_OVnQipfzl_ptNuuoTPorIgTB_d5DU";
    const pointC =
      "BNJhE6jOVCwqAUjy50KIzx2MoJEJZd3npq5XiVPEYyKvUY0o1cXZxdTxmvCQHd5BT4ch_ZNGQlRtpdwPdgqYtMk";
    const pointD =
      "BKblfJaJAZthy2I_uUoVUiC8g4CzWhVsbrN8j80okUwNBW2WaARVe38teAOH3YjSJVm-sT2268jQ2LGIUUGca7w";

    type Root = { epoch: number; eligibility: string; publicKey: string };
    const document = (active: Root[], overlap: Root[]) => ({
      formatVersion: 1,
      official: { enrollmentResponse: { active, overlap } },
    });
    const render = (candidate: unknown) =>
      renderEnrollmentResponseSigningRootsBindings(candidate, limits, updateRoots);

    // The shipped artifact carries no pin at all. Signer provisioning is not
    // claimed by the accepted design, so an empty set is the honest state and
    // the generator must accept it rather than force a dead key to be minted.
    const empty = render(shipped);
    expect(shipped).toEqual(document([], []));
    expect(empty.swift).toContain(
      "public static let activeRoots: [EnrollmentResponseSigningRootV1] = []",
    );
    expect(empty.go).toContain("package enrollmentresponsetrust");
    expect(empty.typescript).toContain("enrollmentResponseSigningProductionRootsV1");

    // The variant lists are emitted strictly decreasing, whatever order the
    // document lists them in, because that array is signed by the device and an
    // order mistake is therefore an authenticated downgrade.
    const populated = render(
      document(
        [
          { epoch: 7, eligibility: "production", publicKey: pointA },
          { epoch: 4, eligibility: "test-only", publicKey: pointB },
        ],
        [
          { epoch: 2, eligibility: "production", publicKey: pointC },
          { epoch: 5, eligibility: "production", publicKey: pointD },
        ],
      ),
    );
    expect(populated.swift).toContain(
      `public static let productionRoots: [EnrollmentResponseSigningRootV1] = [EnrollmentResponseSigningRootV1(epoch: 7, eligibility: "production", publicKey: "${pointA}"), EnrollmentResponseSigningRootV1(epoch: 5, eligibility: "production", publicKey: "${pointD}"), EnrollmentResponseSigningRootV1(epoch: 2, eligibility: "production", publicKey: "${pointC}")]`,
    );
    expect(populated.swift).toContain(
      `public static let testOnlyRoots: [EnrollmentResponseSigningRootV1] = [EnrollmentResponseSigningRootV1(epoch: 4, eligibility: "test-only", publicKey: "${pointB}")]`,
    );
    // A retained predecessor stays a predecessor: it is never promoted into the
    // active list by being emitted in the declaration order.
    expect(populated.swift).toContain(
      `public static let activeRoots: [EnrollmentResponseSigningRootV1] = [EnrollmentResponseSigningRootV1(epoch: 7, eligibility: "production", publicKey: "${pointA}"), EnrollmentResponseSigningRootV1(epoch: 4, eligibility: "test-only", publicKey: "${pointB}")]`,
    );
    // No constant names "the" active root or epoch.
    expect(populated.swift).not.toContain("activeEpoch");
    expect(populated.go).not.toContain("ActiveEpochV1");

    // Closed document, closed role, closed record. A lifecycle member is the
    // shape that would let something outside the package retire or replace a
    // pin, so an unknown member is refused rather than ignored.
    expect(() => render({ ...document([], []), forks: [] })).toThrow(
      "unsupported enrollment response signing document keys",
    );
    expect(() => render({ ...document([], []), formatVersion: 2 })).toThrow(
      "unsupported enrollment response signing roots format version",
    );
    expect(() =>
      render({
        formatVersion: 1,
        official: { enrollmentResponse: { active: [], overlap: [] }, policy: {} },
      }),
    ).toThrow("unsupported enrollment response signing official keys");
    expect(() =>
      render({
        formatVersion: 1,
        official: { enrollmentResponse: { active: [], overlap: [], retired: [] } },
      }),
    ).toThrow("unsupported enrollment response signing role keys");
    expect(() =>
      render(
        document(
          [{ epoch: 1, eligibility: "production", publicKey: pointA, retiredAt: 0 } as Root],
          [],
        ),
      ),
    ).toThrow("unsupported enrollment response signing root keys");

    // Epoch is an integer in the pre-authorised enrollment family's own range.
    for (const epoch of [0, -1, 1.5, (limits.maximumSafeInteger as number) + 1]) {
      expect(() =>
        render(document([{ epoch, eligibility: "production", publicKey: pointA }], [])),
      ).toThrow("unsupported enrollment response signing root epoch");
    }
    expect(() =>
      render(document([{ epoch: 1, eligibility: "staging", publicKey: pointA }], [])),
    ).toThrow("unsupported enrollment response signing root eligibility");

    // The point must be a canonical unpadded base64url uncompressed SEC1 point
    // of exactly the limits file's `publicKeyBytes`.
    const decoded = Buffer.from(pointA, "base64url");
    const compressed = Buffer.concat([Buffer.from([3]), decoded.subarray(1)]).toString("base64url");
    const truncated = decoded.subarray(0, 64).toString("base64url");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const nonCanonical =
      pointA.slice(0, -1) + (alphabet[alphabet.indexOf(pointA.slice(-1)) + 1] as string);
    expect(Buffer.from(nonCanonical, "base64url").equals(decoded)).toBe(true);
    const offCurveBytes = Buffer.from(decoded);
    offCurveBytes[64] = (offCurveBytes[64] ?? 0) ^ 0x01;
    const offCurve = offCurveBytes.toString("base64url");
    for (const publicKey of [compressed, truncated, nonCanonical, `${pointA}=`, offCurve]) {
      expect(() =>
        render(document([{ epoch: 1, eligibility: "production", publicKey }], [])),
      ).toThrow("unsupported enrollment response signing root public key");
    }

    // At most one active epoch per eligibility: two would make "the active epoch
    // for this variant" ambiguous and the default-epoch transition selects on it.
    expect(() =>
      render(
        document(
          [
            { epoch: 2, eligibility: "production", publicKey: pointA },
            { epoch: 3, eligibility: "production", publicKey: pointB },
          ],
          [],
        ),
      ),
    ).toThrow("duplicate active enrollment response signing root eligibility");

    // An epoch names exactly one key, and a key serves exactly one epoch.
    expect(() =>
      render(
        document(
          [{ epoch: 2, eligibility: "production", publicKey: pointA }],
          [{ epoch: 2, eligibility: "test-only", publicKey: pointB }],
        ),
      ),
    ).toThrow("duplicate enrollment response signing root epoch");
    expect(() =>
      render(
        document(
          [{ epoch: 2, eligibility: "production", publicKey: pointA }],
          [{ epoch: 1, eligibility: "test-only", publicKey: pointA }],
        ),
      ),
    ).toThrow("duplicate enrollment response signing root public key");

    // Monotonic: a retained predecessor never outranks the active pin of its own
    // eligibility, or the strictly decreasing array would offer the predecessor
    // first and build the downgrade into the package.
    expect(() =>
      render(
        document(
          [{ epoch: 3, eligibility: "production", publicKey: pointA }],
          [{ epoch: 4, eligibility: "production", publicKey: pointB }],
        ),
      ),
    ).toThrow("enrollment response signing overlap epoch must precede its active epoch");
    // An equal epoch is refused too, one rule earlier: the same integer cannot
    // name both the active pin and a predecessor.
    expect(() =>
      render(
        document(
          [{ epoch: 3, eligibility: "production", publicKey: pointA }],
          [{ epoch: 3, eligibility: "production", publicKey: pointB }],
        ),
      ),
    ).toThrow("duplicate enrollment response signing root epoch");
    // The rule is per eligibility: a higher test-only predecessor is not a
    // downgrade of the production lineage, because the two never mix.
    expect(() =>
      render(
        document(
          [{ epoch: 3, eligibility: "production", publicKey: pointA }],
          [{ epoch: 9, eligibility: "test-only", publicKey: pointB }],
        ),
      ),
    ).not.toThrow();

    // Dedicated set: a release-signing key must never be able to authenticate an
    // enrollment disposition.
    const borrowed = (
      (updateRoots.official as { projectRelease: { active: { publicKey: string }[] } })
        .projectRelease.active[0] as { publicKey: string }
    ).publicKey;
    expect(() =>
      render(document([{ epoch: 1, eligibility: "production", publicKey: borrowed }], [])),
    ).toThrow("enrollment response signing root public key must not be an update trust root");
  });

  it("changes endpoint update bindings for every limit and either schema", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const limits = readSchema("endpoint-update-limits.v1.json") as Record<string, number>;
    const manifest = readSchema("endpoint-update-manifest.v1.schema.json");
    const rollback = readSchema("rollback-directive.v1.schema.json");
    const roots = readSchema("endpoint-update-trust-roots.v1.json");
    const rolloutLimits = readSchema("endpoint-update-rollout-limits.v1.json");
    const rollout = readSchema("endpoint-update-rollout.v1.schema.json");
    const delivery = readSchema("endpoint-update-delivery.v1.schema.json");
    const baseline = renderEndpointUpdateBindings(
      limits,
      manifest,
      rollback,
      roots,
      rolloutLimits,
      rollout,
      delivery,
    );
    expect(baseline.typescript).toContain('"active"');
    expect(baseline.typescript).toContain('"overlap"');
    expect(baseline.swift).toContain("projectReleaseRoots");
    expect(baseline.swift).toContain("rollbackRoots");
    expect(baseline.go).toContain("ProjectReleaseTrustRootsV1");
    expect(baseline.go).toContain("RollbackTrustRootsV1");
    expect(baseline.typescript).not.toContain('"mode"');
    expect(baseline.swift).not.toContain(" mode ");
    expect(baseline.go).not.toContain("TrustRootsMode");
    // Both lineages are emitted, and neither is exposed as a bare "the active
    // root" - a constant that looks like one is how a build signs with the
    // wrong key once test and production coexist.
    expect(baseline.typescript).toContain('"eligibility": "production"');
    expect(baseline.go).toContain("ProjectReleaseTestTrustRootIDV1");
    expect(baseline.go).toContain("ProjectReleaseProductionTrustRootIDV1");
    expect(baseline.go).toContain("RollbackTestTrustRootIDV1");
    expect(baseline.go).toContain("RollbackProductionTrustRootIDV1");
    expect(baseline.swift).toContain("projectReleaseProductionID");
    expect(baseline.swift).toContain("rollbackProductionID");
    expect(baseline.go).not.toContain("ProjectReleaseTrustRootIDV1 ");
    expect(baseline.swift).not.toContain("projectReleaseID ");

    type RootsShape = {
      official: {
        projectRelease: { active: { eligibility: string; id: string; publicKey: string }[] };
      };
    };
    const render = (candidate: unknown) =>
      renderEndpointUpdateBindings(
        limits,
        manifest,
        rollback,
        candidate as typeof roots,
        rolloutLimits,
        rollout,
        delivery,
      );

    // At most one active root per eligibility. Two would make "the active root
    // for this variant" ambiguous, and the release workflow selects on exactly
    // that, so this is enforced rather than documented.
    const duplicateEligibility = structuredClone(roots) as RootsShape;
    const [firstActive] = duplicateEligibility.official.projectRelease.active;
    duplicateEligibility.official.projectRelease.active.push({
      ...(firstActive as { eligibility: string; id: string; publicKey: string }),
      id: "brewmdm-project-release-duplicate-eligibility-v1",
      publicKey:
        "BPNWL8CkGDPBQrQAQzSmDjXqp0mHhBOkxSCvHrGvNMEfk4Sr2Vov0mLQtQyDrEeQEQzMOOTGdWKC6kkPFcQzHNA",
    });
    expect(() => render(duplicateEligibility)).toThrow(
      "duplicate active endpoint update project release trust root eligibility",
    );

    // The pre-list shape must not silently pass. It carried exactly one root and
    // the workflow read it positionally.
    const objectActive = structuredClone(roots) as RootsShape;
    (objectActive.official.projectRelease as unknown as { active: unknown }).active =
      objectActive.official.projectRelease.active[0];
    expect(() => render(objectActive)).toThrow(
      "unsupported endpoint update project release trust roots",
    );

    const emptyActive = structuredClone(roots) as RootsShape;
    emptyActive.official.projectRelease.active = [];
    expect(() => render(emptyActive)).toThrow(
      "unsupported endpoint update project release trust roots",
    );
    expect(() =>
      renderEndpointUpdateBindings(
        limits,
        manifest,
        rollback,
        { ...roots, mode: "test-only" },
        rolloutLimits,
        rollout,
        delivery,
      ),
    ).toThrow("unsupported endpoint update trust roots");
    for (const [name, value] of Object.entries(limits)) {
      const changed = structuredClone(limits);
      changed[name] = name === "maximumSafeInteger" ? value - 1 : value + 1;
      const rendered = renderEndpointUpdateBindings(
        changed,
        manifest,
        rollback,
        roots,
        rolloutLimits,
        rollout,
        delivery,
      );
      expect(rendered.typescript).not.toBe(baseline.typescript);
      expect(rendered.swift).not.toBe(baseline.swift);
      expect(rendered.go).not.toBe(baseline.go);
    }
    const changedManifest = structuredClone(manifest);
    const manifestVersion = (changedManifest.$defs as Record<string, Record<string, unknown>>)
      .version;
    if (manifestVersion === undefined)
      throw new Error("endpoint update version definition missing");
    manifestVersion.pattern = "^changed$";
    const changedRollback = structuredClone(rollback);
    const rollbackUUID = (changedRollback.$defs as Record<string, Record<string, unknown>>).uuid;
    if (rollbackUUID === undefined) throw new Error("rollback directive UUID definition missing");
    rollbackUUID.pattern = "^changed$";
    for (const rendered of [
      renderEndpointUpdateBindings(
        limits,
        changedManifest,
        rollback,
        roots,
        rolloutLimits,
        rollout,
        delivery,
      ),
      renderEndpointUpdateBindings(
        limits,
        manifest,
        changedRollback,
        roots,
        rolloutLimits,
        rollout,
        delivery,
      ),
    ]) {
      expect(rendered.typescript).not.toBe(baseline.typescript);
      expect(rendered.swift).not.toBe(baseline.swift);
      expect(rendered.go).not.toBe(baseline.go);
    }
    const changedRoots = structuredClone(roots) as {
      official: {
        projectRelease: { overlap: { id: string; publicKey: string }[] };
      };
    };
    const changedOverlapRoot = changedRoots.official.projectRelease.overlap[0];
    expect(changedOverlapRoot).toBeDefined();
    if (changedOverlapRoot === undefined) {
      throw new Error("expected a project release overlap root");
    }
    changedOverlapRoot.id = "changed-overlap-root";
    const renderedRoots = renderEndpointUpdateBindings(
      limits,
      manifest,
      rollback,
      changedRoots,
      rolloutLimits,
      rollout,
      delivery,
    );
    expect(renderedRoots.typescript).not.toBe(baseline.typescript);
    expect(renderedRoots.swift).not.toBe(baseline.swift);
    expect(renderedRoots.go).not.toBe(baseline.go);
    for (const [name, value] of Object.entries(rolloutLimits)) {
      if (typeof value !== "number") throw new Error(`rollout limit ${name} is not numeric`);
      const changed = structuredClone(rolloutLimits);
      changed[name] = value + 1;
      const rendered = renderEndpointUpdateBindings(
        limits,
        manifest,
        rollback,
        roots,
        changed,
        rollout,
        delivery,
      );
      expect(rendered.typescript).not.toBe(baseline.typescript);
      expect(rendered.swift).not.toBe(baseline.swift);
      expect(rendered.go).not.toBe(baseline.go);
    }
    const changedRollout = structuredClone(rollout);
    const state = (changedRollout.$defs as Record<string, Record<string, unknown>>).state;
    const vocabulary = state?.enum;
    if (!Array.isArray(vocabulary) || vocabulary[0] === undefined)
      throw new Error("rollout state vocabulary missing");
    vocabulary[0] = "changed";
    expect(() =>
      renderEndpointUpdateBindings(
        limits,
        manifest,
        rollback,
        roots,
        rolloutLimits,
        changedRollout,
        delivery,
      ),
    ).toThrow("ring or state vocabulary");
  });

  it("changes every browser-auth and device-authentication v2 generated binding for every source limit", () => {
    for (const [file, render] of [
      ["browser-auth-limits.v1.json", renderBrowserAuthLimitBindings],
      ["device-authentication-limits.v2.json", renderDeviceAuthenticationV2Bindings],
    ] as const) {
      const limits = JSON.parse(
        readFileSync(new URL(`../../schema/${file}`, import.meta.url), "utf8"),
      ) as Record<string, number>;
      const authSchema = JSON.parse(
        readFileSync(
          new URL("../../schema/device-authentication.v2.schema.json", import.meta.url),
          "utf8",
        ),
      ) as Record<string, unknown>;
      const enrollmentSchema = JSON.parse(
        readFileSync(
          new URL("../../schema/device-enrollment.v2.schema.json", import.meta.url),
          "utf8",
        ),
      ) as Record<string, unknown>;
      const baseline =
        file === "device-authentication-limits.v2.json"
          ? render(limits, authSchema, enrollmentSchema)
          : render(limits);
      for (const [name, value] of Object.entries(limits)) {
        const changed = structuredClone(limits);
        changed[name] = value + 1;
        const rendered =
          file === "device-authentication-limits.v2.json"
            ? render(changed, authSchema, enrollmentSchema)
            : render(changed);
        expect(rendered.typescript).not.toBe(baseline.typescript);
        expect(rendered.swift).not.toBe(baseline.swift);
        expect(rendered.go).not.toBe(baseline.go);
      }
    }
  });

  it("changes the server device-admission binding for every source limit", () => {
    const limits = JSON.parse(
      readFileSync(
        new URL("../../schema/device-admission-limits.v1.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, number>;
    const baseline = renderDeviceAdmissionLimitBindings(limits);
    for (const [name, value] of Object.entries(limits)) {
      const changed = structuredClone(limits);
      changed[name] = value + 1;
      expect(renderDeviceAdmissionLimitBindings(changed).go).not.toBe(baseline.go);
    }
  });

  it("changes all Wave 4 auth bindings for every source limit", () => {
    for (const [file, names] of [
      [
        "email-magic-link-limits.v1.json",
        {
          typescript: "emailMagicLinkLimitsV1",
          swift: "EmailMagicLinkLimitsV1",
          go: "EmailMagicLinkV1",
        },
      ],
      [
        "email-magic-link-v2-limits.v1.json",
        {
          typescript: "emailMagicLinkV2LimitsV1",
          swift: "EmailMagicLinkV2LimitsV1",
          go: "EmailMagicLinkV2V1",
        },
      ],
      [
        "invitation-limits.v1.json",
        { typescript: "invitationLimitsV1", swift: "InvitationLimitsV1", go: "InvitationV1" },
      ],
      ["oidc-limits.v1.json", { typescript: "oidcLimitsV1", swift: "OIDCLimitsV1", go: "OIDCV1" }],
      [
        "report-limits.v1.json",
        {
          typescript: "reportLimitsV1",
          swift: "ReportLimitsV1",
          go: "ReportV1",
          goPackage: "report",
        },
      ],
      [
        "retention-maintenance-limits.v1.json",
        {
          typescript: "retentionMaintenanceLimitsV1",
          swift: "RetentionMaintenanceLimitsV1",
          go: "RetentionMaintenanceV1",
          goPackage: "maintenance",
        },
      ],
      [
        "homebrew-containment-runtime-limits.v1.json",
        {
          typescript: "homebrewContainmentRuntimeLimitsV1",
          swift: "HomebrewContainmentRuntimeLimitsV1",
          go: "HomebrewContainmentRuntimeV1",
          goPackage: "protocol",
        },
      ],
      [
        "companion-app-runtime-limits.v1.json",
        {
          typescript: "companionAppRuntimeLimitsV1",
          swift: "CompanionAppRuntimeLimitsV1",
          go: "CompanionAppRuntimeV1",
          goPackage: "protocol",
        },
      ],
      [
        "device-enrollment-runtime-limits.v1.json",
        {
          typescript: "deviceEnrollmentRuntimeLimitsV1",
          swift: "DeviceEnrollmentRuntimeLimitsV1",
          go: "DeviceEnrollmentRuntimeV1",
          goPackage: "protocol",
        },
      ],
      [
        "outbox-runtime-limits.v1.json",
        {
          typescript: "outboxRuntimeLimitsV1",
          swift: "OutboxRuntimeLimitsV1",
          go: "OutboxRuntimeV1",
          goPackage: "protocol",
        },
      ],
      [
        "daemon-runtime-limits.v1.json",
        {
          typescript: "daemonRuntimeLimitsV1",
          swift: "DaemonRuntimeLimitsV1",
          go: "DaemonRuntimeV1",
          goPackage: "protocol",
        },
      ],
      [
        "endpoint-update-apply-limits.v1.json",
        {
          typescript: "endpointUpdateApplyLimitsV1",
          swift: "EndpointUpdateApplyLimitsV1",
          go: "EndpointUpdateApplyLimitsV1",
          goPackage: "protocol",
        },
      ],
    ] as const) {
      const limits = JSON.parse(
        readFileSync(new URL(`../../schema/${file}`, import.meta.url), "utf8"),
      ) as Record<string, number | number[]>;
      const baseline = renderWave4AuthLimitBindings(limits, names);
      for (const [name, value] of Object.entries(limits)) {
        const changed = structuredClone(limits);
        if (Array.isArray(value))
          changed[name] = value.map((entry, index) => entry + (index === 0 ? 1 : 0));
        else changed[name] = value + 1;
        const rendered = renderWave4AuthLimitBindings(changed, names);
        expect(rendered.typescript).not.toBe(baseline.typescript);
        expect(rendered.swift).not.toBe(baseline.swift);
        expect(rendered.go).not.toBe(baseline.go);
      }
    }
  });

  it("changes generated lifecycle Go bindings for every source limit and proof schema change", () => {
    const limits = JSON.parse(
      readFileSync(
        new URL("../../schema/device-lifecycle-limits.v1.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, number>;
    const lifecycle = JSON.parse(
      readFileSync(
        new URL("../../schema/device-lifecycle.v1.schema.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const baseline = renderDeviceLifecycleV1Bindings(limits, lifecycle).go;

    for (const [name, value] of Object.entries(limits)) {
      const changedLimits = structuredClone(limits);
      changedLimits[name] = value + 1;
      expect(renderDeviceLifecycleV1Bindings(changedLimits, lifecycle).go).not.toBe(baseline);
    }

    const changedProof = structuredClone(lifecycle);
    const definitions = changedProof.$defs as Record<string, Record<string, unknown>>;
    const proofChallenge = definitions.proofChallenge as Record<string, Record<string, unknown>>;
    const properties = proofChallenge.properties as Record<string, Record<string, unknown>>;
    properties.operationId = { $ref: "#/$defs/unixSeconds" };
    expect(renderDeviceLifecycleV1Bindings(limits, changedProof).go).not.toBe(baseline);
  });

  it("makes v2 generated bindings drift when either authoritative v2 schema changes", () => {
    const limits = JSON.parse(
      readFileSync(
        new URL("../../schema/device-authentication-limits.v2.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const authentication = JSON.parse(
      readFileSync(
        new URL("../../schema/device-authentication.v2.schema.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const enrollment = JSON.parse(
      readFileSync(
        new URL("../../schema/device-enrollment.v2.schema.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const baseline = renderDeviceAuthenticationV2Bindings(limits, authentication, enrollment);
    expect(baseline.typescript).toContain("export const endpointUpdateVariantsV1");
    expect(baseline.typescript).toContain('"test"');
    expect(baseline.typescript).toContain('"production"');
    expect(baseline.swift).toContain(
      "public enum EndpointUpdateVariantV1: String, Codable, Sendable",
    );
    expect(baseline.go).toContain("type EndpointUpdateVariantV1 string");
    const changedAuthentication = structuredClone(authentication);
    const authenticationDefinitions = changedAuthentication.$defs as Record<string, unknown>;
    const challenge = authenticationDefinitions.proofChallenge as Record<string, unknown>;
    const properties = challenge.properties as Record<string, unknown>;
    properties.instanceId = { type: "string", pattern: "^changed$" };
    const changedEnrollment = structuredClone(enrollment);
    const enrollmentDefinitions = changedEnrollment.$defs as Record<string, unknown>;
    (enrollmentDefinitions.ownerApprovalProjection as Record<string, unknown>).title = "changed";
    for (const changed of [
      renderDeviceAuthenticationV2Bindings(limits, changedAuthentication, enrollment),
      renderDeviceAuthenticationV2Bindings(limits, authentication, changedEnrollment),
    ]) {
      expect(changed.typescript).not.toBe(baseline.typescript);
      expect(changed.swift).not.toBe(baseline.swift);
      expect(changed.go).not.toBe(baseline.go);
    }

    const changedVocabulary = structuredClone(enrollment);
    const changedDefinitions = changedVocabulary.$defs as Record<string, Record<string, unknown>>;
    const changedEndpointUpdateVariant = changedDefinitions.endpointUpdateVariant;
    expect(changedEndpointUpdateVariant).toBeDefined();
    if (changedEndpointUpdateVariant === undefined)
      throw new Error("missing endpoint update variant");
    changedEndpointUpdateVariant.enum = ["test", "development"];
    expect(() =>
      renderDeviceAuthenticationV2Bindings(limits, authentication, changedVocabulary),
    ).toThrow("Unsupported v2 endpoint update variant vocabulary");
  });

  it("keeps policy runtime bounds attached to their generated limit bindings", () => {
    const runtime = readFileSync(
      new URL("../src/effective-policy.ts", import.meta.url),
      "utf8",
    ).replaceAll(/\s+/g, " ");

    expect(runtime).toContain(
      "const maximumCanonicalPayloadBytes = effectivePolicyProtocolLimitsV2.canonicalPayloadBytes;",
    );
    expect(runtime).toContain(
      "parseFrames(bytes, effectivePolicyProtocolLimitsV2.effectivePolicySignedFrames)",
    );
    expect(runtime).not.toMatch(/decodeCanonicalBase64urlV1\([^;]*, 32\)/);
    expect(runtime).toContain(
      "const maximumFrameBytes = 2 ** (effectivePolicyProtocolLimitsV2.frameLengthBytes * 8) - 1;",
    );
    expect(runtime).toContain("value.length > maximumFrameBytes");
    expect(runtime).not.toContain("0xffff");
  });

  it("renders every policy pattern and rejects copied maxItems or maxLength limits", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const source = {
      limits: readSchema("effective-policy-limits.v1.json"),
      effectivePolicy: readSchema("effective-policy.v2.schema.json"),
      trustBootstrap: readSchema("policy-trust-bootstrap.v2.schema.json"),
      trustTransition: readSchema("policy-trust-transition.v2.schema.json"),
    };
    const baseline = renderPolicySchemaBindings(source);

    expect(baseline.typescript).toContain("effectivePolicyProtocolSchemaPatternsV2");
    expect(baseline.swift).toContain("public enum EffectivePolicyV2SchemaV2");
    expect(baseline.go).toContain("effectivePolicyPackageIdentityPattern");

    const mutate = (
      schemaName: "effectivePolicy" | "trustBootstrap" | "trustTransition",
      path: readonly string[],
      key: "pattern" | "maximum" | "maxItems" | "maxLength",
    ) => {
      const changed = structuredClone(source);
      let node = changed[schemaName] as Record<string, unknown>;
      for (const segment of path) node = node[segment] as Record<string, unknown>;
      node[key] = key === "pattern" ? `${String(node[key])}x` : Number(node[key]) + 1;
      return changed;
    };

    for (const [schemaName, path] of [
      ["effectivePolicy", ["$defs", "uuid"]],
      ["effectivePolicy", ["$defs", "base64url32"]],
      ["effectivePolicy", ["$defs", "p1363Signature"]],
      ["effectivePolicy", ["$defs", "packageIdentity"]],
      ["trustBootstrap", ["$defs", "uuid"]],
      ["trustBootstrap", ["$defs", "base64url32"]],
      ["trustBootstrap", ["$defs", "p256PublicKey"]],
      ["trustBootstrap", ["$defs", "p1363Signature"]],
      ["trustBootstrap", ["$defs", "canonicalOrigin"]],
      ["trustTransition", ["$defs", "uuid"]],
      ["trustTransition", ["$defs", "base64url32"]],
      ["trustTransition", ["$defs", "p256PublicKey"]],
      ["trustTransition", ["$defs", "p1363Signature"]],
    ] as const) {
      const rendered = renderPolicySchemaBindings(mutate(schemaName, path, "pattern"));
      expect(rendered.typescript).not.toBe(baseline.typescript);
      expect(rendered.swift).not.toBe(baseline.swift);
      expect(rendered.go).not.toBe(baseline.go);
    }

    for (const [schemaName, path, key] of [
      ["effectivePolicy", ["properties", "canonicalPayloadLength"], "maximum"],
      ["effectivePolicy", ["$defs", "safeInteger"], "maximum"],
      ["effectivePolicy", ["properties", "signatures"], "maxItems"],
      ["effectivePolicy", ["$defs", "packageIdentity"], "maxLength"],
      ["effectivePolicy", ["$defs", "policySection", "properties", "allowed"], "maxItems"],
      ["effectivePolicy", ["$defs", "policySection", "properties", "required"], "maxItems"],
      ["effectivePolicy", ["$defs", "policySection", "properties", "prohibited"], "maxItems"],
      [
        "effectivePolicy",
        ["$defs", "policySection", "allOf", "0", "then", "properties", "allowed"],
        "maxItems",
      ],
      ["trustBootstrap", ["$defs", "safeInteger"], "maximum"],
      ["trustBootstrap", ["$defs", "canonicalOrigin"], "maxLength"],
      ["trustTransition", ["$defs", "safeInteger"], "maximum"],
    ] as const) {
      expect(() => renderPolicySchemaBindings(mutate(schemaName, path, key))).toThrow(
        "must match effective-policy-limits.v1.json",
      );
    }
  });

  it("changes TypeScript, Swift, and Go bindings for every numeric policy limit", () => {
    const limits = JSON.parse(
      readFileSync(
        new URL("../../schema/effective-policy-limits.v1.json", import.meta.url),
        "utf8",
      ),
    ) as Record<string, number>;
    const baseline = renderPolicyLimitBindings(limits);

    for (const [name, value] of Object.entries(limits)) {
      expect(baseline.typescript).toContain(`${name}: ${value}`);
      expect(baseline.swift).toContain(`public static let ${name}`);
      const changed = structuredClone(limits);
      changed[name] = value + 1;
      const rendered = renderPolicyLimitBindings(changed);
      expect(rendered.typescript).not.toBe(baseline.typescript);
      expect(rendered.swift).not.toBe(baseline.swift);
      expect(rendered.go).not.toBe(baseline.go);
    }
  });

  it("renders the complete Go v2 policy wire surface from schemas and limits", () => {
    const readSchema = (path: string) =>
      JSON.parse(readFileSync(new URL(`../../schema/${path}`, import.meta.url), "utf8")) as Record<
        string,
        unknown
      >;
    const source = {
      limits: readSchema("effective-policy-limits.v1.json"),
      effectivePolicy: readSchema("effective-policy.v2.schema.json"),
      trustBootstrap: readSchema("policy-trust-bootstrap.v2.schema.json"),
      trustTransition: readSchema("policy-trust-transition.v2.schema.json"),
    };
    const generated = renderPolicyGoSource(source);

    expect(generated.go).toContain("type EffectivePolicyBundleV2 struct {");
    expect(generated.go).toContain('Payload EffectivePolicyPayloadV2 `json:"payload"`');
    expect(generated.go).toContain("type EffectivePolicySectionV2 struct {");
    expect(generated.go).toContain('Admission EffectivePolicyAdmissionV2 `json:"admission"`');
    expect(generated.go).toContain("type EffectivePolicyAdmissionV2 string");
    expect(generated.go).toContain(
      'EffectivePolicyAdmissionV2Open EffectivePolicyAdmissionV2 = "open"',
    );
    expect(generated.go).toContain("type EffectivePolicySignatureV2 struct {");
    expect(generated.go).toContain("type PolicyTrustBootstrapV2 struct {");
    expect(generated.go).toContain("type PolicyTrustTransitionV2 struct {");
    expect(generated.go).toContain("effectivePolicySignedFrames int = 10");
    expect(generated.go).toContain(
      'effectivePolicySchemaIDV2 string = "urn:brewmdm:protocol:effective-policy:v2"',
    );

    for (const [name, value] of Object.entries(source.limits)) {
      const changed = structuredClone(source);
      (changed.limits as Record<string, unknown>)[name] = Number(value) + 1;
      expect(renderPolicyGoSource(changed).go).not.toBe(generated.go);
    }

    const optional = structuredClone(source);
    (optional.effectivePolicy.required as string[]).pop();
    expect(renderPolicyGoSource(optional).go).not.toBe(generated.go);

    const changedProperty = structuredClone(source);
    (changedProperty.effectivePolicy.properties as Record<string, unknown>).extra = {
      type: "boolean",
    };
    expect(renderPolicyGoSource(changedProperty).go).not.toBe(generated.go);

    const changedConstant = structuredClone(source);
    (
      (changedConstant.effectivePolicy.properties as Record<string, Record<string, unknown>>)
        .protocolVersion as Record<string, unknown>
    ).const = 3;
    expect(renderPolicyGoSource(changedConstant).go).not.toBe(generated.go);

    const changedType = structuredClone(source);
    (changedType.effectivePolicy.$defs as Record<string, Record<string, unknown>>).uuid = {
      type: "boolean",
    };
    expect(() => renderPolicyGoSource(changedType)).toThrow("Policy schema pattern coverage");

    const changedReference = structuredClone(source);
    (
      (changedReference.effectivePolicy.properties as Record<string, Record<string, unknown>>)
        .instanceId as Record<string, unknown>
    ).$ref = "#/$defs/policySection";
    expect(renderPolicyGoSource(changedReference).go).not.toBe(generated.go);
  });

  it("renders the v2 policy models from required properties, constants, types, and local refs", () => {
    const schema = {
      type: "object",
      additionalProperties: false,
      required: ["kind", "choice", "child"],
      properties: {
        kind: { const: "root" },
        choice: { enum: ["one", "two"] },
        child: { $ref: "#/$defs/child" },
        optional: { type: "boolean" },
      },
      $defs: {
        child: {
          type: "object",
          additionalProperties: false,
          required: ["count", "labels"],
          properties: {
            count: { type: "integer" },
            labels: { type: "array", items: { type: "string" } },
          },
        },
      },
    };
    const output = renderPolicyModels([{ schema, typescriptRoot: "Root", swiftRoot: "Root" }]);

    expect(output.typescript).toContain('readonly kind: "root";');
    expect(output.typescript).toContain('export type RootChoice = "one" | "two";');
    expect(output.typescript).toContain("readonly child: RootChild;");
    expect(output.typescript).toContain("readonly optional?: boolean;");
    expect(output.typescript).toContain("readonly labels: readonly string[];");
    expect(output.swift).toContain("public struct Root: Codable, Equatable, Sendable");
    expect(output.swift).toContain("public var child: RootChild");
    expect(output.swift).toContain("public var optional: Bool?");
    expect(output.swift).toContain('case kind = "kind"');
  });

  it("changes output for schema mutations and rejects unsupported constructs", () => {
    const base = {
      type: "object",
      additionalProperties: false,
      required: ["value"],
      properties: { value: { $ref: "#/$defs/value" } },
      $defs: { value: { const: "one" } },
    };
    const render = (schema: Record<string, unknown>) =>
      renderPolicyModels([{ schema, typescriptRoot: "Root", swiftRoot: "Root" }]);
    const baseline = render(base);

    const optional = structuredClone(base) as { required: string[] };
    optional.required = [];
    expect(render(optional).typescript).not.toBe(baseline.typescript);

    const changedProperties = structuredClone(base) as {
      properties: Record<string, Record<string, unknown>>;
    };
    changedProperties.properties.extra = { type: "boolean" };
    expect(render(changedProperties).typescript).not.toBe(baseline.typescript);

    const changedConstant = structuredClone(base) as {
      $defs: Record<string, Record<string, unknown>>;
    };
    (changedConstant.$defs.value as Record<string, unknown>).const = "two";
    expect(render(changedConstant).typescript).not.toBe(baseline.typescript);

    const changedType = structuredClone(base) as {
      $defs: Record<string, Record<string, unknown>>;
    };
    (changedType.$defs.value as Record<string, unknown>).type = "boolean";
    delete (changedType.$defs.value as Record<string, unknown>).const;
    expect(render(changedType).typescript).not.toBe(baseline.typescript);

    const changedReference = structuredClone(base) as {
      $defs: Record<string, Record<string, unknown>>;
      properties: Record<string, Record<string, unknown>>;
    };
    changedReference.$defs = { value: { type: "string" }, other: { type: "boolean" } };
    (changedReference.properties.value as Record<string, unknown>).$ref = "#/$defs/other";
    expect(render(changedReference).typescript).not.toBe(baseline.typescript);

    expect(() =>
      render({
        type: "object",
        additionalProperties: false,
        properties: { invalid: { anyOf: [{ type: "string" }] } },
      }),
    ).toThrow("Unsupported policy schema construct");
    expect(() => render({ type: "object", additionalProperties: true, properties: {} })).toThrow(
      "Unsupported open policy object",
    );
  });

  // Starting tsx can take longer than the default limit on a loaded machine.
  const generatorProcessTimeout = 30_000;

  it("matches the checked-in generated source", { timeout: generatorProcessTimeout }, () => {
    expect(() =>
      execFileSync(process.execPath, ["--import", "tsx", "scripts/generate.mts", "--check"], {
        cwd: new URL("..", import.meta.url),
        stdio: "pipe",
      }),
    ).not.toThrow();
  });

  it("rejects stale generated bytes without rewriting them", {
    timeout: generatorProcessTimeout,
  }, () => {
    const packageRoot = new URL("..", import.meta.url);
    const generatedPath = new URL("src/generated.ts", packageRoot);
    const original = readFileSync(generatedPath);
    const stale = Buffer.concat([original, Buffer.from("\n// deliberately stale\n")]);
    writeFileSync(generatedPath, stale);

    try {
      const result = spawnSync(
        process.execPath,
        ["--import", "tsx", "scripts/generate.mts", "--check"],
        {
          cwd: packageRoot,
          encoding: "utf8",
        },
      );
      expect(result.error).toBeUndefined();
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("Generated package source is stale");
      expect(readFileSync(generatedPath)).toEqual(stale);
    } finally {
      writeFileSync(generatedPath, original);
    }
  });

  it("exports the independent v1 schema identities and limits", async () => {
    const generated = await import("../src/generated.js");
    expect(generated.homebrewInventoryProtocolSchemaIds).toEqual({
      content: "urn:brewmdm:protocol:homebrew-inventory-content:v1",
      metadata: "urn:brewmdm:protocol:homebrew-inventory-metadata:v1",
      snapshot: "urn:brewmdm:protocol:homebrew-inventory-snapshot:v1",
    });
    expect(generated.homebrewInventoryProtocolSchemaIdsV2).toEqual({
      content: "urn:brewmdm:protocol:homebrew-inventory-content:v2",
      snapshot: "urn:brewmdm:protocol:homebrew-inventory-snapshot:v2",
    });
    expect(generated.homebrewInventoryProtocolLimits).toEqual(
      JSON.parse(
        readFileSync(new URL("../../schema/protocol-limits.v1.json", import.meta.url), "utf8"),
      ),
    );
    expect(generated.homebrewInventoryProtocolErrorCodes).toEqual([
      "invalid-json",
      "duplicate-key",
      "limit-exceeded",
      "invalid-content",
      "digest-mismatch",
    ]);
  });

  it("packages byte-identical vector copies behind explicit package exports", () => {
    const packageRoot = new URL("..", import.meta.url);
    const repositoryRoot = new URL("../", packageRoot);
    for (const [source, packaged] of [
      ["vectors/valid/homebrew-inventory-v1.json", "vectors/homebrew-inventory-v1.json"],
      ["vectors/valid/homebrew-inventory-v2.json", "vectors/homebrew-inventory-v2.json"],
      [
        "vectors/valid/homebrew-dependency-plan-v1.json",
        "vectors/homebrew-dependency-plan-v1.json",
      ],
      [
        "vectors/valid/homebrew-dependency-plan-v2.json",
        "vectors/homebrew-dependency-plan-v2.json",
      ],
      [
        "vectors/valid/homebrew-dependency-plan-v3.json",
        "vectors/homebrew-dependency-plan-v3.json",
      ],
      [
        "vectors/valid/device-enrollment-commitment-v1.json",
        "vectors/device-enrollment-commitment-v1.json",
      ],
      [
        "vectors/valid/device-enrollment-record-v1.json",
        "vectors/device-enrollment-record-v1.json",
      ],
      [
        "vectors/valid/device-enrollment-commitment-v2.json",
        "vectors/device-enrollment-commitment-v2.json",
      ],
      [
        "vectors/valid/device-enrollment-successors.json",
        "vectors/device-enrollment-successors.json",
      ],
      [
        "vectors/valid/homebrew-containment-report-v1.json",
        "vectors/homebrew-containment-report-v1.json",
      ],
      ["vectors/valid/operation-offer-v1.json", "vectors/operation-offer-v1.json"],
      ["vectors/valid/tap-operation-request-v1.json", "vectors/tap-operation-request-v1.json"],
      ["vectors/valid/tap-operation-offer-v1.json", "vectors/tap-operation-offer-v1.json"],
      ["vectors/invalid/tap-operation-v1.json", "vectors/tap-operation-v1.json"],
      [
        "vectors/valid/operation-output-summary-v1.json",
        "vectors/operation-output-summary-v1.json",
      ],
      ["vectors/valid/device-authentication-v1.json", "vectors/device-authentication-v1.json"],
      [
        "vectors/endpoint-update-package-size-boundaries.v1.json",
        "vectors/endpoint-update-package-size-boundaries.v1.json",
      ],
      [
        "vectors/endpoint-update-validity-boundaries.v1.json",
        "vectors/endpoint-update-validity-boundaries.v1.json",
      ],
      ["vectors/valid/device-authentication-v2.json", "vectors/device-authentication-v2.json"],
      [
        "vectors/valid/homebrew-mirror-configuration-v1.json",
        "vectors/homebrew-mirror-configuration-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-configuration-v1.json",
        "vectors/homebrew-mirror-configuration-invalid-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-configuration-duplicate-key.raw",
        "vectors/homebrew-mirror-configuration-duplicate-key.raw",
      ],
      [
        "vectors/valid/homebrew-mirror-assignment-lifecycle-v1.json",
        "vectors/homebrew-mirror-assignment-lifecycle-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-lifecycle-v1.json",
        "vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-duplicate-key.raw",
        "vectors/homebrew-mirror-assignment-duplicate-key.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-nested-duplicate-key.raw",
        "vectors/homebrew-mirror-assignment-nested-duplicate-key.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-fractional-revision.raw",
        "vectors/homebrew-mirror-assignment-fractional-revision.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-exponent-revision.raw",
        "vectors/homebrew-mirror-assignment-exponent-revision.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-assignment-signed-revision.raw",
        "vectors/homebrew-mirror-assignment-signed-revision.raw",
      ],
      [
        "vectors/valid/homebrew-mirror-artefact-admission-v1.json",
        "vectors/homebrew-mirror-artefact-admission-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-v1.json",
        "vectors/homebrew-mirror-artefact-admission-invalid-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-duplicate-key.raw",
        "vectors/homebrew-mirror-artefact-admission-duplicate-key.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-fractional-revision.raw",
        "vectors/homebrew-mirror-artefact-admission-fractional-revision.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-nested-member.raw",
        "vectors/homebrew-mirror-artefact-admission-nested-member.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
        "vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
      ],
      [
        "vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json",
        "vectors/homebrew-mirror-artefact-admission-grant-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-v1.json",
        "vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-nested-member.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw",
      ],
      [
        "vectors/invalid/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
        "vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
      ],
      ["vectors/invalid/manifest.json", "vectors/invalid-manifest.json"],
      [
        "vectors/invalid/device-authentication-v1.json",
        "vectors/device-authentication-invalid-v1.json",
      ],
      [
        "vectors/invalid/device-authentication-v2.json",
        "vectors/device-authentication-invalid-v2.json",
      ],
      ["vectors/invalid/device-auth-duplicate-key.raw", "vectors/device-auth-duplicate-key.raw"],
      [
        "vectors/invalid/device-enrollment-unpaired-surrogate.raw",
        "vectors/device-enrollment-unpaired-surrogate.raw",
      ],
      ["vectors/valid/preauthorised-enrolment-v2.json", "vectors/preauthorised-enrolment-v2.json"],
      [
        "vectors/invalid/preauthorised-enrolment-v2.json",
        "vectors/preauthorised-enrolment-invalid-v2.json",
      ],
      [
        "vectors/valid/preauthorised-claim-proof-projection-v1.json",
        "vectors/preauthorised-claim-proof-projection-v1.json",
      ],
      ["vectors/valid/device-lifecycle-v1.json", "vectors/device-lifecycle-v1.json"],
      ["vectors/invalid/device-lifecycle-v1.json", "vectors/device-lifecycle-invalid-v1.json"],
      [
        "vectors/invalid/device-lifecycle-duplicate-key.raw",
        "vectors/device-lifecycle-duplicate-key.raw",
      ],
      [
        "vectors/invalid/device-lifecycle-unpaired-surrogate.raw",
        "vectors/device-lifecycle-unpaired-surrogate.raw",
      ],
      ["vectors/valid/device-facts-extended-v1.json", "vectors/device-facts-extended-v1.json"],
      ["vectors/valid/device-facts-v1.json", "vectors/device-facts-v1.json"],
      ["vectors/valid/device-facts-cases-v3.json", "vectors/device-facts-cases-v3.json"],
      ["vectors/invalid/device-facts-v3.json", "vectors/device-facts-invalid-v3.json"],
      ["vectors/valid/device-facts-linux-v3.json", "vectors/device-facts-linux-v3.json"],
      ["vectors/valid/device-facts-macos-v3.json", "vectors/device-facts-macos-v3.json"],
      [
        "vectors/valid/device-facts-prefix-observations-v2.json",
        "vectors/device-facts-prefix-observations-v2.json",
      ],
      [
        "vectors/valid/custom-attribute-definitions-v1.json",
        "vectors/custom-attribute-definitions-v1.json",
      ],
      ["vectors/valid/custom-attribute-values-v1.json", "vectors/custom-attribute-values-v1.json"],
      [
        "vectors/valid/homebrew-dependency-edges-v1.json",
        "vectors/homebrew-dependency-edges-v1.json",
      ],
      ["vectors/valid/effective-policy-v2.json", "vectors/effective-policy-v2.json"],
      ["vectors/invalid/effective-policy-v2.json", "vectors/effective-policy-invalid-v2.json"],
      [
        "vectors/valid/effective-policy-policy-terms-v2.json",
        "vectors/effective-policy-policy-terms-v2.json",
      ],
      [
        "vectors/valid/endpoint-secret-delivery-v1.json",
        "vectors/endpoint-secret-delivery-v1.json",
      ],
      [
        "vectors/valid/install-candidate-licence-evidence-v1.json",
        "vectors/install-candidate-licence-evidence-v1.json",
      ],
      ["vectors/valid/agent-diagnostics-level-v1.json", "vectors/agent-diagnostics-level-v1.json"],
      [
        "vectors/valid/policy-application-acknowledgement-v1.json",
        "vectors/policy-application-acknowledgement-v1.json",
      ],
      [
        "vectors/valid/policy-application-acknowledgement-refused-v1.json",
        "vectors/policy-application-acknowledgement-refused-v1.json",
      ],
      [
        "vectors/valid/policy-application-acknowledgement-failed-v1.json",
        "vectors/policy-application-acknowledgement-failed-v1.json",
      ],
      [
        "vectors/invalid/policy-application-acknowledgement-v1.json",
        "vectors/policy-application-acknowledgement-invalid-v1.json",
      ],
      [
        "vectors/invalid/policy-application-acknowledgement-fractional-integer.raw",
        "vectors/policy-application-acknowledgement-fractional-integer.raw",
      ],
      [
        "vectors/invalid/policy-application-acknowledgement-exponent-integer.raw",
        "vectors/policy-application-acknowledgement-exponent-integer.raw",
      ],
      ["vectors/invalid/duplicate-content-key.raw", "vectors/duplicate-content-key.raw"],
      ["vectors/invalid/unpaired-surrogate.raw", "vectors/unpaired-surrogate.raw"],
      ["vectors/app-observation-receipts-v1.json", "vectors/app-observation-receipts-v1.json"],
      ["vectors/app-observation-receipts-v2.json", "vectors/app-observation-receipts-v2.json"],
      ["vectors/definition-files-v1.json", "vectors/definition-files-v1.json"],
      ["vectors/companion-notices-v1.json", "vectors/companion-notices-v1.json"],
      ["vectors/script-work-v1.json", "vectors/script-work-v1.json"],
      ["vectors/valid/runtime-surface-status-v1.json", "vectors/runtime-surface-status-v1.json"],
      [
        "vectors/invalid/runtime-surface-status-v1.json",
        "vectors/runtime-surface-status-invalid-v1.json",
      ],
      ["vectors/valid/version-lock-visibility-v1.json", "vectors/version-lock-visibility-v1.json"],
      [
        "vectors/invalid/version-lock-visibility-v1.json",
        "vectors/version-lock-visibility-invalid-v1.json",
      ],
      ["vectors/comparison/package-version-order-v1.json", "vectors/package-version-order-v1.json"],
      [
        "vectors/comparison/package-version-order-bytes-v1.json",
        "vectors/package-version-order-bytes-v1.json",
      ],
      [
        "vectors/comparison/package-version-order-utf16-v1.json",
        "vectors/package-version-order-utf16-v1.json",
      ],
      ["vectors/valid/effective-policy-v4.json", "vectors/effective-policy-v4.json"],
      ["vectors/invalid/effective-policy-v4.json", "vectors/effective-policy-invalid-v4.json"],
      [
        "vectors/valid/reader-capability-candidate-v2.json",
        "vectors/reader-capability-candidate-v2.json",
      ],
      [
        "vectors/invalid/reader-capability-candidate-v2.json",
        "vectors/reader-capability-candidate-invalid-v2.json",
      ],
      [
        "vectors/reader-capability-candidate-v3.json",
        "vectors/reader-capability-candidate-v3.json",
      ],
      [
        "vectors/reader-capability-candidate-v4.json",
        "vectors/reader-capability-candidate-v4.json",
      ],
      [
        "vectors/reader-capability-candidate-v5.json",
        "vectors/reader-capability-candidate-v5.json",
      ],
    ] as const) {
      const actual = readFileSync(new URL(packaged, packageRoot));
      const expected = readFileSync(new URL(source, repositoryRoot));
      // Compare bytes directly instead of deeply traversing every Buffer index.
      expect(actual.equals(expected), `Packaged vector ${packaged} differs from ${source}`).toBe(
        true,
      );
    }
    // Package preparation stages these root vectors only for packing, then deletes the copies.
    const archive = fileURLToPath(new URL("artifacts/brewmdm-protocol-1.0.0.tgz", repositoryRoot));
    for (const name of [
      "effective-policy-v8.json",
      "effective-policy-v10.json",
      "effective-policy-v11.json",
      "reader-capability-candidate-v7.json",
      "reader-capability-candidate-v8.json",
      "tap-trust-application-report-v2.json",
    ]) {
      const source = `vectors/${name}`;
      const actual = execFileSync("tar", ["-xOzf", archive, `package/${source}`]);
      const expected = readFileSync(new URL(source, repositoryRoot));
      expect(actual.equals(expected), `Packed vector ${source} differs from its source`).toBe(true);
    }
    const manifest = JSON.parse(readFileSync(new URL("package.json", packageRoot), "utf8")) as {
      exports: Record<string, unknown>;
    };
    expect(Object.keys(manifest.exports).filter((name) => name.startsWith("./vectors/"))).toEqual([
      "./vectors/homebrew-inventory-v1.json",
      "./vectors/homebrew-inventory-v2.json",
      "./vectors/homebrew-dependency-plan-v1.json",
      "./vectors/homebrew-dependency-plan-v2.json",
      "./vectors/homebrew-dependency-plan-v3.json",
      "./vectors/device-enrollment-commitment-v1.json",
      "./vectors/device-enrollment-record-v1.json",
      "./vectors/device-enrollment-commitment-v2.json",
      "./vectors/device-enrollment-successors.json",
      "./vectors/homebrew-containment-report-v1.json",
      "./vectors/operation-offer-v1.json",
      "./vectors/command-result-v1.json",
      "./vectors/command-result-invalid-v1.json",
      "./vectors/operation-output-summary-v1.json",
      "./vectors/endpoint-update-v1.json",
      "./vectors/endpoint-update-invalid-v1.json",
      "./vectors/endpoint-update-package-size-boundaries.v1.json",
      "./vectors/endpoint-update-validity-boundaries.v1.json",
      "./vectors/device-authentication-v1.json",
      "./vectors/device-authentication-v2.json",
      "./vectors/homebrew-mirror-configuration-v1.json",
      "./vectors/homebrew-mirror-configuration-invalid-v1.json",
      "./vectors/homebrew-mirror-configuration-duplicate-key.raw",
      "./vectors/homebrew-mirror-assignment-lifecycle-v1.json",
      "./vectors/homebrew-mirror-assignment-lifecycle-invalid-v1.json",
      "./vectors/homebrew-mirror-assignment-duplicate-key.raw",
      "./vectors/homebrew-mirror-assignment-nested-duplicate-key.raw",
      "./vectors/homebrew-mirror-assignment-fractional-revision.raw",
      "./vectors/homebrew-mirror-assignment-exponent-revision.raw",
      "./vectors/homebrew-mirror-assignment-signed-revision.raw",
      "./vectors/homebrew-mirror-artefact-admission-v1.json",
      "./vectors/homebrew-mirror-artefact-admission-invalid-v1.json",
      "./vectors/homebrew-mirror-artefact-admission-duplicate-key.raw",
      "./vectors/homebrew-mirror-artefact-admission-fractional-revision.raw",
      "./vectors/homebrew-mirror-artefact-admission-nested-member.raw",
      "./vectors/homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-v1.json",
      "./vectors/homebrew-mirror-artefact-admission-grant-invalid-v1.json",
      "./vectors/homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-escaped-member.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-nested-member.raw",
      "./vectors/homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
      "./vectors/invalid-manifest.json",
      "./vectors/device-authentication-invalid-v1.json",
      "./vectors/device-authentication-invalid-v2.json",
      "./vectors/device-auth-duplicate-key.raw",
      "./vectors/device-enrollment-unpaired-surrogate.raw",
      "./vectors/preauthorised-enrolment-v2.json",
      "./vectors/preauthorised-enrolment-invalid-v2.json",
      "./vectors/preauthorised-claim-proof-projection-v1.json",
      "./vectors/device-lifecycle-v1.json",
      "./vectors/device-lifecycle-invalid-v1.json",
      "./vectors/device-lifecycle-duplicate-key.raw",
      "./vectors/device-lifecycle-unpaired-surrogate.raw",
      "./vectors/device-facts-extended-v1.json",
      "./vectors/device-facts-prefix-observations-v2.json",
      "./vectors/device-facts-v1.json",
      "./vectors/device-facts-cases-v3.json",
      "./vectors/device-facts-invalid-v3.json",
      "./vectors/device-facts-linux-v3.json",
      "./vectors/device-facts-macos-v3.json",
      "./vectors/custom-attribute-definitions-v1.json",
      "./vectors/custom-attribute-values-v1.json",
      "./vectors/homebrew-dependency-edges-v1.json",
      "./vectors/effective-policy-v2.json",
      "./vectors/effective-policy-invalid-v2.json",
      "./vectors/effective-policy-policy-terms-v2.json",
      "./vectors/upgrade-safety-v1.json",
      "./vectors/endpoint-secret-delivery-v1.json",
      "./vectors/install-candidate-licence-evidence-v1.json",
      "./vectors/agent-diagnostics-level-v1.json",
      "./vectors/policy-application-acknowledgement-v1.json",
      "./vectors/policy-application-acknowledgement-refused-v1.json",
      "./vectors/policy-application-acknowledgement-failed-v1.json",
      "./vectors/policy-application-acknowledgement-invalid-v1.json",
      "./vectors/policy-application-acknowledgement-fractional-integer.raw",
      "./vectors/policy-application-acknowledgement-exponent-integer.raw",
      "./vectors/tap-operation-request-v1.json",
      "./vectors/tap-operation-offer-v1.json",
      "./vectors/tap-operation-v1.json",
      "./vectors/endpoint-log-stream-configuration-v1.json",
      "./vectors/endpoint-log-stream-configuration-disabled-v1.json",
      "./vectors/endpoint-log-batch-v1.json",
      "./vectors/endpoint-log-batch-receipt-v1.json",
      "./vectors/endpoint-log-batch-refused-receipt-v1.json",
      "./vectors/diagnostics-persistence-directive-v1.json",
      "./vectors/duplicate-content-key.raw",
      "./vectors/unpaired-surrogate.raw",
      "./vectors/app-observation-receipts-v1.json",
      "./vectors/app-observation-receipts-v2.json",
      "./vectors/definition-files-v1.json",
      "./vectors/companion-notices-v1.json",
      "./vectors/script-work-v1.json",
      "./vectors/managed-catalogue-v1.json",
      "./vectors/managed-catalogue-v2.json",
      "./vectors/managed-catalogue-v3.json",
      "./vectors/runtime-surface-status-v1.json",
      "./vectors/runtime-surface-status-invalid-v1.json",
      "./vectors/version-lock-visibility-v1.json",
      "./vectors/version-lock-visibility-invalid-v1.json",
      "./vectors/effective-policy-v8.json",
      "./vectors/effective-policy-v10.json",
      "./vectors/effective-policy-v11.json",
      "./vectors/effective-policy-v12.json",
      "./vectors/reader-capability-candidate-v7.json",
      "./vectors/reader-capability-candidate-v8.json",
      "./vectors/reader-capability-candidate-v10.json",
      "./vectors/tap-trust-application-report-v2.json",
      "./vectors/package-version-order-v1.json",
      "./vectors/package-version-order-bytes-v1.json",
      "./vectors/package-version-order-utf16-v1.json",
      "./vectors/effective-policy-v4.json",
      "./vectors/effective-policy-invalid-v4.json",
      "./vectors/effective-policy-v5.json",
      "./vectors/managed-script-result-v1.json",
      "./vectors/managed-script-v1.json",
      "./vectors/reader-capability-candidate-v2.json",
      "./vectors/reader-capability-candidate-v3.json",
      "./vectors/reader-capability-candidate-v4.json",
      "./vectors/reader-capability-candidate-v5.json",
      "./vectors/reader-capability-candidate-invalid-v2.json",
    ]);
  });
});
