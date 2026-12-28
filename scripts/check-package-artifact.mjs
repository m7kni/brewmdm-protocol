import { execFileSync } from "node:child_process";
import { constants, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import {
  expectedPackageEntries,
  packagePayloadEquals,
  readerTierSchemas,
  readerTierVectors,
  validatePackageEntries,
  validatePackedManifest,
} from "./package-artifact.mjs";
import { normalizeGzipHeader, PACKAGE_ARCHIVE_NAME } from "./release-archive.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const committedPath = path.join(root, "artifacts", PACKAGE_ARCHIVE_NAME);
const packageLicense = path.join(root, "typescript", "LICENSE");
const packageSchema = path.join(root, "typescript", "schema");
const temporaryDirectory = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-pack-"));
const consumerDirectory = await mkdtemp(path.join(tmpdir(), "brewmdm-protocol-consumer-"));
if (
  path.dirname(temporaryDirectory) !== tmpdir() ||
  !path.basename(temporaryDirectory).startsWith("brewmdm-protocol-pack-") ||
  path.dirname(consumerDirectory) !== tmpdir() ||
  !path.basename(consumerDirectory).startsWith("brewmdm-protocol-consumer-")
) {
  throw new Error("package check created an unexpected temporary directory");
}

try {
  execFileSync("pnpm", ["--dir", "typescript", "generate:check"], {
    cwd: root,
    stdio: "inherit",
  });
  execFileSync("pnpm", ["--dir", "typescript", "build"], { cwd: root, stdio: "inherit" });
  await copyFile(path.join(root, "LICENSE"), packageLicense);
  await mkdir(packageSchema, { recursive: true });
  await copyFile(
    path.join(root, "schema", "runtime-surface-status-limits.v1.json"),
    path.join(packageSchema, "runtime-surface-status-limits.v1.json"),
  );
  await copyFile(
    path.join(root, "schema", "runtime-surface-status.v1.schema.json"),
    path.join(packageSchema, "runtime-surface-status.v1.schema.json"),
  );
  for (const name of [
    "effective-policy.v3.schema.json",
    "effective-policy.v4.schema.json",
    "effective-policy.v5.schema.json",
    "managed-script.v1.schema.json",
    "managed-script-limits.v1.json",
    "managed-script-result.v1.schema.json",
    "custom-attributes.v1.schema.json",
    "reader-capability-candidate.v2.schema.json",
    "reader-capability-candidate.v3.schema.json",
    "reader-capability-candidate.v4.schema.json",
    "reader-capability-candidate.v5.schema.json",
    "device-authentication.v2.schema.json",
    "package-version-order-limits.v1.json",
    "version-lock-visibility-limits.v1.json",
    "version-lock-visibility-manifest.v1.schema.json",
    "version-lock-application-receipt.v1.schema.json",
    ...readerTierSchemas,
  ]) {
    await copyFile(path.join(root, "schema", name), path.join(packageSchema, name));
  }
  const stagedVectors = [];
  try {
    for (const name of readerTierVectors) {
      const target = path.join(root, "typescript", "vectors", name);
      await copyFile(path.join(root, "vectors", name), target, constants.COPYFILE_EXCL);
      stagedVectors.push(target);
    }
    execFileSync(
      "pnpm",
      ["--dir", "typescript", "pack", "--pack-destination", temporaryDirectory],
      {
        cwd: root,
        stdio: "ignore",
      },
    );
  } finally {
    await rm(packageLicense, { force: true });
    await rm(packageSchema, { force: true, recursive: true });
    for (const target of stagedVectors) await rm(target, { force: true });
  }

  const committed = await readFile(committedPath);
  const reproduced = normalizeGzipHeader(
    await readFile(path.join(temporaryDirectory, PACKAGE_ARCHIVE_NAME)),
  );
  const findings = [];
  if (!committed.equals(normalizeGzipHeader(committed))) {
    findings.push("committed TypeScript package artifact has a platform-specific gzip header");
  }
  if (!packagePayloadEquals(committed, reproduced)) {
    findings.push("committed TypeScript package artifact is stale or non-deterministic");
  }

  const entries = execFileSync("tar", ["-tzf", committedPath], { encoding: "utf8" })
    .split("\n")
    .filter(Boolean);
  findings.push(...validatePackageEntries(entries));
  const manifest = JSON.parse(
    execFileSync("tar", ["-xOzf", committedPath, "package/package.json"], {
      encoding: "utf8",
    }),
  );
  findings.push(...validatePackedManifest(manifest));

  for (const [directory, name] of [
    ...readerTierSchemas.map((name) => ["schema", name]),
    ...readerTierVectors.map((name) => ["vectors", name]),
    ["schema", "effective-policy.v5.schema.json"],
    ["schema", "managed-script.v1.schema.json"],
    ["schema", "managed-script-limits.v1.json"],
    ["schema", "managed-script-result.v1.schema.json"],
    ["schema", "custom-attributes.v1.schema.json"],
    ["vectors/valid", "effective-policy-v5.json"],
    ["vectors/valid", "managed-script-result-v1.json"],
    ["vectors/invalid", "managed-script-v1.json"],
  ]) {
    const entry = `package/${directory.split("/")[0]}/${name}`;
    if (!entries.includes(entry)) continue; // The entry manifest already reports it missing.
    const packed = execFileSync("tar", ["-xOzf", committedPath, entry]);
    if (!packed.equals(await readFile(path.join(root, directory, name)))) {
      findings.push(`package artifact differs from ${directory}/${name}`);
    }
  }

  await writeFile(
    path.join(consumerDirectory, "package.json"),
    JSON.stringify({ name: "protocol-consumer-check", private: true, type: "module" }),
  );
  execFileSync("pnpm", ["add", "--ignore-scripts", committedPath], {
    cwd: consumerDirectory,
    stdio: "ignore",
  });
  execFileSync(
    "node",
    [
      "--input-type=module",
      "--eval",
      `
        import assert from "node:assert/strict";
        import { readFileSync } from "node:fs";
        import {
          decodeEffectivePolicyTransportV8, decodeEffectivePolicyTransportV10,
          decodeReaderCapabilityCandidateV9, buildEffectivePolicySignedBytesV11,
          decodeReaderCapabilityCandidateV10, decodeReaderCapabilityCandidateV11, buildEffectivePolicySignedBytesV12,
          verifyEffectivePolicyIdentityV8, verifyEffectivePolicyIdentityV10,
        } from "@brewmdm/protocol";
        import privateTap from "@brewmdm/protocol/vectors/effective-policy-v8.json" with { type: "json" };
        import projection from "@brewmdm/protocol/vectors/effective-policy-v10.json" with { type: "json" };
        import scriptPolicy from "@brewmdm/protocol/vectors/effective-policy-v11.json" with { type: "json" };
        import combinedPolicy from "@brewmdm/protocol/vectors/effective-policy-v12.json" with { type: "json" };
        import linuxReader from "@brewmdm/protocol/vectors/reader-capability-candidate-v11.json" with { type: "json" };
        import combinedReader from "@brewmdm/protocol/vectors/reader-capability-candidate-v10.json" with { type: "json" };
        import projectionSchema from "@brewmdm/protocol/schema/effective-policy.v10.schema.json" with { type: "json" };
        import factsV2 from "@brewmdm/protocol/vectors/device-facts-prefix-observations-v2.json" with { type: "json" };
        import factsV3 from "@brewmdm/protocol/vectors/device-facts-linux-v3.json" with { type: "json" };
        import golden from "@brewmdm/protocol/vectors/homebrew-inventory-v1.json" with { type: "json" };
        import inventoryV2 from "@brewmdm/protocol/vectors/homebrew-inventory-v2.json" with { type: "json" };
        import dependencyPlan from "@brewmdm/protocol/vectors/homebrew-dependency-plan-v1.json" with { type: "json" };
        import deviceAuthentication from "@brewmdm/protocol/vectors/device-authentication-v1.json" with { type: "json" };
        import deviceLifecycle from "@brewmdm/protocol/vectors/device-lifecycle-v1.json" with { type: "json" };
        import effectivePolicy from "@brewmdm/protocol/vectors/effective-policy-v2.json" with { type: "json" };
        import endpointUpdate from "@brewmdm/protocol/vectors/endpoint-update-v1.json" with { type: "json" };
        import runtimeSurfaceStatusLimits from "@brewmdm/protocol/schema/runtime-surface-status-limits.v1.json" with { type: "json" };
        import runtimeSurfaceStatusSchema from "@brewmdm/protocol/schema/runtime-surface-status.v1.schema.json" with { type: "json" };
        import operationOffer from "@brewmdm/protocol/vectors/operation-offer-v1.json" with { type: "json" };
        import lockReader from "@brewmdm/protocol/vectors/reader-capability-candidate-v5.json" with { type: "json" };
        import {
          BrewConfigurationProtocolError,
          buildEffectivePolicySignedBytesV2,
          buildHomebrewDependencyPlanBytesV1,
          buildDeviceAuthenticationSignedBytesV1,
          buildDeviceLifecycleSignedBytesV1,
          canonicalizeHomebrewInventoryContentV1,
          computeDeviceLifecycleKeyFingerprintV1,
          decodeBrewConfigurationV2,
          decodeBrewConfigurationV3,
          decodeDeviceAuthenticationTransportV1,
          decodeDeviceFactsV1,
          decodeDeviceFactsV2,
          decodeDeviceFactsV3,
          decodeDeviceFactsV4,
          decodeDeviceFactsV5,
          encodeDeviceFactsV5,
          decodeOperationV1,
          decodeReaderCapabilityCandidateV4,
          decodeReaderCapabilityCandidateV5,
          encodeBrewConfigurationV2,
          encodeBrewConfigurationV3,
          encodeDeviceFactsV4,
          hashHomebrewInventoryContentV1,
          hashHomebrewDependencyPlanV1,
          hashHomebrewInventoryContentV2,
          parseDeviceAuthenticationSignedBytesV1,
          parseHomebrewInventoryContentV1,
          readerCapabilityCandidateBodyDigestV5,
          validBrewConfigurationV2,
          validateP1363SignatureV1,
          validateP256PublicKeyV1,
          verifyDeviceAuthenticationSignatureV1,
          verifyDeviceLifecycleSignatureV1,
          verifyEffectivePolicyBundleV2,
          verifyEndpointUpdateManifestTestVectorV1,
          verifyEndpointUpdateManifestV1,
          verifyRollbackDirectiveTestVectorV1,
          verifyRollbackDirectiveV1,
          verifyHomebrewInventorySnapshotV2,
          verifyPolicyTrustBootstrapSignatureV2,
          verifyPolicyTrustTransitionV2,
          verifyOperationOfferDigestV1,
        } from "@brewmdm/protocol";
        if (runtimeSurfaceStatusLimits.maximumDocumentBytes !== 512 || runtimeSurfaceStatusSchema.$id !== "urn:brewmdm:protocol:runtime-surface-status:v1") {
          throw new Error("installed package differs from the runtime-surface status sources");
        }
        const brewVectors = JSON.parse(readFileSync(process.argv[1], "utf8"));
        const textEncoder = new TextEncoder();
        const lockOnly = lockReader.cases.find((entry) => entry.id === "lock-only");
        assert.ok(lockOnly);
        const lockCandidate = textEncoder.encode(lockOnly.rawJson);
        assert.deepEqual(decodeReaderCapabilityCandidateV5(lockCandidate).readerCapabilities, lockOnly.capabilities);
        assert.equal(readerCapabilityCandidateBodyDigestV5(lockCandidate), lockOnly.bodyDigest);
        assert.throws(() => decodeReaderCapabilityCandidateV4(lockCandidate));
        const off = decodeBrewConfigurationV2(textEncoder.encode(brewVectors.valid.false));
        const absent = decodeBrewConfigurationV2(textEncoder.encode(brewVectors.valid.absent));
        const invalid = JSON.parse(brewVectors.invalid["string-false"]);
        let iteratorCalls = 0;
        for (const document of [off, invalid]) {
          Object.defineProperty(document.settings, Symbol.iterator, {
            value() {
              iteratorCalls++;
              return [][Symbol.iterator]();
            },
          });
        }
        assert.throws(() => encodeBrewConfigurationV2(invalid), BrewConfigurationProtocolError);
        assert.equal(validBrewConfigurationV2(invalid), false, "v2 guard must refuse the invalid indexed setting");
        assert.equal(validBrewConfigurationV2(off), true, "v2 guard must accept the valid indexed setting");
        assert.deepEqual(decodeBrewConfigurationV2(encodeBrewConfigurationV2(off)).settings, [
          { name: "HOMEBREW_VERIFY_ATTESTATIONS", value: false },
        ]);
        assert.deepEqual(decodeBrewConfigurationV2(encodeBrewConfigurationV2(absent)).settings, []);
        assert.equal(iteratorCalls, 0, "v2 validation and encoding must not call input iterators");
        console.log("installed package: v2 guard and encoder agree on indexed settings; false and absence preserved");
        const publicProxyVectors = JSON.parse(readFileSync(process.argv[2], "utf8"));
        for (const raw of Object.values(publicProxyVectors.valid)) {
          const expected = JSON.parse(raw);
          const config = decodeBrewConfigurationV3(textEncoder.encode(raw));
          assert.deepEqual(JSON.parse(new TextDecoder().decode(encodeBrewConfigurationV3(config))), expected);
        }
        for (const raw of Object.values({ ...publicProxyVectors.invalid, ...publicProxyVectors.strictInvalid })) {
          assert.throws(() => decodeBrewConfigurationV3(textEncoder.encode(raw)), BrewConfigurationProtocolError);
        }
        const factsBytes = new TextEncoder().encode(JSON.stringify(factsV2));
        const decodedFactsV2 = decodeDeviceFactsV2(factsBytes);
        if (decodedFactsV2.hashRevision !== "brewmdm.device-facts/v2" || decodedFactsV2.homebrewPrefixObservations?.optHomebrew !== "present" || decodedFactsV2.homebrewPrefixObservations?.usrLocal !== "undetermined") {
          throw new Error("installed package loses the V2 revision or independent prefix observations");
        }
        let refusedV2 = false;
        try { decodeDeviceFactsV1(factsBytes); } catch { refusedV2 = true; }
        if (!refusedV2) throw new Error("installed V1 decoder accepted V2");
        console.log("installed package: V2 accepted with pair retained; V1 refused");
        assert.equal(projectionSchema.$id, "urn:brewmdm:protocol:effective-policy:v10");
        const scriptClaim = decodeReaderCapabilityCandidateV9(Buffer.from(JSON.stringify(scriptPolicy.candidate)));
        assert.equal(Buffer.from(buildEffectivePolicySignedBytesV11(scriptPolicy.unsigned, scriptClaim.readerCapabilities)).toString("hex"), scriptPolicy.signedBytesHex);
        const linuxClaim = decodeReaderCapabilityCandidateV11(Buffer.from(linuxReader.cases[0].rawJson));
        assert.deepEqual(linuxClaim.readerCapabilities, [
          "linux-formula-operations-reader/v1",
          "upgrade-safety-reader/v1",
          "version-ceilings-enforcement/v1",
          "version-locking-visibility/v1",
        ]);
        const combinedClaim = decodeReaderCapabilityCandidateV10(Buffer.from(combinedReader.cases[0].rawJson));
        for (const { unsigned, signedBytesHex } of combinedPolicy.cases)
          assert.equal(Buffer.from(buildEffectivePolicySignedBytesV12(unsigned, combinedClaim.readerCapabilities)).toString("hex"), signedBytesHex);
        for (const [corpus, decode, verify] of [
          [privateTap, decodeEffectivePolicyTransportV8, verifyEffectivePolicyIdentityV8],
          [projection, decodeEffectivePolicyTransportV10, verifyEffectivePolicyIdentityV10],
        ]) {
          const row = corpus.cases[0];
          const value = decode(Buffer.from(row.transport), corpus.readerCapabilities);
          assert.deepEqual(verify(value, corpus), row.policyIdentity);
        }
        const factsV3Bytes = readFileSync(new URL(import.meta.resolve("@brewmdm/protocol/vectors/device-facts-linux-v3.json")));
        const decodedFactsV3 = decodeDeviceFactsV3(factsV3Bytes);
        if (decodedFactsV3.platform !== "linux" || decodedFactsV3.security.selinux !== factsV3.security.selinux) {
          throw new Error("installed package loses the V3 platform or its Linux security member");
        }
        assert.throws(() => decodeDeviceFactsV2(factsV3Bytes), "installed V2 decoder accepted V3");
        assert.throws(
          () => decodeDeviceFactsV3(new TextEncoder().encode(JSON.stringify({ ...factsV3, platform: "macos" }))),
          "installed V3 decoder accepted a crossed platform",
        );
        const duplicatePlatform = factsV3Bytes.toString("utf8").replace('"platform":', '"platform":"macos","platform":');
        assert.throws(() => decodeDeviceFactsV3(new TextEncoder().encode(duplicatePlatform)), "installed V3 decoder accepted duplicate platform keys");
        console.log("installed package: Linux V3 accepted; V2, crossed platform and duplicate keys refused");
        const linuxBytes = readFileSync(process.argv[5]);
        const linux = decodeDeviceFactsV5(linuxBytes);
        assert.deepEqual(decodeDeviceFactsV5(encodeDeviceFactsV5(linux)), JSON.parse(linuxBytes.toString("utf8")));
        assert.equal(linux.ubuntuSecurityUpdates.updates[0].name, "jq");
        assert.throws(() => decodeDeviceFactsV3(linuxBytes));
        const factsV4Bytes = readFileSync(process.argv[3]);
        const factsV4 = decodeDeviceFactsV4(factsV4Bytes);
        assert.deepEqual(factsV4, JSON.parse(factsV4Bytes.toString("utf8")));
        assert.deepEqual(JSON.parse(new TextDecoder().decode(encodeDeviceFactsV4({
          ...factsV4, commandLineTools: { state: "undetermined", version: null, path: null },
        }))).commandLineTools, { state: "undetermined", version: null, path: null });
        const v4Corpus = JSON.parse(readFileSync(process.argv[4], "utf8"));
        for (const { id, find, replace } of v4Corpus.rawCases) {
          const original = factsV4Bytes.toString("utf8");
          const malformed = original.replace(find, replace);
          assert.notEqual(malformed, original, id);
          assert.throws(() => decodeDeviceFactsV4(textEncoder.encode(malformed)), id);
        }
        assert.throws(() => decodeDeviceFactsV3(factsV4Bytes), "installed V3 accepted V4");
        assert.throws(() => decodeDeviceFactsV4(factsV3Bytes), "installed V4 accepted Linux V3");
        console.log("installed package: closed Mac V4 and required nulls accepted; malformed and crossed revisions refused");
        const content = parseHomebrewInventoryContentV1(golden.content);
        if (canonicalizeHomebrewInventoryContentV1(content) !== golden.canonicalContent) {
          throw new Error("installed package canonical bytes differ from its fixed vector");
        }
        if (await hashHomebrewInventoryContentV1(content) !== golden.sha256Base64url) {
          throw new Error("installed package digest differs from its fixed vector");
        }
        if (await hashHomebrewInventoryContentV2(inventoryV2.content) !== inventoryV2.sha256Base64url) {
          throw new Error("installed package differs from the inventory v2 digest vector");
        }
        await verifyHomebrewInventorySnapshotV2(inventoryV2.snapshot);
        const planBytes = buildHomebrewDependencyPlanBytesV1(
          dependencyPlan.operation,
          dependencyPlan.target,
          dependencyPlan.identities,
        );
        if (Buffer.from(planBytes).toString("hex") !== dependencyPlan.framedHex) {
          throw new Error("installed package differs from the dependency-plan byte vector");
        }
        if (Buffer.from(await hashHomebrewDependencyPlanV1(
          dependencyPlan.operation,
          dependencyPlan.target,
          dependencyPlan.identities,
        )).toString("hex") !== dependencyPlan.sha256Hex) {
          throw new Error("installed package differs from the dependency-plan digest vector");
        }
        validateP256PublicKeyV1(deviceAuthentication.publicKey);
        for (const testCase of deviceAuthentication.envelopes) {
          validateP1363SignatureV1(testCase.signature);
          const signedBytes = buildDeviceAuthenticationSignedBytesV1(testCase.envelope);
          if (Buffer.from(signedBytes).toString("hex") !== testCase.signedBytesHex) {
            throw new Error("installed package differs from device vector " + testCase.id);
          }
          if (parseDeviceAuthenticationSignedBytesV1(signedBytes).proofKind !== testCase.id) {
            throw new Error("installed package cannot parse device vector " + testCase.id);
          }
          if (!verifyDeviceAuthenticationSignatureV1(
            deviceAuthentication.publicKey,
            testCase.signature,
            testCase.envelope,
          )) {
            throw new Error("installed package cannot verify device vector " + testCase.id);
          }
        }
        const authenticationMessage = {
          messageType: "proof-submission",
          protocolVersion: 1,
          challengeId: deviceAuthentication.envelopes[1].envelope.challengeId,
          deviceId: deviceAuthentication.envelopes[1].envelope.deviceId,
          keyId: deviceAuthentication.envelopes[1].envelope.keyId,
          bodyDigest: deviceAuthentication.envelopes[1].envelope.bodyDigest,
          signature: deviceAuthentication.envelopes[1].signature,
        };
        decodeDeviceAuthenticationTransportV1(
          new TextEncoder().encode(JSON.stringify(authenticationMessage)),
        );
        if (computeDeviceLifecycleKeyFingerprintV1(deviceLifecycle.proposedPublicKey) !== deviceLifecycle.proposedKeyFingerprint) {
          throw new Error("installed package derives a different lifecycle key fingerprint");
        }
        for (const testCase of deviceLifecycle.envelopes) {
          const signedBytes = buildDeviceLifecycleSignedBytesV1(testCase.envelope);
          if (Buffer.from(signedBytes).toString("hex") !== testCase.signedBytesHex) {
            throw new Error("installed package differs from lifecycle vector " + testCase.id);
          }
          const publicKey = testCase.envelope.proofKind === "device-key-rotation-authorize"
            ? deviceLifecycle.currentPublicKey
            : deviceLifecycle.proposedPublicKey;
          if (!verifyDeviceLifecycleSignatureV1(publicKey, testCase.signature, testCase.envelope)) {
            throw new Error("installed package cannot verify lifecycle vector " + testCase.id);
          }
        }
        const policySignedBytes = buildEffectivePolicySignedBytesV2(effectivePolicy.bundle);
        if (Buffer.from(policySignedBytes).toString("hex") !== effectivePolicy.signedEnvelope.signedBytesHex) {
          throw new Error("installed package differs from effective-policy vector");
        }
        if (!verifyEffectivePolicyBundleV2({
          instanceId: effectivePolicy.pinnedTrust.instanceId,
          deviceId: effectivePolicy.pinnedTrust.deviceId,
          signingKeyEpoch: effectivePolicy.pinnedTrust.policyKeyEpoch,
          policyRootPublicKey: effectivePolicy.pinnedTrust.policyRootPublicKey,
          policyRootFingerprint: effectivePolicy.pinnedTrust.policyRootFingerprint,
        }, effectivePolicy.bundle)) {
          throw new Error("installed package cannot verify effective-policy vector");
        }
        if (!verifyPolicyTrustBootstrapSignatureV2(effectivePolicy.bootstrap)) {
          throw new Error("installed package cannot verify policy bootstrap vector");
        }
        if (!verifyPolicyTrustTransitionV2(
          effectivePolicy.rootPublicKey,
          effectivePolicy.transition,
        )) {
          throw new Error("installed package cannot verify policy transition vector");
        }
        if (verifyEndpointUpdateManifestV1(endpointUpdate.manifest)) {
          throw new Error("installed package unexpectedly permits test-only endpoint update staging");
        }
        if (!verifyEndpointUpdateManifestTestVectorV1(endpointUpdate.manifest)) {
          throw new Error("installed package cannot verify endpoint update manifest vector");
        }
        if (verifyRollbackDirectiveV1(endpointUpdate.rollbackDirective)) {
          throw new Error("installed package unexpectedly permits test-only rollback staging");
        }
        if (!verifyRollbackDirectiveTestVectorV1(endpointUpdate.rollbackDirective)) {
          throw new Error("installed package cannot verify rollback directive vector");
        }
        const decodedOffer = decodeOperationV1(
          new TextEncoder().encode(JSON.stringify(operationOffer.offer)),
        );
        if (decodedOffer.schemaId !== operationOffer.offer.schemaId || !verifyOperationOfferDigestV1(operationOffer.offer)) {
          throw new Error("installed package cannot consume the operation offer vector");
        }
      `,
      path.join(root, "vectors", "brew-configuration-v2.json"),
      path.join(root, "vectors", "brew-configuration-v3.json"),
      path.join(root, "vectors", "valid", "device-facts-macos-v4.json"),
      path.join(root, "vectors", "device-facts-v4-cases.json"),
      path.join(root, "vectors", "valid", "device-facts-linux-v5.json"),
    ],
    { cwd: consumerDirectory, stdio: "inherit" },
  );

  if (findings.length > 0) {
    for (const finding of findings) {
      console.error(finding);
    }
    process.exitCode = 1;
  }
} finally {
  await rm(temporaryDirectory, { recursive: true, force: true });
  await rm(consumerDirectory, { recursive: true, force: true });
}

if (expectedPackageEntries.length === 0) {
  throw new Error("package artifact entry contract cannot be empty");
}
