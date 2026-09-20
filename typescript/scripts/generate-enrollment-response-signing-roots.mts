import { createHash, ECDH } from "node:crypto";

type Json = Record<string, unknown>;
type Eligibility = "production" | "test-only";
type SigningRoot = {
  readonly epoch: number;
  readonly eligibility: Eligibility;
  readonly publicKey: string;
};

const ELIGIBILITIES: readonly Eligibility[] = ["production", "test-only"];

function requireNumber(source: Json, name: string): number {
  const value = source[name];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error(
      `enrollment response signing limit ${name} must be a non-negative safe integer`,
    );
  return value;
}

function requireExactKeys(source: Json, fields: readonly string[], label: string): void {
  const keys = Object.keys(source);
  if (keys.length !== fields.length || !fields.every((field) => keys.includes(field)))
    throw new Error(`unsupported enrollment response signing ${label} keys`);
}

// One record is exactly (epoch, eligibility, publicKey) and nothing else.
//
// The absent members are the whole point of the file. There is no `expiresAt`,
// no `retiredAt`, no `status`, no `revoked`, no `source` and no fetch locator,
// because every one of those would be a way for something outside the signed
// product package to change what the root helper trusts. Packet A r2:86 is
// explicit that "an online response can never install or replace trust", so the
// artifact that carries trust is a closed compiled-in list with no lifecycle
// member for a response to drive. Retirement is parked (r2:94) and therefore
// has no representation here either -- a `retired` flag is exactly the
// online-replaceable shape, and the same clause that parks retirement is what
// makes predecessor accumulation an accepted bounded cost rather than a defect.
function requireSigningRoot(
  value: unknown,
  maximumEpoch: number,
  publicKeyBytes: number,
): SigningRoot {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error("unsupported enrollment response signing root");
  const root = value as Json;
  requireExactKeys(root, ["epoch", "eligibility", "publicKey"], "root");
  const { epoch, eligibility, publicKey } = root;
  if (
    typeof epoch !== "number" ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1 ||
    epoch > maximumEpoch
  )
    throw new Error("unsupported enrollment response signing root epoch");
  if (eligibility !== "production" && eligibility !== "test-only")
    throw new Error("unsupported enrollment response signing root eligibility");
  if (typeof publicKey !== "string" || !/^[A-Za-z0-9_-]+$/u.test(publicKey))
    throw new Error("unsupported enrollment response signing root public key");
  const decoded = Buffer.from(publicKey, "base64url");
  if (
    decoded.byteLength !== publicKeyBytes ||
    decoded[0] !== 4 ||
    decoded.toString("base64url") !== publicKey
  )
    throw new Error("unsupported enrollment response signing root public key");
  try {
    const converted = ECDH.convertKey(decoded, "prime256v1", undefined, undefined, "uncompressed");
    if (!Buffer.from(converted).equals(decoded))
      throw new Error("unsupported enrollment response signing root public key");
  } catch {
    throw new Error("unsupported enrollment response signing root public key");
  }
  return { epoch, eligibility, publicKey };
}

// `active` and `overlap` are the same retention shape the endpoint-update trust
// roots already use: current pins plus retained predecessors. The difference is
// that these pins are ordered, because the wire names an epoch integer rather
// than a string id (r2:37), so "predecessor" is a fact the generator can check
// instead of a convention a human has to hold.
//
// The union is monotonic by construction. A pin demoted out of `active` moves
// into `overlap`; it is never deleted, because the helper's durable store is a
// union that never replaces (r2:92) and an epoch that disappeared from the
// package would still be the sole trust of an intact offline helper (r2:96).
function requireRole(
  value: unknown,
  maximumEpoch: number,
  publicKeyBytes: number,
): { readonly active: readonly SigningRoot[]; readonly overlap: readonly SigningRoot[] } {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error("unsupported enrollment response signing roots");
  const source = value as Json;
  requireExactKeys(source, ["active", "overlap"], "role");
  if (!Array.isArray(source.active) || !Array.isArray(source.overlap))
    throw new Error("unsupported enrollment response signing roots");

  // `active` may be empty, and that is a deliberate divergence from the
  // endpoint-update precedent, which requires a non-empty active list. No
  // enrollment-response signer is provisioned: r2:86 says in terms that "actual
  // signer/key provisioning is not claimed by this design". Minting a pin here
  // whose private half nobody holds would assert a provisioning that has not
  // happened, and -- because retirement is parked -- that dead pin could never
  // be removed from any helper store that had already unioned it in. An empty
  // set is the fail-closed state: the helper can build no non-empty
  // `trustedResponseSigningEpochs`, so it constructs no prepare request at all.
  // Provisioning is a human release operation, exactly as production promotion
  // is for the endpoint-update roots.
  const active = source.active.map((root) =>
    requireSigningRoot(root, maximumEpoch, publicKeyBytes),
  );
  const overlap = source.overlap.map((root) =>
    requireSigningRoot(root, maximumEpoch, publicKeyBytes),
  );

  // At most one active epoch per eligibility. Two would make "the active epoch
  // for this variant" ambiguous, and the server's default-epoch transition
  // selects on exactly that. This mirrors the endpoint-update rule rather than
  // `policy_signing_roots`, whose single-active-across-everything constraint is
  // the shape A122-S1 blocked (r2:161 note 2).
  const activeEligibilities = active.map((root) => root.eligibility);
  if (new Set(activeEligibilities).size !== activeEligibilities.length)
    throw new Error("duplicate active enrollment response signing root eligibility");

  const roots = [...active, ...overlap];
  if (new Set(roots.map((root) => root.epoch)).size !== roots.length)
    throw new Error("duplicate enrollment response signing root epoch");
  // One key per epoch, never one key across two epochs. A shared key would mean
  // retiring an epoch retires nothing, which silently defeats the retention
  // accounting the future retirement operation has to do.
  if (new Set(roots.map((root) => root.publicKey)).size !== roots.length)
    throw new Error("duplicate enrollment response signing root public key");

  // Monotonic ordering: within one eligibility, the active epoch outranks every
  // retained predecessor. Without this an "overlap" entry could carry a higher
  // epoch than the active one, and the strictly decreasing declaration array
  // below would put a predecessor ahead of the current pin in helper preference
  // order -- a downgrade built into the package rather than forced on the wire.
  for (const eligibility of ELIGIBILITIES) {
    const activeEpochs = active
      .filter((root) => root.eligibility === eligibility)
      .map((root) => root.epoch);
    const overlapEpochs = overlap
      .filter((root) => root.eligibility === eligibility)
      .map((root) => root.epoch);
    if (activeEpochs.some((epoch) => overlapEpochs.some((predecessor) => predecessor >= epoch)))
      throw new Error("enrollment response signing overlap epoch must precede its active epoch");
  }

  return { active, overlap };
}

// The enrollment-response key set is dedicated (r2:86). Sharing a point with the
// endpoint-update roots would let a release-signing key authenticate an
// enrollment disposition, so the overlap is refused here rather than left to
// review. Only the public points are compared; the two files never share one.
function requireDedicatedKeys(roots: readonly SigningRoot[], endpointUpdateTrustRoots: Json): void {
  const official = endpointUpdateTrustRoots.official as Json | undefined;
  if (typeof official !== "object" || official === null)
    throw new Error("unsupported endpoint update trust roots for dedication check");
  const foreign = new Set<string>();
  for (const role of Object.values(official)) {
    const lineages = role as Json;
    for (const list of [lineages.active, lineages.overlap]) {
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        const key = (entry as Json).publicKey;
        if (typeof key === "string") foreign.add(key);
      }
    }
  }
  if (roots.some((root) => foreign.has(root.publicKey)))
    throw new Error("enrollment response signing root public key must not be an update trust root");
}

function swiftRoot(root: SigningRoot): string {
  return `EnrollmentResponseSigningRootV1(epoch: ${root.epoch}, eligibility: ${JSON.stringify(root.eligibility)}, publicKey: ${JSON.stringify(root.publicKey)})`;
}
function goRoot(root: SigningRoot): string {
  return `{Epoch: ${root.epoch}, Eligibility: ${JSON.stringify(root.eligibility)}, PublicKey: ${JSON.stringify(root.publicKey)}}`;
}

// The declaration list a root helper filters to its build variant. Emitted
// strictly decreasing so the helper cannot get `trustedResponseSigningEpochs`
// preference order wrong by reading the file in document order: r2:37 requires
// "strictly decreasing in helper preference order", and the array is inside the
// device signature, so an order mistake is an authenticated one.
function declarationOrder(
  roots: readonly SigningRoot[],
  eligibility: Eligibility,
): readonly SigningRoot[] {
  return roots
    .filter((root) => root.eligibility === eligibility)
    .toSorted((left, right) => right.epoch - left.epoch);
}

export function renderEnrollmentResponseSigningRootsBindings(
  signingRoots: Json,
  limits: Json,
  endpointUpdateTrustRoots: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  requireExactKeys(signingRoots, ["formatVersion", "official"], "document");
  if (signingRoots.formatVersion !== 1)
    throw new Error("unsupported enrollment response signing roots format version");
  const official = signingRoots.official as Json | undefined;
  if (typeof official !== "object" || official === null || Array.isArray(official))
    throw new Error("unsupported enrollment response signing roots");
  requireExactKeys(official, ["enrollmentResponse"], "official");

  // The epoch ceiling and the point size are the pre-authorised enrollment
  // family's existing bounds, read from the limits file that already owns them.
  // No new numeric bound is introduced: r2:37 says "no new unowned numeric limit
  // is invented", and `PreauthorisedEnrollmentProtocolV2.maximumEpoch` derives
  // from this same `maximumSafeInteger`.
  const maximumEpoch = requireNumber(limits, "maximumSafeInteger");
  const publicKeyBytes = requireNumber(limits, "publicKeyBytes");
  const role = requireRole(official.enrollmentResponse, maximumEpoch, publicKeyBytes);
  const roots = [...role.active, ...role.overlap];
  requireDedicatedKeys(roots, endpointUpdateTrustRoots);

  const production = declarationOrder(roots, "production");
  const testOnly = declarationOrder(roots, "test-only");
  const fingerprint = createHash("sha256")
    .update(JSON.stringify(signingRoots))
    .update(JSON.stringify({ maximumEpoch, publicKeyBytes }))
    .digest("hex");

  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-enrollment-response-signing-roots.mts. Do not edit.
// source-fingerprint: ${fingerprint}

const deepFreeze = <T>(value: T): T => {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
};

export interface EnrollmentResponseSigningRootV1 { readonly epoch: number; readonly eligibility: "production" | "test-only"; readonly publicKey: string; }
export const enrollmentResponseSigningRootsDocumentV1 = deepFreeze(${JSON.stringify(signingRoots, null, 2)} as const);
export const enrollmentResponseSigningActiveRootsV1: readonly EnrollmentResponseSigningRootV1[] = deepFreeze(${JSON.stringify(role.active)} as const);
export const enrollmentResponseSigningOverlapRootsV1: readonly EnrollmentResponseSigningRootV1[] = deepFreeze(${JSON.stringify(role.overlap)} as const);
export const enrollmentResponseSigningProductionRootsV1: readonly EnrollmentResponseSigningRootV1[] = deepFreeze(${JSON.stringify(production)} as const);
export const enrollmentResponseSigningTestOnlyRootsV1: readonly EnrollmentResponseSigningRootV1[] = deepFreeze(${JSON.stringify(testOnly)} as const);
`;

  const swift = `// Generated by typescript/scripts/generate-enrollment-response-signing-roots.mts. Do not edit.
// source-fingerprint: ${fingerprint}
import Foundation

/// One package-authenticated enrollment-response verification pin.
///
/// These keys are dedicated: they share no key, epoch space or verifier with
/// \`EndpointUpdateTrustRootsV1\` or with policy trust. The set is compiled into the
/// signed product package, which is what makes it package-authenticated; nothing
/// received over a connection can add to it or replace it.
public struct EnrollmentResponseSigningRootV1: Equatable, Sendable {
  public let epoch: UInt64
  public let eligibility: String
  public let publicKey: String

  public init(epoch: UInt64, eligibility: String, publicKey: String) {
    self.epoch = epoch
    self.eligibility = eligibility
    self.publicKey = publicKey
  }
}

/// The compiled-in pin set.
///
/// \`activeRoots\` are the current pins and \`overlapRoots\` the retained
/// predecessors. The helper's durable store unions this set with what it already
/// holds and never replaces, so a predecessor stays trusted for as long as any
/// helper-local binding may still reference it. Retirement is parked, so the
/// union only ever grows; that is an accepted bounded key-retention cost.
///
/// \`productionRoots\` and \`testOnlyRoots\` are the variant-scoped declaration
/// lists, already strictly decreasing by epoch, which is the order the prepare
/// request's epoch array must be built in. A build filters to its own variant: a
/// test-variant signer can never authenticate a production response.
///
/// No constant here names "the" active root. Once two variants coexist, a
/// constant that looks like one is how a build trusts the wrong key.
public enum EnrollmentResponseSigningRootsV1 {
  public static let formatVersion: UInt64 = 1
  public static let activeRoots: [EnrollmentResponseSigningRootV1] = [${role.active.map(swiftRoot).join(", ")}]
  public static let overlapRoots: [EnrollmentResponseSigningRootV1] = [${role.overlap.map(swiftRoot).join(", ")}]
  public static let productionRoots: [EnrollmentResponseSigningRootV1] = [${production.map(swiftRoot).join(", ")}]
  public static let testOnlyRoots: [EnrollmentResponseSigningRootV1] = [${testOnly.map(swiftRoot).join(", ")}]
}
`;

  const go = `// Code generated by typescript/scripts/generate-enrollment-response-signing-roots.mts. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

// Package enrollmentresponsetrust carries the dedicated, package-authenticated
// enrollment-response verification pins. It shares no key, epoch space or
// verifier with the endpoint update trust roots or with policy trust, and it
// carries no lifecycle member, so nothing received over a connection can install
// or replace trust.
package enrollmentresponsetrust

const EnrollmentResponseSigningRootsV1FormatVersion uint64 = 1

type EnrollmentResponseSigningRootV1 struct {
	Epoch uint64
	Eligibility string
	PublicKey string
}

var activeRootsV1 = []EnrollmentResponseSigningRootV1{${role.active.map(goRoot).join(", ")}}
var overlapRootsV1 = []EnrollmentResponseSigningRootV1{${role.overlap.map(goRoot).join(", ")}}
var productionRootsV1 = []EnrollmentResponseSigningRootV1{${production.map(goRoot).join(", ")}}
var testOnlyRootsV1 = []EnrollmentResponseSigningRootV1{${testOnly.map(goRoot).join(", ")}}

// ActiveRootsV1 returns the current pins.
func ActiveRootsV1() []EnrollmentResponseSigningRootV1 { return append([]EnrollmentResponseSigningRootV1(nil), activeRootsV1...) }

// OverlapRootsV1 returns the retained predecessor pins.
func OverlapRootsV1() []EnrollmentResponseSigningRootV1 { return append([]EnrollmentResponseSigningRootV1(nil), overlapRootsV1...) }

// ProductionRootsV1 returns the production-variant pins, strictly decreasing by epoch.
func ProductionRootsV1() []EnrollmentResponseSigningRootV1 { return append([]EnrollmentResponseSigningRootV1(nil), productionRootsV1...) }

// TestOnlyRootsV1 returns the test-variant pins, strictly decreasing by epoch.
func TestOnlyRootsV1() []EnrollmentResponseSigningRootV1 { return append([]EnrollmentResponseSigningRootV1(nil), testOnlyRootsV1...) }
`;

  return { typescript, swift, go };
}
