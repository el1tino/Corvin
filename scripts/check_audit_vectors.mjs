#!/usr/bin/env node
// A second implementation of Corvin's audit format 3, in JavaScript (brief
// item M1). It shares no code with the Python one: it rebuilds each record
// from the documented layout (app/audit/hashing.py), canonicalizes it with
// RFC 8785 and checks the hashes and the checkpoint signature against
//
//   tests/fixtures/rfc8785/         the RFC 8785 reference vectors
//   tests/fixtures/audit_vectors.json  Corvin's own format 3 vectors
//
// Node 20 or later, no packages. Exit code 0: PASS. 1: a mismatch (printed).
//
//   node scripts/check_audit_vectors.mjs

import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(ROOT, "tests", "fixtures");

if (Number(process.versions.node.split(".")[0]) < 20) {
  console.log(`FAIL: Node ${process.versions.node} is too old; this check needs Node 20 or later`);
  process.exit(1);
}

// RFC 8785. JSON.stringify already writes strings and numbers the way the
// RFC asks (it is defined in terms of ECMAScript); the rest is sorting keys
// by UTF-16 code units, which is how JavaScript compares strings.
function jcs(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`${value} cannot be written`);
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    if (!value.isWellFormed()) throw new Error("a lone surrogate");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${jcs(k)}:${jcs(value[k])}`).join(",")}}`;
  }
  throw new Error(`${typeof value} is not a JSON value`);
}

const sha256 = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const failures = [];
const check = (ok, what) => {
  if (!ok) failures.push(what);
};

// 1. The RFC 8785 reference vectors: exact bytes.
const rfc = join(FIXTURES, "rfc8785");
const names = readdirSync(join(rfc, "input")).filter((n) => n.endsWith(".json"));
for (const name of names) {
  const input = JSON.parse(readFileSync(join(rfc, "input", name), "utf8"));
  const expected = readFileSync(join(rfc, "output", name));
  check(Buffer.from(jcs(input), "utf8").equals(expected), `RFC 8785 vector ${name}`);
}

// 2. RFC 8785 Appendix B number samples.
const { samples } = JSON.parse(readFileSync(join(rfc, "numbers.json"), "utf8"));
for (const { ieee754, expected } of samples) {
  const value = Buffer.from(ieee754, "hex").readDoubleBE(0);
  let written = null;
  try {
    written = jcs(value);
  } catch {
    written = null;
  }
  check(written === expected, `number ${ieee754}: wrote ${written}, expected ${expected}`);
}

// 3. Corvin format 3 events, rebuilt from their fields and chained.
const vectors = JSON.parse(readFileSync(join(FIXTURES, "audit_vectors.json"), "utf8"));
let previous = vectors.genesis_hash;
for (const event of vectors.events) {
  const body = jcs({
    format: "corvin-audit/3",
    hash_alg: event.hash_alg,
    seq: event.seq,
    event_type: event.event_type,
    created_at: event.created_at,
    incident_id: event.incident_id,
    actor_id: event.actor_id,
    actor_label: event.actor_label,
    summary: event.summary,
    payload: event.payload,
    salt: event.salt,
  });
  check(event.hash_version === 3 && event.hash_alg === "sha-256", `event ${event.seq}: format and algorithm`);
  check(body === event.canonical_body, `event ${event.seq}: canonical body`);
  check(sha256(body) === event.body_hash, `event ${event.seq}: body hash`);
  check(event.prev_hash === previous, `event ${event.seq}: link to the event before it`);
  const link = jcs({
    format: "corvin-audit-link/3",
    hash_alg: event.hash_alg,
    prev_hash: previous,
    seq: event.seq,
    body_hash: sha256(body),
  });
  check(link === event.canonical_link, `event ${event.seq}: canonical link`);
  check(sha256(link) === event.hash, `event ${event.seq}: chain hash`);
  previous = event.hash;
}

// 4. The format 2 checkpoint: Ed25519 over the RFC 8785 form of its signed fields.
const { checkpoint, public_key: publicKey, signed_message: signedMessage } = vectors.checkpoint;
const fields = ["format", "seq", "hash", "events", "issued_at", "key_id", "sig_alg", "hash_alg"];
const message = jcs(Object.fromEntries(fields.map((f) => [f, checkpoint[f]])));
check(checkpoint.format === "corvin-audit-checkpoint/2", "checkpoint format");
check(checkpoint.sig_alg === "ed25519" && checkpoint.hash_alg === "sha-256", "checkpoint algorithms");
check(message === signedMessage, "checkpoint signed message");
check(checkpoint.hash === previous && checkpoint.seq === vectors.events.length, "checkpoint covers the chain");
const signedBy = (publicKey, text, signature) => {
  const key = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(publicKey, "base64").toString("base64url") },
    format: "jwk",
  });
  return verify(null, Buffer.from(text, "utf8"), key, Buffer.from(signature, "base64"));
};
check(signedBy(publicKey, message, checkpoint.signature), "checkpoint signature");

// 5. The export manifest (brief item M5): the same, over what an incident's export holds.
const { manifest, public_key: manifestKey, signed_message: manifestMessage } = vectors.manifest;
const manifestFields = [
  "format", "scope", "incident_id", "events", "last_seq", "chain_seq",
  "chain_hash", "hash_alg", "issued_at", "key_id", "sig_alg",
];
const statement = jcs(Object.fromEntries(manifestFields.map((f) => [f, manifest[f]])));
const included = vectors.events.filter((e) => e.incident_id === manifest.incident_id);
check(manifest.format === "corvin-export-manifest/1", "manifest format");
check(manifest.sig_alg === "ed25519" && manifest.hash_alg === "sha-256", "manifest algorithms");
check(statement === manifestMessage, "manifest signed message");
check(manifest.events === included.length && manifest.last_seq === included.at(-1).seq, "manifest counts");
check(manifest.chain_hash === previous && manifest.chain_seq === vectors.events.length, "manifest chain end");
check(signedBy(manifestKey, statement, manifest.signature), "manifest signature");

if (failures.length) {
  console.log(`FAIL: ${failures.length} mismatch(es)`);
  for (const failure of failures) console.log(`  ${failure}`);
  process.exit(1);
}
console.log(
  `PASS: ${names.length} RFC 8785 vectors, ${samples.length} number samples, ` +
    `${vectors.events.length} format 3 events, 1 checkpoint and 1 export manifest agree with the JavaScript implementation.`,
);
