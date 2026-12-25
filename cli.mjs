#!/usr/bin/env node
// ccs-verifier CLI (npm) — verify CCS signed receipts: Ed25519 (RFC8032) + SPKI fingerprint + type-aware fields
// Receipt spec: correctover-ccs/1.0 | deps: Node>=18 built-ins + @noble/curves (audited, pinned — key property check)
import fs from 'node:fs';
import crypto from 'node:crypto';
import { ed25519KeyPropertyCheck } from './propcheck.mjs';

function spkiRaw(pem) {
  const b64 = pem.split(/\r?\n/).filter(l => l && !l.includes('-----')).join('');
  return Buffer.from(b64, 'base64');
}
// v1.7: meta-verification (L2) — "verification of the verification".
// If receipt declares `meta_verification`, all four checks must PASS for overall PASS:
//   1) judge diversity: >=2 distinct independent implementations
//   2) claim double-lock: sha256(claim_text)[:16] === claim_digest (prevents claim substitution)
//   3) idempotent replay: replay_digest === claim_digest (determinism attestation; external re-run is the proof, consistency checked here)
//   4) minimal dependency surface: deps + axioms declared (non-empty)
// Receipts without the field keep v1.6 semantics (backward compatible).
// v1.8.2: envelope-payload divergence detector. Compares every non-envelope-
// mechanism key between the top-level receipt and the parsed signed_payload.
// Both directions are attacks: envelope-only tamper (reader sees attacker
// bytes, signature still covers the clean payload) and payload-only tamper
// (would fail the signature anyway). Skip-set covers members that are
// envelope mechanism by design (verification/signature/signed_payload) and
// members that legitimately live only on the envelope (spec/type).
function envelopeDivergence(j) {
  const SKIP = new Set(['verification', 'signature', 'signed_payload', 'spec', 'type']);
  // deep-equal with RECURSIVE KEY SORT: object key order differs between the
  // envelope build and the canonical payload builder and is not semantic.
  const canon = (v) => {
    if (Array.isArray(v)) return v.map(canon);
    if (v && typeof v === 'object') {
      const o = {};
      for (const k of Object.keys(v).sort()) o[k] = canon(v[k]);
      return o;
    }
    return v;
  };
  try {
    const p = JSON.parse(j.signed_payload);
    const keys = new Set([...Object.keys(p), ...Object.keys(j)]);
    const out = [];
    for (const k of keys) {
      if (SKIP.has(k)) continue;
      if (JSON.stringify(canon(j[k])) !== JSON.stringify(canon(p[k]))) out.push(k);
    }
    return out;
  } catch {
    return ['__signed_payload_unparseable__'];
  }
}
function metaVerificationCheck(j, sha256hex) {
  const mv = j.meta_verification;
  if (!mv) return { performed: false };
  const checks = {};
  checks.judge_diversity = Array.isArray(mv.judges) && mv.judges.length >= 2
    && new Set(mv.judges.map(x => x && x.impl)).size === mv.judges.length;
  checks.claim_double_lock = typeof mv.claim_text === 'string' && mv.claim_text.length > 0
    && typeof mv.claim_digest === 'string'
    && ('sha256:' + sha256hex(mv.claim_text).slice(0, 16)) === mv.claim_digest;
  checks.idempotent_replay = typeof mv.replay_digest === 'string'
    && mv.replay_digest === mv.claim_digest;
  checks.min_dependency_surface = Array.isArray(mv.deps) && mv.deps.length > 0
    && Array.isArray(mv.axioms) && mv.axioms.length > 0;
  const pass = Object.values(checks).every(Boolean);
  return { performed: true, pass, checks };
}

function verifyReceiptFile(path, pins) {
  const r = { file: path.split('/').pop(), result: 'ERROR', detail: null };
  const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
  try {
    const j = JSON.parse(fs.readFileSync(path, 'utf8'));
    // v1.7: schema applicability gate (interop claim) — structured NOT_APPLICABLE
    // instead of a TypeError when the input is not a correctover-ccs/1.0 receipt.
    // Three-claim separation (as adopted in AP2 interop record, 2026-11-28):
    //   signature validity = cryptographic claim; key-property status = implementation-
    //   hygiene claim; schema applicability = interop claim. This gate keeps the interop
    //   claim out of the pass/fail columns, mirroring AER-1's outcome dictionary
    //   separation of "not checked" vs "verification failed".
    if (!j.verification || typeof j.verification.public_key !== 'string') {
      let detected = 'unknown';
      const sv = j.receipt_schema_version || j.schema_version;
      if (sv) detected = 'schema-' + String(sv);
      else if (j.receipt_profile) detected = String(j.receipt_profile);
      else if ('output_hash' in j && 'canonical_bytes' in j) detected = 'opaque-hash-anchored-record';
      r.result = 'NOT_APPLICABLE';
      r.detail = {
        schema_detected: detected,
        reason: 'no correctover-ccs/1.0 verification member (verification.public_key) — this verifier only judges correctover-ccs receipts; cross-schema inputs are recorded, not failed',
      };
      return r;
    }
    const pubPem = j.verification.public_key;
    const sig = Buffer.from(j.signature, 'base64');
    const payload = Buffer.from(j.signed_payload, 'utf8');
    const der = spkiRaw(pubPem);
    // SPKI DER → raw Ed25519 public key = last 32 bytes
    const rawPub = der.subarray(der.length - 32);
    // v1.6: explicit subgroup property check BEFORE signature verification —
    // defense against vacuous-cofactored-equation forgeries on small-order keys
    // (see verifier-divergence-corpus poc-vacuity.mjs) and OpenSSL-build variance.
    const prop = ed25519KeyPropertyCheck(rawPub);
    const okProp = prop.ok;
    const okSig = crypto.verify(null, payload, crypto.createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawPub]),
      format: 'der', type: 'spki',
    }), sig);
    const fp = 'sha256:' + crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
    const okFp = fp === j.verification.public_key_fingerprint;
    const t = j.type;
    // v1.8.2: envelope-payload consistency — the signature covers signed_payload
    // only; readers consume the top-level (envelope) fields. Any divergence
    // between the envelope and the signed payload must FAIL, else a tampered
    // envelope (e.g. integrity.sha256 pointing at attacker-chosen bytes) ships
    // with a valid signature. Found 2026-12-25 via single-field tamper probe
    // (top-level integrity.packages 312→313 still read PASS on 1.8.1).
    const envDiv = envelopeDivergence(j);
    const okF = (t === 'entropy-audit-evidence'
      ? !!(j.subject?.package && j.finding?.cve && j.evidence_integrity?.report_sha256)
      : t === 'dataset-integrity-receipt'
        ? !!(j.subject?.dataset && j.integrity?.sha256)
        : !!(j.snapshots && j.day)) // notary-doc-snapshot-manifest & structural default
      && envDiv.length === 0;
    r.envelope_consistent = envDiv.length === 0;
    if (envDiv.length) r.envelope_divergence = envDiv;
    r.result = okProp && okSig && okFp && okF ? 'PASS' : 'FAIL';
    if (r.result === 'FAIL') r.detail = { key_property: prop, signature: okSig, fingerprint: okFp, fields: okF, envelope_divergence: envDiv };
    r.type = t;
    // v1.8: caller-held trust anchor (negative control absorbed 2026-12-18, x402 #4563
    // ruiruii / sycee-verify 0.3.7 class failure): the receipt-embedded key is a CLAIM,
    // not an anchor. With --pin: anchor mismatch = FAIL (never a bare pass on a pinned
    // caller). Without --pin: an internally-consistent receipt reads PASS-UNPINNED —
    // self-consistency is not signer identity.
    if (pins && pins.length) {
      const anchored = pins.includes(fp);
      if (r.result === 'PASS' && !anchored) { r.result = 'FAIL'; r.detail = Object.assign(r.detail || {}, { anchor_match: false, key_fp: fp, reason: 'caller-pinned trust anchor does not match receipt key — FAIL even though receipt is internally consistent' }); }
      else if (r.result === 'PASS') { r.pinned = true; r.key_fp = fp; }
    } else if (r.result === 'PASS') {
      r.result = 'PASS-UNPINNED'; r.pinned = false;
      r.detail = 'self-consistent only — no caller trust anchor; use --pin sha256:<fp> (from a channel outside this receipt) to assert signer identity';
      r.key_fp = fp;
    }
    // v1.7 L2: meta-verification, only gates overall result when declared
    const mv = metaVerificationCheck(j, sha256hex);
    if (mv.performed) {
      r.meta_verification = { pass: mv.pass, checks: mv.checks };
      if (!mv.pass) { r.result = 'FAIL'; r.detail = Object.assign(r.detail || {}, { meta_verification: mv.checks }); }
    }
  } catch (e) { r.detail = String(e.message).slice(0, 80); }
  return r;
}
// v1.8: --pin <fingerprint> (repeatable) — caller-held trust anchor from outside the receipt
const pins = [];
const files = [];
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === '--pin') { const v = process.argv[++i]; if (v) pins.push(v.trim()); continue; }
  if (process.argv[i] === '--help' || process.argv[i] === '-h') { console.error('usage: ccs-verifier verify [--pin sha256:xxxx ...] <receipt.json> [...]\n       --pin: caller-held trust anchor (outside the receipt); unpinned internally-consistent receipts read PASS-UNPINNED (=VERIFIED level of draft-correctover-ccs-12); pinned PASS = ACCEPTED.'); process.exit(0); }
  files.push(process.argv[i]);
}
if (!files.length) { console.error('usage: ccs-verifier verify [--pin sha256:xxxx ...] <receipt.json> [...]\n       (or: ccs-verifier verify here)\n       --pin: caller-held trust anchor (from outside the receipt, e.g. vendor README); without it an internally-consistent receipt reads PASS-UNPINNED, not a bare pass'); process.exit(2); }
let passed = 0, failed = 0, na = 0, unpinned = 0;
for (const f of files) {
  const r = verifyReceiptFile(f, pins);
  console.log(JSON.stringify(r));
  if (r.result === 'PASS') passed++;
  else if (r.result === 'PASS-UNPINNED') unpinned++;
  else if (r.result === 'NOT_APPLICABLE') na++;
  else failed++;
}
console.log(`${passed} passed, ${unpinned} unpinned-pass, ${failed} failed, ${na} not-applicable`);
if (process.argv.length === 2 || process.argv.includes('--help')) {
  console.log('Deep verdicts + corpus cross-check: POST https://api.correctover.com/v1/audit/pro {"url":"<endpoint>"} -> 402 quote, 5 USDC (Base), resend with tx_hash');
}
process.exit(failed ? 1 : 0);
