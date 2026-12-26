/**
 * Sanad (سند) — Server-Side Tamper-Evident Append-Only Vault Logic
 * Each record links to the previous SHA-256 hash and is signed by the server Ed25519 key.
 */

import { sha256Hex, signPayload, verifyPayload, canonicalStringify } from './crypto.js';

export const GENESIS_HASH = '0'.repeat(64);

export async function createVaultEntry({ seq, prevHash, eventType, payload, actor, keyPair, timestamp }) {
  const ts = timestamp || new Date().toISOString();
  const body = {
    seq,
    prevHash: prevHash || GENESIS_HASH,
    eventType,
    actor,
    payload,
    timestamp: ts,
  };
  const entryHash = await sha256Hex(canonicalStringify(body));
  const sig = await signPayload(
    { seq, prevHash: body.prevHash, entryHash, eventType, timestamp: ts },
    keyPair
  );
  return {
    ...body,
    entryHash,
    algorithm: sig.algorithm,
    keyId: sig.keyId,
    signatureB64: sig.signatureB64,
    publicKeyJwk: keyPair.publicKeyJwk,
  };
}

/**
 * Verifies full cryptographic chain integrity from genesis to head.
 * Returns { valid, checkedCount, brokenAtSeq, reason }.
 */
export async function verifyVaultChain(entries) {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `Broken hash link at seq ${entry.seq}: prevHash mismatch`,
      };
    }
    const recomputedHash = await sha256Hex(
      canonicalStringify({
        seq: entry.seq,
        prevHash: entry.prevHash,
        eventType: entry.eventType,
        actor: entry.actor,
        payload: entry.payload,
        timestamp: entry.timestamp,
      })
    );
    if (recomputedHash !== entry.entryHash) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `Payload tampered at seq ${entry.seq}: entryHash mismatch`,
      };
    }
    const sigValid = await verifyPayload(
      {
        seq: entry.seq,
        prevHash: entry.prevHash,
        entryHash: entry.entryHash,
        eventType: entry.eventType,
        timestamp: entry.timestamp,
      },
      entry.signatureB64,
      entry.publicKeyJwk,
      entry.algorithm || 'Ed25519'
    );
    if (!sigValid) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `Invalid cryptographic signature at seq ${entry.seq}`,
      };
    }
    expectedPrev = entry.entryHash;
  }
  return {
    valid: true,
    checkedCount: entries.length,
    brokenAtSeq: null,
    headHash: entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_HASH,
    reason: null,
  };
}
