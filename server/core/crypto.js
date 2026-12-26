/**
 * Sanad (سند) — Isomorphic Cryptographic Engine
 * Works identically in Node.js 20+, modern browsers, and Cloudflare Workers
 * using only the standard Web Crypto API (zero external dependencies).
 *
 * Prefers Ed25519 signatures (aligned with 2026 KYA trust chains);
 * falls back cleanly to ECDSA P-256 on older runtimes without WebCrypto Ed25519.
 */

const textEncoder = new TextEncoder();

export function utf8Encode(str) {
  return textEncoder.encode(str);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i += 1) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(arr).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < arr.length; i += 1) {
    bin += String.fromCharCode(arr[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64UrlDecode(segment) {
  const pad = segment.length % 4 === 0 ? '' : '='.repeat(4 - (segment.length % 4));
  const standard = segment.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return base64ToBytes(standard);
}

/**
 * Deterministic canonical JSON serialization with sorted object keys.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalStringify(item))).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${pairs.join(',')}}`;
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? utf8Encode(input) : utf8Encode(canonicalStringify(input));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(digest);
}

export function randomId(prefix = 'id') {
  const raw = new Uint8Array(8);
  globalThis.crypto.getRandomValues(raw);
  return `${prefix}_${bytesToHex(raw)}`;
}

async function computeKeyId(publicKeyJwk) {
  const hash = await sha256Hex(canonicalStringify(publicKeyJwk));
  return `snd_k_${hash.slice(0, 16)}`;
}

function getSignParams(algorithm) {
  if (algorithm === 'Ed25519') {
    return { name: 'Ed25519' };
  }
  return { name: 'ECDSA', hash: 'SHA-256' };
}

function getImportParams(algorithm) {
  if (algorithm === 'Ed25519') {
    return { name: 'Ed25519' };
  }
  return { name: 'ECDSA', namedCurve: 'P-256' };
}

/**
 * Generates an extractable signing keypair (Ed25519 preferred, ECDSA P-256 fallback).
 */
export async function generateSigningKeyPair() {
  const subtle = globalThis.crypto.subtle;
  let algorithm = 'Ed25519';
  let keyPair;
  try {
    keyPair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  } catch {
    algorithm = 'ECDSA-P256';
    keyPair = await subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
  }
  const publicKeyJwk = await subtle.exportKey('jwk', keyPair.publicKey);
  const privateKeyJwk = await subtle.exportKey('jwk', keyPair.privateKey);
  const keyId = await computeKeyId(publicKeyJwk);
  return {
    algorithm,
    keyId,
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicKeyJwk,
    privateKeyJwk,
  };
}

export async function importSigningKeyPair(serialized) {
  const subtle = globalThis.crypto.subtle;
  const algorithm = serialized.algorithm || 'Ed25519';
  const importParams = getImportParams(algorithm);
  const publicKey = await subtle.importKey('jwk', serialized.publicKeyJwk, importParams, true, ['verify']);
  const privateKey = await subtle.importKey('jwk', serialized.privateKeyJwk, importParams, true, ['sign']);
  const keyId = serialized.keyId || (await computeKeyId(serialized.publicKeyJwk));
  return {
    algorithm,
    keyId,
    publicKey,
    privateKey,
    publicKeyJwk: serialized.publicKeyJwk,
    privateKeyJwk: serialized.privateKeyJwk,
  };
}

export function serializeKeyPair(keyPair) {
  return {
    algorithm: keyPair.algorithm,
    keyId: keyPair.keyId,
    publicKeyJwk: keyPair.publicKeyJwk,
    privateKeyJwk: keyPair.privateKeyJwk,
  };
}

/**
 * Signs a canonical string or JSON object and returns signature metadata.
 */
export async function signPayload(payload, keyPair) {
  const canonical = typeof payload === 'string' ? payload : canonicalStringify(payload);
  const payloadHash = await sha256Hex(canonical);
  const sigBuffer = await globalThis.crypto.subtle.sign(
    getSignParams(keyPair.algorithm),
    keyPair.privateKey,
    utf8Encode(canonical)
  );
  return {
    algorithm: keyPair.algorithm,
    keyId: keyPair.keyId,
    payloadHash,
    signatureB64: bytesToBase64(sigBuffer),
  };
}

/**
 * Verifies a signature over a canonical string or JSON object using a JWK public key.
 */
export async function verifyPayload(payload, signatureB64, publicKeyJwk, algorithm = 'Ed25519') {
  try {
    const canonical = typeof payload === 'string' ? payload : canonicalStringify(payload);
    const publicKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      getImportParams(algorithm),
      true,
      ['verify']
    );
    return await globalThis.crypto.subtle.verify(
      getSignParams(algorithm),
      publicKey,
      base64ToBytes(signatureB64),
      utf8Encode(canonical)
    );
  } catch {
    return false;
  }
}

export function shortHash(hex, start = 8, end = 6) {
  if (!hex || hex.length <= start + end + 2) return hex || '';
  return `${hex.slice(0, start)}…${hex.slice(-end)}`;
}
