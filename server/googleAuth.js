/**
 * Sanad (سند) — Google Identity Services (OIDC ID Token) RS256 Verifier
 * Verifies Google ID tokens against Google's official public JWKS endpoint.
 * Zero secrets stored in code; requires only public GOOGLE_CLIENT_ID from env.
 */

import { base64UrlDecode } from './core/crypto.js';

const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const VALID_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);

let jwksCache = { keys: [], expiresAt: 0 };

function decodeJwtPart(segment) {
  const bytes = base64UrlDecode(segment);
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function fetchGoogleJwks(fetchImpl = fetch) {
  if (jwksCache.keys.length > 0 && Date.now() < jwksCache.expiresAt) {
    return jwksCache.keys;
  }
  const resp = await fetchImpl(GOOGLE_JWKS_URL);
  if (!resp.ok) {
    throw new Error(`Google JWKS fetch failed with status ${resp.status}`);
  }
  const data = await resp.json();
  const maxAgeMatch = String(resp.headers.get('cache-control') || '').match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  jwksCache = {
    keys: Array.isArray(data.keys) ? data.keys : [],
    expiresAt: Date.now() + ttlMs,
  };
  return jwksCache.keys;
}

export async function verifyGoogleIdToken(idToken, expectedClientId, { fetchImpl = fetch, overrideJwks = null } = {}) {
  if (!expectedClientId) {
    throw new Error('GOOGLE_CLIENT_ID is not configured on the server');
  }
  if (typeof idToken !== 'string') {
    throw new Error('Invalid ID token');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT structure');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJwtPart(headerB64);
  const payload = decodeJwtPart(payloadB64);

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported JWT algorithm or missing kid');
  }
  if (!VALID_ISSUERS.has(payload.iss)) {
    throw new Error('Invalid token issuer');
  }
  if (payload.aud !== expectedClientId) {
    throw new Error('Token audience mismatch');
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(payload.exp) || payload.exp <= nowSec) {
    throw new Error('Google ID token expired');
  }
  if (payload.email_verified !== true || !payload.email) {
    throw new Error('Google account email is not verified');
  }

  const keys = overrideJwks || (await fetchGoogleJwks(fetchImpl));
  const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) {
    throw new Error('Matching Google JWKS signing key not found');
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const signedBytes = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sigBytes = base64UrlDecode(sigB64);
  const valid = await globalThis.crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    cryptoKey,
    sigBytes,
    signedBytes
  );
  if (!valid) {
    throw new Error('Invalid RS256 signature on Google ID token');
  }

  return {
    sub: payload.sub,
    email: String(payload.email).toLowerCase(),
    name: payload.name || payload.email,
    picture: payload.picture || null,
    hostedDomain: payload.hd || null,
  };
}
