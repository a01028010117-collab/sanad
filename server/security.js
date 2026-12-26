/**
 * Sanad (سند) — Server-Side Security Primitives
 * Zero external dependencies — built purely on Node.js 22 native crypto & standards.
 */

import crypto from 'node:crypto';

// --- Password Hashing (scrypt + random per-user salt + timingSafeEqual) ---
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P }).toString('hex');
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];
  if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p) || !salt || !expectedHex) {
    return false;
  }
  try {
    const derived = crypto.scryptSync(password, salt, KEY_LEN, { N: n, r, p });
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function isStrongPassword(password) {
  if (typeof password !== 'string' || password.length < 10 || password.length > 128) return false;
  return /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password) && /[^A-Za-z0-9]/.test(password);
}

// --- Opaque Tokens & Constant-Time Compare ---
export function generateOpaqueToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256Token(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// --- RFC 6238 TOTP MFA (Zero-Dependency) ---
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20) {
  const buf = crypto.randomBytes(bytes);
  let bits = '';
  for (const byte of buf) {
    bits += byte.toString(2).padStart(8, '0');
  }
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) {
    out += BASE32_ALPHABET[parseInt(bits.slice(i, i + 5), 2)];
  }
  return out;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    bits += BASE32_ALPHABET.indexOf(ch).toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function computeTotpCode(secretBase32, counter) {
  const key = base32Decode(secretBase32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac.readUInt32BE(offset) & 0x7fffffff) % 1000000);
  return String(code).padStart(6, '0');
}

export function verifyTotpCode(secretBase32, code, nowMs = Date.now(), windowSteps = 1) {
  if (!secretBase32 || !/^\d{6}$/.test(String(code || ''))) return false;
  const counter = Math.floor(nowMs / 30000);
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = computeTotpCode(secretBase32, counter + delta);
    if (safeEqual(candidate, String(code))) return true;
  }
  return false;
}

// --- Client Context Attestation (HMAC nonce bound to Origin + timestamp) ---
export function createAttestationToken(origin, secret, ttlSeconds = 900) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = crypto.randomBytes(12).toString('base64url');
  const payload = `${origin || 'same-origin'}|${exp}|${nonce}`;
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return Buffer.from(`${payload}|${sig}`).toString('base64url');
}

export function verifyAttestationToken(token, origin, secret) {
  if (!token || typeof token !== 'string') return false;
  try {
    const decoded = Buffer.from(token, 'base64url').toString('utf8');
    const parts = decoded.split('|');
    if (parts.length !== 4) return false;
    const [tokOrigin, expStr, nonce, sig] = parts;
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
    const expectedOrigin = origin || 'same-origin';
    if (tokOrigin !== expectedOrigin) return false;
    const expectedSig = crypto
      .createHmac('sha256', secret)
      .update(`${tokOrigin}|${expStr}|${nonce}`)
      .digest('base64url');
    return safeEqual(sig, expectedSig);
  } catch {
    return false;
  }
}

// --- Cookies ---
export function parseCookies(cookieHeader = '') {
  const cookies = Object.create(null);
  if (!cookieHeader) return cookies;
  const parts = String(cookieHeader).split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (/^[A-Za-z0-9_-]+$/.test(name)) {
      cookies[name] = decodeURIComponent(val);
    }
  }
  return cookies;
}

export function buildSessionCookie(name, value, { maxAgeSeconds = 86400, secure = false, httpOnly = true } = {}) {
  const attrs = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'SameSite=Strict',
  ];
  if (httpOnly) attrs.push('HttpOnly');
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

export function clearCookie(name, secure = false) {
  return buildSessionCookie(name, '', { maxAgeSeconds: 0, secure, httpOnly: true });
}

// --- HTTPS, CORS & Security Headers ---
export function isRequestSecure(req) {
  if (req.socket?.encrypted) return true;
  const xfProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return xfProto === 'https';
}

export function applySecurityHeaders(res, { isApi = true, isHttps = false, isProd = false } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' https://accounts.google.com/gsi/client",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com/gsi/style",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src 'self' data: https://*.googleusercontent.com",
      "connect-src 'self' https://accounts.google.com",
      "frame-src https://accounts.google.com/gsi/",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "object-src 'none'",
    ].join('; ')
  );
  if (isHttps || isProd || process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  }
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Pragma', 'no-cache');
  }
}

export function checkCorsAndOrigin(req, allowedOrigins) {
  const origin = req.headers.origin;
  if (!origin) {
    // Non-browser server-to-server / CLI request (still checked by auth + attestation if configured)
    return { allowed: true, origin: null, isBrowserOrigin: false };
  }
  const normalized = origin.trim().replace(/\/$/, '');
  const allowed = allowedOrigins.includes(normalized);
  return { allowed, origin: normalized, isBrowserOrigin: true };
}

// --- Safe Upload Inspection (MIME + Magic Bytes + Size Cap) ---
export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB

const ALLOWED_UPLOAD_TYPES = new Map([
  ['application/pdf', { ext: '.pdf', check: (b) => b.length >= 5 && b.subarray(0, 5).toString('ascii') === '%PDF-' }],
  ['image/png', { ext: '.png', check: (b) => b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) }],
  ['image/jpeg', { ext: '.jpg', check: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff }],
  ['text/plain', { ext: '.txt', check: (b) => !b.includes(0x00) && !/<script|<svg|<!doctype html|<html/i.test(b.toString('utf8')) }],
  ['application/json', {
    ext: '.json',
    check: (b) => {
      try {
        JSON.parse(b.toString('utf8'));
        return true;
      } catch {
        return false;
      }
    },
  }],
]);

export function validateUploadedFile({ buffer, mimeType, originalName }) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return { valid: false, reason: 'Empty file payload' };
  }
  if (buffer.length > MAX_UPLOAD_BYTES) {
    return { valid: false, reason: `File exceeds ${MAX_UPLOAD_BYTES} bytes limit` };
  }
  const cleanName = String(originalName || 'upload').replace(/[\r\n\t\0]/g, '').trim();
  if (/\.(exe|sh|bat|ps1|js|mjs|php|py|svg|html|htm)$/i.test(cleanName)) {
    return { valid: false, reason: 'Executable or active-content extension forbidden' };
  }
  const rule = ALLOWED_UPLOAD_TYPES.get(String(mimeType || '').toLowerCase());
  if (!rule) {
    return { valid: false, reason: 'Unsupported MIME type (allowed: pdf, png, jpeg, txt, json)' };
  }
  if (!rule.check(buffer)) {
    return { valid: false, reason: 'File signature (magic bytes) does not match declared MIME type' };
  }
  const safeId = crypto.randomUUID();
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  return {
    valid: true,
    storedFilename: `${safeId}${rule.ext}`,
    ext: rule.ext,
    sizeBytes: buffer.length,
    sha256,
    mimeType: String(mimeType).toLowerCase(),
  };
}
