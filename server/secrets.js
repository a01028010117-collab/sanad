/**
 * Sanad (سند) — Server-Only Secret & Signing Key Loader
 * NEVER imported by client/frontend code.
 * Persists local dev keys inside gitignored data/keys.json with 0600 permissions.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  generateSigningKeyPair,
  importSigningKeyPair,
  serializeKeyPair,
} from './core/crypto.js';

export async function loadServerSecrets(dataDir) {
  // 1. Prefer explicit environment variables (production)
  if (process.env.SANAD_SIGNING_KEY_JSON) {
    const parsed = JSON.parse(process.env.SANAD_SIGNING_KEY_JSON);
    const signingKeyPair = await importSigningKeyPair(parsed);
    const attestationSecret = process.env.SANAD_ATTESTATION_SECRET;
    if (!attestationSecret || attestationSecret.length < 32) {
      throw new Error('SANAD_ATTESTATION_SECRET (>= 32 chars) is required in env mode');
    }
    return {
      signingKeyPair,
      attestationSecret,
      googleClientId: process.env.GOOGLE_CLIENT_ID || '',
      source: 'env',
    };
  }

  // 2. Fallback to ephemeral keys in memory (:memory: / test mode)
  if (!dataDir) {
    const signingKeyPair = await generateSigningKeyPair();
    return {
      signingKeyPair,
      attestationSecret: crypto.randomBytes(32).toString('hex'),
      googleClientId: process.env.GOOGLE_CLIENT_ID || '',
      source: 'ephemeral_memory',
    };
  }

  // 3. Persist server-only keys in gitignored data/keys.json with mode 0600
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const keyFile = path.join(dataDir, 'keys.json');

  if (fs.existsSync(keyFile)) {
    const raw = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    const signingKeyPair = await importSigningKeyPair(raw.signingKey);
    return {
      signingKeyPair,
      attestationSecret: raw.attestationSecret,
      googleClientId: process.env.GOOGLE_CLIENT_ID || '',
      source: 'local_keyfile_0600',
    };
  }

  const signingKeyPair = await generateSigningKeyPair();
  const attestationSecret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(
    keyFile,
    JSON.stringify(
      {
        createdAt: new Date().toISOString(),
        signingKey: serializeKeyPair(signingKeyPair),
        attestationSecret,
      },
      null,
      2
    ),
    { mode: 0o600 }
  );
  try {
    fs.chmodSync(keyFile, 0o600);
  } catch {
    // Non-POSIX filesystems ignore chmod
  }

  return {
    signingKeyPair,
    attestationSecret,
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    source: 'generated_keyfile_0600',
  };
}
