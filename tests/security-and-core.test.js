/**
 * Sanad (سند) — Comprehensive Security, Bypass, Vault & Core Tests
 * Run via: npm test
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createSanadServer } from '../server/index.js';
import { generateSigningKeyPair, signPayload, verifyPayload, base64ToBytes } from '../server/core/crypto.js';
import { verifyVaultChain, createVaultEntry, GENESIS_HASH } from '../server/core/vault.js';
import { hashPassword, verifyPassword, isStrongPassword, generateTotpSecret, computeTotpCode, verifyTotpCode } from '../server/security.js';
import { verifyGoogleIdToken } from '../server/googleAuth.js';

function extractCookieValue(setCookies, name) {
  for (const c of setCookies || []) {
    const match = c.match(new RegExp(`^${name}=([^;]+)`));
    if (match) return decodeURIComponent(match[1]);
  }
  return null;
}

function cookieHeader(setCookies) {
  return (setCookies || []).map((c) => c.split(';')[0]).join('; ');
}

async function startTestServer(opts = {}) {
  const ctx = await createSanadServer({
    dbPath: ':memory:',
    dataDir: null,
    isProd: false,
    enforceHttps: false,
    allowedOrigins: ['http://127.0.0.1:5173'],
    ...opts,
  });
  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const { port } = ctx.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { ...ctx, baseUrl };
}

test('Crypto engine signs/verifies Ed25519 and detects payload tampering', async () => {
  const kp = await generateSigningKeyPair();
  const payload = { intentId: 'int_1', amount: 123005, beneficiary: 'Vendor A' };
  const sig = await signPayload(payload, kp);
  assert.equal(await verifyPayload(payload, sig.signatureB64, kp.publicKeyJwk, kp.algorithm), true);
  assert.equal(await verifyPayload({ ...payload, amount: 1 }, sig.signatureB64, kp.publicKeyJwk, kp.algorithm), false);
});

test('Vault hash-chain detects single-character historical tampering', async () => {
  const kp = await generateSigningKeyPair();
  const e1 = await createVaultEntry({ seq: 1, prevHash: GENESIS_HASH, eventType: 'genesis', actor: 'sys', payload: { ok: true }, keyPair: kp });
  const e2 = await createVaultEntry({ seq: 2, prevHash: e1.entryHash, eventType: 'gate.allow', actor: 'u1', payload: { amount: 450 }, keyPair: kp });
  assert.equal((await verifyVaultChain([e1, e2])).valid, true);

  const tampered = structuredClone(e2);
  tampered.payload.amount = 45000;
  const check = await verifyVaultChain([e1, tampered]);
  assert.equal(check.valid, false);
  assert.equal(check.brokenAtSeq, 2);
});

test('scrypt password hashing & TOTP MFA verify correctly', () => {
  assert.equal(isStrongPassword('weak'), false);
  assert.equal(isStrongPassword('Sanad#Strong2026!'), true);
  const h = hashPassword('Sanad#Strong2026!');
  assert.ok(h.startsWith('scrypt$'));
  assert.equal(verifyPassword('Sanad#Strong2026!', h), true);
  assert.equal(verifyPassword('Wrong#Pass2026!', h), false);

  const secret = generateTotpSecret();
  const now = Date.now();
  const code = computeTotpCode(secret, Math.floor(now / 30000));
  assert.equal(verifyTotpCode(secret, code, now), true);
  assert.equal(verifyTotpCode(secret, '000000', now + 600000), false);
});

test('Google OIDC RS256 verifier accepts valid Google JWT and rejects wrong audience', async () => {
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pubJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'test-kid-1', alg: 'RS256', use: 'sig' };
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const header = b64u({ alg: 'RS256', typ: 'JWT', kid: 'test-kid-1' });
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = b64u({
    iss: 'https://accounts.google.com',
    aud: 'my-client-id.apps.googleusercontent.com',
    sub: 'google-sub-123',
    email: 'founder@sanad.example',
    email_verified: true,
    name: 'Founder',
    exp: nowSec + 3600,
  });
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${payload}`), rsa.privateKey).toString('base64url');
  const jwt = `${header}.${payload}.${sig}`;

  const verified = await verifyGoogleIdToken(jwt, 'my-client-id.apps.googleusercontent.com', { overrideJwks: [pubJwk] });
  assert.equal(verified.email, 'founder@sanad.example');

  await assert.rejects(
    () => verifyGoogleIdToken(jwt, 'wrong-client.apps.googleusercontent.com', { overrideJwks: [pubJwk] }),
    /audience mismatch/i
  );
});

test('End-to-end hardened gate blocks direct bypass, replay, price tampering, RBAC, CSRF, SQLi, bad upload, and logs honeypots', async () => {
  const strongPass = 'Sanad#GateTest2026!';
  const viewerPass = 'Viewer#SafePass2026!';
  const srv = await startTestServer({
    bootstrapAdmin: { email: 'admin@sanad.test', password: strongPass, name: 'Admin' },
  });
  try {
    // 1. Security Headers present
    const healthResp = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthResp.status, 200);
    assert.equal(healthResp.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthResp.headers.get('x-frame-options'), 'DENY');
    assert.ok(healthResp.headers.get('content-security-policy').includes("frame-ancestors 'none'"));

    // 2. Origin restriction blocks unknown browser Origin
    const badOrigin = await fetch(`${srv.baseUrl}/api/health`, { headers: { Origin: 'https://evil.example' } });
    assert.equal(badOrigin.status, 403);

    // 3. Honeypot route returns 404 decoy without leaking data
    const decoy = await fetch(`${srv.baseUrl}/api/internal/export-keys`);
    assert.equal(decoy.status, 404);
    const decoyJson = await decoy.json();
    assert.equal(decoyJson.reference, 'decoy-monitored');

    // 4. Admin Login sets HttpOnly & SameSite=Strict cookie + CSRF
    const loginResp = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@sanad.test', password: strongPass }),
    });
    assert.equal(loginResp.status, 200);
    const setCookies = loginResp.headers.getSetCookie();
    const sidCookie = setCookies.find((c) => c.startsWith('sanad_sid='));
    assert.ok(sidCookie.includes('HttpOnly'));
    assert.ok(sidCookie.includes('SameSite=Strict'));
    const adminCookie = cookieHeader(setCookies);
    const { csrfToken: adminCsrf } = await loginResp.json();

    // 5. Missing CSRF rejected on state-changing endpoint
    const noCsrf = await fetch(`${srv.baseUrl}/api/gate/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ catalogItemId: 'cat_cloud_q4' }),
    });
    assert.equal(noCsrf.status, 403);

    // 6. DIRECT BYPASS ATTEMPT on POST /api/execute without token -> HTTP 403!
    const bypass = await fetch(`${srv.baseUrl}/api/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ intentId: 'int_fake_direct' }),
    });
    assert.equal(bypass.status, 403);

    // 7. Scenario C (compliant $450) -> ALLOW + issues single-use Ed25519 ticket -> execute works ONCE -> replay BLOCKED!
    const okCheck = await fetch(`${srv.baseUrl}/api/gate/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ catalogItemId: 'cat_cloud_q4', quantity: 1, actorType: 'ai_agent', mandateId: 'mnd_ap_agent_01' }),
    });
    assert.equal(okCheck.status, 200);
    const okData = await okCheck.json();
    assert.equal(okData.intent.decision, 'ALLOW');
    assert.equal(okData.intent.serverAmountUsd, 450);
    assert.ok(okData.executionToken?.signatureB64);

    // Forged signature rejected
    const forged = await fetch(`${srv.baseUrl}/api/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({
        intentId: okData.intent.id,
        executionToken: { ...okData.executionToken, signatureB64: 'AAAAforgedAAAA==' },
      }),
    });
    assert.equal(forged.status, 403);

    // Real ticket executes once
    const exec1 = await fetch(`${srv.baseUrl}/api/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ intentId: okData.intent.id, executionToken: okData.executionToken }),
    });
    assert.equal(exec1.status, 200);

    // Replay of SAME ticket BLOCKED!
    const execReplay = await fetch(`${srv.baseUrl}/api/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ intentId: okData.intent.id, executionToken: okData.executionToken }),
    });
    assert.equal(execReplay.status, 403);

    // 8. Client Price Tampering Detection (claims $1 for $450 server item)
    const tamperRes = await fetch(`${srv.baseUrl}/api/gate/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ catalogItemId: 'cat_cloud_q4', quantity: 1, actorType: 'ai_agent', mandateId: 'mnd_ap_agent_01', clientClaimedAmountUsd: 1 }),
    });
    const tamperJson = await tamperRes.json();
    assert.equal(tamperJson.intent.serverAmountUsd, 450);
    assert.equal(tamperJson.intent.amountTamperDetected, true);
    assert.equal(tamperJson.intent.decision, 'STEP_UP');
    assert.equal(tamperJson.executionToken, null);

    // 9. Scenario A (BEC Vendor Bank Change $123,005) -> held STEP_UP
    const becRes = await fetch(`${srv.baseUrl}/api/gate/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ catalogItemId: 'cat_bec_demo', actorType: 'ai_agent', mandateId: 'mnd_ap_agent_01' }),
    });
    const becJson = await becRes.json();
    assert.equal(becJson.intent.decision, 'STEP_UP');
    assert.equal(becJson.intent.serverAmountUsd, 123005);

    // 10. Kill Switch immediately blocks agent even for low-value items
    const killRes = await fetch(`${srv.baseUrl}/api/mandates/mnd_ap_agent_01/kill`, {
      method: 'POST',
      headers: { Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
    });
    assert.equal(killRes.status, 200);
    const blockedAfterKill = await fetch(`${srv.baseUrl}/api/gate/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ catalogItemId: 'cat_cloud_q4', actorType: 'ai_agent', mandateId: 'mnd_ap_agent_01' }),
    });
    assert.equal(blockedAfterKill.status, 403);

    // 11. Upload validation rejects fake PDF / SVG, accepts real PNG
    const badUpload = await fetch(`${srv.baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ filename: 'x.svg', mimeType: 'image/svg+xml', contentBase64: Buffer.from('<svg></svg>').toString('base64') }),
    });
    assert.equal(badUpload.status, 400);

    const realPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    const okUpload = await fetch(`${srv.baseUrl}/api/evidence/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
      body: JSON.stringify({ filename: 'proof.png', mimeType: 'image/png', contentBase64: realPng.toString('base64') }),
    });
    assert.equal(okUpload.status, 201);

    // 12. Viewer self-registration gets least-privilege role & blocked from admin routes
    const regResp = await fetch(`${srv.baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'viewer@sanad.test', password: viewerPass, name: 'Viewer' }),
    });
    assert.equal(regResp.status, 201);
    const vCookie = cookieHeader(regResp.headers.getSetCookie());
    const vData = await regResp.json();
    assert.equal(vData.user.role, 'viewer');

    const adminDenied = await fetch(`${srv.baseUrl}/api/admin/security-events`, { headers: { Cookie: vCookie } });
    assert.equal(adminDenied.status, 403);

    // 13. SQLite Append-Only Triggers block UPDATE/DELETE on audit_vault!
    assert.throws(() => srv.db.prepare('UPDATE audit_vault SET actor = ? WHERE seq = 1').run('hacker'), /Append-only/);
    assert.throws(() => srv.db.prepare('DELETE FROM audit_vault WHERE seq = 1').run(), /Append-only/);

    // 14. Password Reset TTL & revokes old sessions
    const reqReset = await fetch(`${srv.baseUrl}/api/auth/reset/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'viewer@sanad.test' }),
    });
    const { devResetToken } = await reqReset.json();
    assert.ok(devResetToken);
    const confirmReset = await fetch(`${srv.baseUrl}/api/auth/reset/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: devResetToken, newPassword: 'Viewer#NewPass2026!' }),
    });
    assert.equal(confirmReset.status, 200);
    const meAfterReset = await fetch(`${srv.baseUrl}/api/auth/me`, { headers: { Cookie: vCookie } });
    assert.equal(meAfterReset.status, 401);

    // 15. Vault Chain Integrity + Honeypot & Bypass logged in security events!
    const vCheck = await fetch(`${srv.baseUrl}/api/vault/verify`, { headers: { Cookie: adminCookie } });
    const vJson = await vCheck.json();
    assert.equal(vJson.valid, true);

    const evRes = await fetch(`${srv.baseUrl}/api/admin/security-events`, { headers: { Cookie: adminCookie } });
    const evJson = await evRes.json();
    const cats = new Set(evJson.events.map((e) => e.category));
    assert.ok(cats.has('honeypot'));
    assert.ok(cats.has('gate_bypass'));
    assert.ok(cats.has('price_tampering'));
    assert.ok(cats.has('csrf_failure'));
    assert.ok(cats.has('rbac_denied'));

    // 16. SQLi probe in login does not bypass auth
    const sqli = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: "admin@sanad.test' OR 1=1 --", password: 'x' }),
    });
    assert.ok(sqli.status === 400 || sqli.status === 401);

    // 17. Compliance Dossier & Visa 10.4 Dispute Shield export signed with Ed25519
    const dosRes = await fetch(`${srv.baseUrl}/api/dossier`, { headers: { Cookie: adminCookie } });
    assert.equal(dosRes.status, 200);
    const dos = await dosRes.json();
    assert.ok(dos.signature?.signatureB64);

    const dispRes = await fetch(`${srv.baseUrl}/api/disputes/${okData.intent.id}`, { headers: { Cookie: adminCookie } });
    assert.equal(dispRes.status, 200);
    const disp = await dispRes.json();
    assert.equal(disp.retentionPolicyDays, 120);
    assert.ok(disp.signature?.signatureB64);
  } finally {
    await srv.close();
  }
});

test('Production mode enforces HTTPS (426 Upgrade Required on plain HTTP) and hides reset tokens', async () => {
  const srv = await startTestServer({ isProd: true, enforceHttps: true });
  try {
    const r = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(r.status, 426);
    assert.ok(r.headers.get('strict-transport-security'));
    const okHttps = await fetch(`${srv.baseUrl}/api/health`, { headers: { 'X-Forwarded-Proto': 'https' } });
    assert.equal(okHttps.status, 200);
    const resetMissingAtt = await fetch(`${srv.baseUrl}/api/auth/reset/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
      body: JSON.stringify({ email: 'nobody@sanad.test' }),
    });
    assert.equal(resetMissingAtt.status, 403);

    const attResp = await fetch(`${srv.baseUrl}/api/attestation`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    const { attestationToken } = await attResp.json();
    assert.ok(attestationToken);

    const reset = await fetch(`${srv.baseUrl}/api/auth/reset/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-Proto': 'https',
        'X-Sanad-Attestation': attestationToken,
      },
      body: JSON.stringify({ email: 'nobody@sanad.test' }),
    });
    assert.equal(reset.status, 200);
    const resetJson = await reset.json();
    assert.equal(resetJson.devResetToken, undefined);
  } finally {
    await srv.close();
  }
});
