/**
 * Sanad (سند) — Hardened Server-Side Proof-of-Intent & Verified Execution Gate
 * Zero external runtime dependencies (Node.js 22 native http, crypto, node:sqlite, fs).
 *
 * Key Security Architecture:
 * - Strict separation from thin client/SDK
 * - Server-only Ed25519 signing keys (never exposed to browser)
 * - Authoritative server-side catalog pricing (never trusts client amounts)
 * - Single-use Ed25519-signed execution tokens required for POST /api/execute
 * - scrypt password hashing, TOTP MFA, Google OIDC JWKS RS256 verification
 * - Hashed opaque sessions, HttpOnly/SameSite=Strict/Secure cookies, CSRF protection
 * - Short-TTL (15 min) single-use password reset tokens (revoke all sessions on reset)
 * - RBAC (viewer / approver / admin), HTTPS enforcement, strict CORS/Origin/Attestation
 * - Parameterized SQLite queries + DB-level append-only triggers on audit_vault
 * - Rate limiting, magic-byte file upload validation, controlled honeypot/decoy routes
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import {
  openDatabase,
  mapPolicyRow,
  mapMandateRow,
  mapIntentRow,
  mapVaultRow,
} from './db.js';
import { loadServerSecrets } from './secrets.js';
import {
  hashPassword,
  verifyPassword,
  isStrongPassword,
  generateOpaqueToken,
  sha256Token,
  safeEqual,
  generateTotpSecret,
  verifyTotpCode,
  createAttestationToken,
  verifyAttestationToken,
  parseCookies,
  buildSessionCookie,
  clearCookie,
  isRequestSecure,
  applySecurityHeaders,
  checkCorsAndOrigin,
  validateUploadedFile,
  MAX_UPLOAD_BYTES,
} from './security.js';
import {
  detectInjectionProbe,
  cleanString,
  cleanEmail,
  cleanInteger,
  cleanOptionalNumber,
  cleanEnum,
  strictKeys,
  ValidationError,
  sanitizeTextForStorage,
} from './validate.js';
import { RateLimiter } from './rateLimit.js';
import { verifyGoogleIdToken } from './googleAuth.js';
import { matchHoneypot, buildHoneypotResponse } from './honeypot.js';
import { sha256Hex, signPayload, verifyPayload, randomId } from './core/crypto.js';
import { evaluateIntent } from './core/policyEngine.js';
import { createVaultEntry, verifyVaultChain, GENESIS_HASH } from './core/vault.js';
import { buildKyaEnvelope } from './core/kyaAdapter.js';
import { generateComplianceDossier, generateVisaDisputePacket } from './core/dossier.js';
import { PUBLIC_TEMPLATES, PUBLIC_CATALOG_OPTIONS, KYA_PROTOCOLS } from '../shared/constants.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const DIST_DIR = path.join(PROJECT_ROOT, 'dist');

const SESSION_COOKIE = 'sanad_sid';
const CSRF_COOKIE = 'sanad_csrf';
const SESSION_TTL_SEC = 24 * 60 * 60; // 24h absolute
const RESET_TTL_MS = 15 * 60 * 1000; // 15m short TTL
const EXECUTION_TOKEN_TTL_MS = 10 * 60 * 1000; // 10m ticket TTL

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

// Map public template aliases including payments-vendor-guard
function normalizeTemplateId(id) {
  if (id === 'payments-vendor-guard') return 'finance_bec';
  return id;
}

export async function createSanadServer(options = {}) {
  const isProd = options.isProd ?? process.env.NODE_ENV === 'production';
  const dbPath = options.dbPath ?? (process.env.SANAD_DB_PATH || path.join(PROJECT_ROOT, 'data', 'sanad.sqlite'));
  const dataDir = options.dataDir !== undefined ? options.dataDir : dbPath === ':memory:' ? null : path.join(PROJECT_ROOT, 'data');
  const uploadsDir = dataDir ? path.join(dataDir, 'uploads') : null;
  if (uploadsDir) fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });

  const allowedOrigins = (
    options.allowedOrigins ||
    (process.env.SANAD_ALLOWED_ORIGINS
      ? process.env.SANAD_ALLOWED_ORIGINS.split(',').map((s) => s.trim().replace(/\/$/, '')).filter(Boolean)
      : ['http://127.0.0.1:5173', 'http://localhost:5173', 'http://127.0.0.1:8787', 'http://localhost:8787', 'http://127.0.0.1:4173', 'http://localhost:4173'])
  );
  const enforceHttps = options.enforceHttps ?? isProd;
  const requireAttestation = options.requireAttestation ?? isProd;
  const googleClientId = options.googleClientId ?? (process.env.GOOGLE_CLIENT_ID || '');
  const googleVerifier = options.googleVerifier || verifyGoogleIdToken;
  const staticDir = options.staticDir ?? DIST_DIR;

  const secrets = await loadServerSecrets(dataDir);
  if (googleClientId) secrets.googleClientId = googleClientId;

  const db = openDatabase(dbPath);
  const rateLimiter = new RateLimiter();

  // Optional explicit env bootstrap admin (no hardcoded passwords in code)
  const envAdminEmail = process.env.SANAD_BOOTSTRAP_ADMIN_EMAIL;
  const envAdminPassword = process.env.SANAD_BOOTSTRAP_ADMIN_PASSWORD;
  if (options.bootstrapAdmin) {
    ensureBootstrapAdmin(options.bootstrapAdmin.email, options.bootstrapAdmin.password, options.bootstrapAdmin.name || 'Admin');
  } else if (envAdminEmail && envAdminPassword && isStrongPassword(envAdminPassword)) {
    ensureBootstrapAdmin(envAdminEmail, envAdminPassword, 'Sanad Admin');
  }

  function ensureBootstrapAdmin(email, password, name) {
    const clean = String(email).trim().toLowerCase();
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(clean);
    if (!existing) {
      db.prepare(`
        INSERT INTO users (id, email, name, role, password_hash, totp_enabled, created_at)
        VALUES (?, ?, ?, 'admin', ?, 0, ?)
      `).run(randomId('usr'), clean, name, hashPassword(password), new Date().toISOString());
    }
  }

  // --- Vault & Security Event Helpers (in-process mutex + SQLite BEGIN IMMEDIATE CAS retry) ---
  let vaultWriteQueue = Promise.resolve();
  function appendVault(eventType, actor, payload) {
    const task = vaultWriteQueue.then(async () => {
      for (let attempt = 0; attempt < 6; attempt += 1) {
        const head = db.prepare('SELECT seq, entry_hash FROM audit_vault ORDER BY seq DESC LIMIT 1').get();
        const nextSeq = head ? head.seq + 1 : 1;
        const prevHash = head ? head.entry_hash : GENESIS_HASH;
        const entry = await createVaultEntry({
          seq: nextSeq,
          prevHash,
          eventType,
          payload,
          actor,
          keyPair: secrets.signingKeyPair,
        });
        try {
          db.exec('BEGIN IMMEDIATE');
          const curHead = db.prepare('SELECT seq, entry_hash FROM audit_vault ORDER BY seq DESC LIMIT 1').get();
          const curHash = curHead ? curHead.entry_hash : GENESIS_HASH;
          const curSeq = curHead ? curHead.seq + 1 : 1;
          if (curSeq !== nextSeq || curHash !== prevHash) {
            db.exec('ROLLBACK');
            continue;
          }
          db.prepare(`
            INSERT INTO audit_vault (
              seq, prev_hash, event_type, actor, payload_json, timestamp,
              entry_hash, algorithm, key_id, signature_b64, public_key_jwk_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            entry.seq,
            entry.prevHash,
            entry.eventType,
            entry.actor,
            JSON.stringify(entry.payload),
            entry.timestamp,
            entry.entryHash,
            entry.algorithm,
            entry.keyId,
            entry.signatureB64,
            JSON.stringify(entry.publicKeyJwk)
          );
          db.exec('COMMIT');
          return entry;
        } catch (err) {
          try {
            db.exec('ROLLBACK');
          } catch {
            // ignore rollback error when no active txn
          }
          if (attempt === 5) throw err;
        }
      }
      throw new Error('Failed to append audit_vault entry after concurrency retries');
    });
    vaultWriteQueue = task.catch(() => {});
    return task;
  }

  async function logSecurityEvent({ category, severity = 'medium', ip = '', reqPath = '', method = '', actor = 'anonymous', detail = {}, alsoVault = true }) {
    const id = randomId('sec');
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO security_events (id, category, severity, ip, path, method, actor, detail_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, category, severity, ip, reqPath, method, actor, JSON.stringify(detail), now);
    if (alsoVault) {
      await appendVault(`security.${category}`, actor, { eventId: id, severity, path: reqPath, ...detail });
    }
  }

  function getGlobalFreeze() {
    const row = db.prepare('SELECT value FROM system_state WHERE key = ?').get('global_freeze');
    return row ? row.value === 'true' : false;
  }

  function getAllPolicies() {
    return db.prepare('SELECT * FROM policies ORDER BY id ASC').all().map(mapPolicyRow);
  }

  function getAllMandates() {
    return db.prepare('SELECT * FROM mandates ORDER BY created_at DESC').all().map(mapMandateRow);
  }

  function getWhitelist() {
    return db.prepare('SELECT name FROM vendor_whitelist ORDER BY name ASC').all().map((r) => r.name);
  }

  // Ensure genesis vault record exists
  const vaultCount = db.prepare('SELECT COUNT(*) AS c FROM audit_vault').get().c;
  if (vaultCount === 0) {
    await appendVault('system.genesis', 'sanad_server', {
      schema: 'sanad.vault.v1',
      algorithm: secrets.signingKeyPair.algorithm,
      keyId: secrets.signingKeyPair.keyId,
      note: 'Server-side Proof-of-Intent Gate initialized',
    });
  }

  // --- Response & Body Helpers ---
  function sendJson(res, status, data, extraHeaders = {}) {
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    });
    res.end(JSON.stringify(data));
  }

  function readBody(req, maxBytes = 256 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  async function readJsonBody(req) {
    const buf = await readBody(req, 256 * 1024);
    if (buf.length === 0) return {};
    try {
      return JSON.parse(buf.toString('utf8'));
    } catch {
      throw new ValidationError('Invalid JSON payload');
    }
  }

  function getClientIp(req) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    return fwd || req.socket?.remoteAddress || 'unknown';
  }

  function getSession(req) {
    const cookies = parseCookies(req.headers.cookie || '');
    const rawSid = cookies[SESSION_COOKIE];
    if (!rawSid) return null;
    const tokenHash = sha256Token(rawSid);
    const row = db.prepare(`
      SELECT s.token_hash, s.user_id, s.csrf_token, s.expires_at,
             u.id, u.email, u.name, u.role, u.totp_enabled, u.google_sub
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `).get(tokenHash);
    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return null;
    }
    db.prepare('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?').run(new Date().toISOString(), tokenHash);
    return {
      tokenHash: row.token_hash,
      csrfToken: row.csrf_token,
      user: {
        id: row.id,
        email: row.email,
        name: row.name,
        role: row.role,
        totpEnabled: Boolean(row.totp_enabled),
        googleLinked: Boolean(row.google_sub),
      },
    };
  }

  function issueSession(res, req, user) {
    const rawSid = generateOpaqueToken(32);
    const csrfToken = generateOpaqueToken(24);
    const now = new Date();
    const exp = new Date(now.getTime() + SESSION_TTL_SEC * 1000);
    db.prepare(`
      INSERT INTO sessions (token_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sha256Token(rawSid),
      user.id,
      csrfToken,
      getClientIp(req),
      String(req.headers['user-agent'] || '').slice(0, 200),
      now.toISOString(),
      now.toISOString(),
      exp.toISOString()
    );
    const secure = isProd || isRequestSecure(req);
    res.setHeader('Set-Cookie', [
      buildSessionCookie(SESSION_COOKIE, rawSid, { maxAgeSeconds: SESSION_TTL_SEC, secure, httpOnly: true }),
      buildSessionCookie(CSRF_COOKIE, csrfToken, { maxAgeSeconds: SESSION_TTL_SEC, secure, httpOnly: false }),
    ]);
    return csrfToken;
  }

  function requireAuth(req, res) {
    const session = getSession(req);
    if (!session) {
      sendJson(res, 401, { error: 'Authentication required' });
      return null;
    }
    return session;
  }

  function requireCsrf(req, res, session, ip, pathname) {
    const headerToken = req.headers['x-csrf-token'];
    if (!headerToken || !safeEqual(headerToken, session.csrfToken)) {
      logSecurityEvent({
        category: 'csrf_failure',
        severity: 'high',
        ip,
        reqPath: pathname,
        method: req.method,
        actor: session.user.email,
        detail: { reason: 'Missing or invalid X-CSRF-Token' },
      });
      sendJson(res, 403, { error: 'Invalid or missing CSRF token' });
      return false;
    }
    return true;
  }

  function requireRole(res, session, roles, ip, pathname, method) {
    if (!roles.includes(session.user.role)) {
      logSecurityEvent({
        category: 'rbac_denied',
        severity: 'high',
        ip,
        reqPath: pathname,
        method,
        actor: session.user.email,
        detail: { userRole: session.user.role, requiredRoles: roles },
      });
      sendJson(res, 403, { error: 'Insufficient privileges' });
      return false;
    }
    return true;
  }

  async function issueExecutionToken(intent) {
    const tokenId = randomId('etk');
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + EXECUTION_TOKEN_TTL_MS).toISOString();
    const ticketPayload = {
      tokenId,
      intentId: intent.id,
      intentHash: intent.intentHash,
      serverAmountUsd: intent.serverAmountUsd,
      beneficiary: intent.beneficiary,
      expiresAt,
    };
    const sig = await signPayload(ticketPayload, secrets.signingKeyPair);
    db.prepare(`
      INSERT INTO execution_tokens (token_id, intent_id, intent_hash, server_amount_usd, signature_b64, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(tokenId, intent.id, intent.intentHash, intent.serverAmountUsd, sig.signatureB64, expiresAt, createdAt);
    return {
      ...ticketPayload,
      algorithm: sig.algorithm,
      keyId: sig.keyId,
      signatureB64: sig.signatureB64,
    };
  }

  async function evaluateAndCreateIntent({ body, actorEmail, actorId, ip, reqPath, method }) {
    strictKeys(body, [
      'catalogItemId',
      'quantity',
      'actorType',
      'mandateId',
      'notes',
      'containsPhi',
      'overrideNewIban',
      'clientClaimedAmountUsd',
      'paymentNetwork',
    ]);

    const catalogItemId = cleanString(body.catalogItemId, { min: 2, max: 64, required: true, field: 'catalogItemId' });
    const item = db.prepare('SELECT * FROM catalog_items WHERE id = ?').get(catalogItemId);
    if (!item) {
      throw new ValidationError('Unknown catalogItemId');
    }
    const quantity = cleanInteger(body.quantity, { min: 1, max: 100, fallback: 1, field: 'quantity' });
    const actorType = cleanEnum(body.actorType || 'ai_agent', ['human', 'ai_agent', 'coding_agent'], 'actorType');
    const mandateId = body.mandateId ? cleanString(body.mandateId, { min: 2, max: 64, field: 'mandateId' }) : null;
    const notes = sanitizeTextForStorage(cleanString(body.notes || '', { max: 500, field: 'notes' }));
    const containsPhi = Boolean(body.containsPhi);
    const isNewBankAccount = Boolean(item.is_new_bank_account) || Boolean(body.overrideNewIban);
    const clientClaimedAmountUsd = cleanOptionalNumber(body.clientClaimedAmountUsd, { min: 0, max: 100000000, field: 'clientClaimedAmountUsd' });
    const paymentNetwork = cleanEnum(body.paymentNetwork || 'visa_tap', ['visa_tap', 'mastercard_vi', 'stripe_acp', 'google_ap2'], 'paymentNetwork');

    // AUTHORITATIVE SERVER-SIDE PRICE COMPUTATION (never trust clientClaimedAmountUsd!)
    const serverAmountUsd = Math.round(item.unit_price_usd * quantity * 100) / 100;
    const amountTamperDetected =
      clientClaimedAmountUsd !== null &&
      Math.abs(clientClaimedAmountUsd - serverAmountUsd) > 0.01;

    const mandates = getAllMandates();
    const policies = getAllPolicies();
    const vendorWhitelist = getWhitelist();
    const globalFreeze = getGlobalFreeze();

    const evaluation = evaluateIntent(
      {
        templateId: item.template_id,
        title: item.title,
        beneficiary: item.beneficiary,
        amountUsd: serverAmountUsd,
        isNewBankAccount,
        containsPhi,
        actorType,
        mandateId,
        notes,
      },
      { policies, mandates, vendorWhitelist, globalFreeze }
    );

    // Elevate tampering attempt immediately!
    if (amountTamperDetected) {
      evaluation.riskScore = Math.max(evaluation.riskScore, 88);
      evaluation.riskTier = 'critical';
      if (evaluation.decision === 'ALLOW') {
        evaluation.decision = 'STEP_UP';
        evaluation.requireHumanOversight = true;
        evaluation.requiredApprovals = Math.max(1, evaluation.requiredApprovals);
      }
      evaluation.reasons.unshift({
        code: 'CLIENT_AMOUNT_TAMPERED',
        severity: 'critical',
        textAr: `رُصد تلاعب بالمبلغ: أرسل العميل $${clientClaimedAmountUsd} بينما مرجع الخادم $${serverAmountUsd}.`,
        textEn: `Amount tampering detected: client sent $${clientClaimedAmountUsd}, authoritative server price is $${serverAmountUsd}.`,
      });
      await logSecurityEvent({
        category: 'price_tampering',
        severity: 'critical',
        ip,
        reqPath,
        method,
        actor: actorEmail,
        detail: { catalogItemId, clientClaimedAmountUsd, serverAmountUsd },
        alsoVault: false,
      });
    }

    const intentId = randomId('int');
    const now = new Date().toISOString();
    const intentHash = await sha256Hex({
      intentId,
      catalogItemId,
      beneficiary: item.beneficiary,
      quantity,
      serverAmountUsd,
      actorId,
      mandateId,
      isNewBankAccount,
      decision: evaluation.decision,
    });

    const status =
      evaluation.decision === 'BLOCKED'
        ? 'BLOCKED'
        : evaluation.decision === 'ALLOW'
          ? 'APPROVED'
          : 'PENDING';

    db.prepare(`
      INSERT INTO intents (
        id, catalog_item_id, template_id, title, beneficiary, quantity,
        server_amount_usd, client_claimed_amount_usd, amount_tamper_detected,
        is_new_bank_account, contains_phi, actor_id, actor_email, actor_type,
        mandate_id, notes, decision, risk_score, required_approvals,
        approvals_json, evaluation_json, status, intent_hash, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      intentId,
      catalogItemId,
      item.template_id,
      item.title,
      item.beneficiary,
      quantity,
      serverAmountUsd,
      clientClaimedAmountUsd,
      amountTamperDetected ? 1 : 0,
      isNewBankAccount ? 1 : 0,
      containsPhi ? 1 : 0,
      actorId,
      actorEmail,
      actorType,
      mandateId,
      notes,
      evaluation.decision,
      evaluation.riskScore,
      evaluation.requiredApprovals,
      '[]',
      JSON.stringify(evaluation),
      status,
      intentHash,
      now,
      now
    );

    const savedIntent = mapIntentRow(db.prepare('SELECT * FROM intents WHERE id = ?').get(intentId));
    const mandate = mandateId ? mandates.find((m) => m.id === mandateId) : null;

    const vaultEntry = await appendVault(`gate.${evaluation.decision.toLowerCase()}`, actorEmail, {
      intentId,
      templateId: item.template_id,
      beneficiary: item.beneficiary,
      serverAmountUsd,
      amountTamperDetected,
      riskScore: evaluation.riskScore,
      decision: evaluation.decision,
      status,
    });

    const kyaEnvelope = await buildKyaEnvelope({
      protocol: paymentNetwork,
      intent: savedIntent,
      evaluation,
      mandate,
      vaultEntry,
    });

    let executionToken = null;
    if (status === 'APPROVED') {
      executionToken = await issueExecutionToken(savedIntent);
    }

    return { intent: savedIntent, evaluation, executionToken, vaultEntry, kyaEnvelope };
  }

  // --- Static SPA Fallback ---
  function serveStatic(req, res, pathname) {
    if (!fs.existsSync(staticDir)) {
      sendJson(res, 404, { error: 'Not found (static dist not built)' });
      return;
    }
    const decoded = decodeURIComponent(pathname.split('?')[0]);
    const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
    const candidate = path.resolve(staticDir, rel);
    // Strict path traversal prevention
    if (!candidate.startsWith(path.resolve(staticDir) + path.sep) && candidate !== path.join(path.resolve(staticDir), 'index.html')) {
      sendJson(res, 403, { error: 'Forbidden path' });
      return;
    }
    let filePath = candidate;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      filePath = path.join(staticDir, 'index.html');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_MAP[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  }

  // --- Main HTTP Handler ---
  const server = http.createServer(async (req, res) => {
    const traceId = randomId('tr');
    const urlObj = new URL(req.url || '/', 'http://localhost');
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const ip = getClientIp(req);
    const isHttps = isRequestSecure(req);
    const isApi = pathname.startsWith('/api/') || matchHoneypot(pathname);

    applySecurityHeaders(res, { isApi, isHttps, isProd });

    // 1. Enforce HTTPS in production mode
    if (enforceHttps && !isHttps) {
      await logSecurityEvent({
        category: 'insecure_http_blocked',
        severity: 'medium',
        ip,
        reqPath: pathname,
        method,
        detail: { message: 'Plain HTTP rejected in production mode' },
        alsoVault: false,
      });
      sendJson(res, 426, { error: 'HTTPS is required', traceId });
      return;
    }

    // 2. Honeypot / Decoy routes (strictly isolated, zero real data/keys!)
    if (matchHoneypot(pathname)) {
      const rl = rateLimiter.check(`hp:${ip}`, { limit: 5, windowMs: 60000 });
      await logSecurityEvent({
        category: 'honeypot',
        severity: 'high',
        ip,
        reqPath: pathname,
        method,
        detail: { userAgent: String(req.headers['user-agent'] || '').slice(0, 180), throttled: !rl.allowed },
      });
      const decoy = buildHoneypotResponse(pathname);
      sendJson(res, rl.allowed ? decoy.statusCode : 429, decoy.body, rl.allowed ? {} : { 'Retry-After': String(rl.retryAfterSec) });
      return;
    }

    // 3. Restrict CORS + Origin validation
    const cors = checkCorsAndOrigin(req, allowedOrigins);
    if (cors.isBrowserOrigin) {
      res.setHeader('Vary', 'Origin');
      if (!cors.allowed) {
        if (!isProd) {
          console.warn(`[Sanad Origin Denied] origin=${cors.origin} host=${req.headers.host} secFetchSite=${req.headers['sec-fetch-site'] || ''}`);
        }
        await logSecurityEvent({
          category: 'origin_denied',
          severity: 'medium',
          ip,
          reqPath: pathname,
          method,
          detail: { origin: cors.origin },
          alsoVault: false,
        });
        sendJson(res, 403, { error: 'Origin not allowed', traceId });
        return;
      }
      res.setHeader('Access-Control-Allow-Origin', cors.origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token, X-Sanad-Attestation');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // 4. Global & Route-specific Rate Limiting for API
    if (isApi) {
      const isAuthRoute = pathname.startsWith('/api/auth/');
      const limitCfg = isAuthRoute ? { limit: 25, windowMs: 60000 } : { limit: 120, windowMs: 60000 };
      const rl = rateLimiter.check(`${isAuthRoute ? 'auth' : 'api'}:${ip}`, limitCfg);
      if (!rl.allowed) {
        await logSecurityEvent({
          category: 'rate_limit',
          severity: 'medium',
          ip,
          reqPath: pathname,
          method,
          detail: { retryAfterSec: rl.retryAfterSec },
          alsoVault: false,
        });
        sendJson(res, 429, { error: 'Too many requests', retryAfterSec: rl.retryAfterSec, traceId }, { 'Retry-After': String(rl.retryAfterSec) });
        return;
      }
    }

    // 5. Optional strict client attestation check on mutating API calls
    if (
      requireAttestation &&
      pathname.startsWith('/api/') &&
      pathname !== '/api/health' &&
      pathname !== '/api/attestation' &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)
    ) {
      const att = req.headers['x-sanad-attestation'];
      if (!verifyAttestationToken(att, cors.origin || 'same-origin', secrets.attestationSecret)) {
        await logSecurityEvent({
          category: 'attestation_failed',
          severity: 'high',
          ip,
          reqPath: pathname,
          method,
          detail: { origin: cors.origin },
        });
        sendJson(res, 403, { error: 'Invalid or missing client attestation token', traceId });
        return;
      }
    }

    try {
      // --- PUBLIC API ROUTES ---
      if (method === 'GET' && pathname === '/api/health') {
        const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
        sendJson(res, 200, {
          ok: true,
          service: 'sanad-proof-of-intent-gate',
          version: '1.0.0',
          algorithm: secrets.signingKeyPair.algorithm,
          keyId: secrets.signingKeyPair.keyId,
          publicKeyJwk: secrets.signingKeyPair.publicKeyJwk,
          googleOidcConfigured: Boolean(secrets.googleClientId),
          googleClientId: secrets.googleClientId || null,
          needsBootstrapSetup: userCount === 0,
          authenticated: Boolean(getSession(req)),
          globalFreeze: getGlobalFreeze(),
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/attestation') {
        const token = createAttestationToken(cors.origin || 'same-origin', secrets.attestationSecret, 900);
        sendJson(res, 200, { attestationToken: token, expiresInSeconds: 900 });
        return;
      }

      if (method === 'GET' && pathname === '/api/public/catalog') {
        sendJson(res, 200, {
          templates: PUBLIC_TEMPLATES,
          catalogOptions: PUBLIC_CATALOG_OPTIONS,
          protocols: KYA_PROTOCOLS,
        });
        return;
      }

      // --- AUTH ROUTES ---
      if (method === 'POST' && pathname === '/api/auth/setup') {
        const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
        if (userCount > 0) {
          sendJson(res, 409, { error: 'Bootstrap setup already completed' });
          return;
        }
        const body = await readJsonBody(req);
        strictKeys(body, ['email', 'password', 'name']);
        const email = cleanEmail(body.email);
        const name = cleanString(body.name, { min: 2, max: 80, required: true, field: 'name' });
        const password = cleanString(body.password, { min: 10, max: 128, required: true, field: 'password' });
        if (!isStrongPassword(password)) {
          throw new ValidationError('Password must be >=10 chars with uppercase, lowercase, number, and symbol');
        }
        const id = randomId('usr');
        db.prepare(`
          INSERT INTO users (id, email, name, role, password_hash, totp_enabled, created_at)
          VALUES (?, ?, ?, 'admin', ?, 0, ?)
        `).run(id, email, name, hashPassword(password), new Date().toISOString());
        const user = { id, email, name, role: 'admin', totpEnabled: false, googleLinked: false };
        const csrfToken = issueSession(res, req, user);
        await appendVault('auth.bootstrap_admin', email, { userId: id });
        sendJson(res, 201, { user, csrfToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        strictKeys(body, ['email', 'password', 'name']);
        const probe = detectInjectionProbe(body);
        if (probe) {
          await logSecurityEvent({ category: probe, severity: 'high', ip, reqPath: pathname, method, detail: { field: 'register' } });
        }
        const email = cleanEmail(body.email);
        const name = cleanString(body.name, { min: 2, max: 80, required: true, field: 'name' });
        const password = cleanString(body.password, { min: 10, max: 128, required: true, field: 'password' });
        if (!isStrongPassword(password)) {
          throw new ValidationError('Password must be >=10 chars with uppercase, lowercase, number, and symbol');
        }
        const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
        if (exists) {
          sendJson(res, 409, { error: 'Account already exists' });
          return;
        }
        // Self-registration ALWAYS gets least-privilege 'viewer' role (never trusts client role)
        const id = randomId('usr');
        db.prepare(`
          INSERT INTO users (id, email, name, role, password_hash, totp_enabled, created_at)
          VALUES (?, ?, ?, 'viewer', ?, 0, ?)
        `).run(id, email, name, hashPassword(password), new Date().toISOString());
        const user = { id, email, name, role: 'viewer', totpEnabled: false, googleLinked: false };
        const csrfToken = issueSession(res, req, user);
        await appendVault('auth.register', email, { userId: id, role: 'viewer' });
        sendJson(res, 201, { user, csrfToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        strictKeys(body, ['email', 'password', 'totpCode']);
        const probe = detectInjectionProbe(body);
        if (probe) {
          await logSecurityEvent({ category: probe, severity: 'high', ip, reqPath: pathname, method, detail: { route: 'login' } });
        }
        const email = cleanEmail(body.email);
        const password = cleanString(body.password, { min: 1, max: 128, required: true, field: 'password' });
        const row = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
        if (!row) {
          await logSecurityEvent({ category: 'auth_failed', severity: 'medium', ip, reqPath: pathname, method, actor: email, detail: { reason: 'unknown_user' }, alsoVault: false });
          sendJson(res, 401, { error: 'Invalid credentials' });
          return;
        }
        if (row.locked_until && new Date(row.locked_until).getTime() > Date.now()) {
          sendJson(res, 429, { error: 'Account temporarily locked due to failed attempts' });
          return;
        }
        if (!verifyPassword(password, row.password_hash)) {
          const nextFail = (row.failed_attempts || 0) + 1;
          const lockedUntil = nextFail >= 5 ? new Date(Date.now() + 5 * 60 * 1000).toISOString() : null;
          db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(nextFail, lockedUntil, row.id);
          await logSecurityEvent({ category: 'auth_failed', severity: nextFail >= 5 ? 'high' : 'medium', ip, reqPath: pathname, method, actor: email, detail: { attempts: nextFail, locked: Boolean(lockedUntil) } });
          sendJson(res, 401, { error: 'Invalid credentials' });
          return;
        }
        if (row.totp_enabled && !verifyTotpCode(row.totp_secret, body.totpCode)) {
          sendJson(res, 401, { error: 'Valid 6-digit MFA (TOTP) code required', mfaRequired: true });
          return;
        }
        db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(row.id);
        const user = { id: row.id, email: row.email, name: row.name, role: row.role, totpEnabled: Boolean(row.totp_enabled), googleLinked: Boolean(row.google_sub) };
        const csrfToken = issueSession(res, req, user);
        await appendVault('auth.login', row.email, { mfaUsed: Boolean(row.totp_enabled) });
        sendJson(res, 200, { user, csrfToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/google') {
        const body = await readJsonBody(req);
        strictKeys(body, ['credential']);
        const credential = cleanString(body.credential, { min: 20, max: 4096, required: true, field: 'credential' });
        if (!secrets.googleClientId) {
          sendJson(res, 503, { error: 'GOOGLE_CLIENT_ID not configured on server' });
          return;
        }
        let googleUser;
        try {
          googleUser = await googleVerifier(credential, secrets.googleClientId);
        } catch (err) {
          await logSecurityEvent({ category: 'google_oidc_failed', severity: 'high', ip, reqPath: pathname, method, detail: { message: err.message } });
          sendJson(res, 401, { error: 'Google ID token verification failed' });
          return;
        }
        let row = db.prepare('SELECT * FROM users WHERE google_sub = ? OR email = ?').get(googleUser.sub, googleUser.email);
        if (!row) {
          const id = randomId('usr');
          db.prepare(`
            INSERT INTO users (id, email, name, role, google_sub, totp_enabled, created_at)
            VALUES (?, ?, ?, 'viewer', ?, 0, ?)
          `).run(id, googleUser.email, googleUser.name, googleUser.sub, new Date().toISOString());
          row = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
        } else if (!row.google_sub) {
          db.prepare('UPDATE users SET google_sub = ? WHERE id = ?').run(googleUser.sub, row.id);
        }
        const user = { id: row.id, email: row.email, name: row.name, role: row.role, totpEnabled: Boolean(row.totp_enabled), googleLinked: true };
        const csrfToken = issueSession(res, req, user);
        await appendVault('auth.google_oidc_login', row.email, { sub: googleUser.sub, hostedDomain: googleUser.hostedDomain });
        sendJson(res, 200, { user, csrfToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/reset/request') {
        const body = await readJsonBody(req);
        strictKeys(body, ['email']);
        const email = cleanEmail(body.email);
        const row = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
        let debugResetToken = null;
        if (row) {
          const rawToken = generateOpaqueToken(32);
          const now = new Date();
          const exp = new Date(now.getTime() + RESET_TTL_MS);
          db.prepare(`
            INSERT INTO password_resets (token_hash, user_id, expires_at, created_at)
            VALUES (?, ?, ?, ?)
          `).run(sha256Token(rawToken), row.id, exp.toISOString(), now.toISOString());
          await appendVault('auth.reset_requested', email, { ttlMinutes: 15 });
          // NEVER expose reset token in production responses!
          if (!isProd) debugResetToken = rawToken;
        }
        sendJson(res, 200, {
          ok: true,
          message: 'If the account exists, a 15-minute reset link has been issued.',
          ...(debugResetToken ? { devResetToken: debugResetToken } : {}),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/reset/confirm') {
        const body = await readJsonBody(req);
        strictKeys(body, ['token', 'newPassword']);
        const token = cleanString(body.token, { min: 16, max: 256, required: true, field: 'token' });
        const newPassword = cleanString(body.newPassword, { min: 10, max: 128, required: true, field: 'newPassword' });
        if (!isStrongPassword(newPassword)) {
          throw new ValidationError('Password must be >=10 chars with uppercase, lowercase, number, and symbol');
        }
        const tokenHash = sha256Token(token);
        const row = db.prepare('SELECT * FROM password_resets WHERE token_hash = ?').get(tokenHash);
        if (!row || row.used_at || new Date(row.expires_at).getTime() <= Date.now()) {
          sendJson(res, 400, { error: 'Reset token is invalid or expired' });
          return;
        }
        const now = new Date().toISOString();
        db.prepare('UPDATE password_resets SET used_at = ? WHERE token_hash = ?').run(now, tokenHash);
        db.prepare('UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?').run(hashPassword(newPassword), row.user_id);
        // Revoke ALL active sessions upon password reset
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.user_id);
        await appendVault('auth.password_reset_completed', row.user_id, { sessionsRevoked: true });
        sendJson(res, 200, { ok: true, message: 'Password updated and all prior sessions revoked.' });
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const session = getSession(req);
        if (!session) {
          sendJson(res, 401, { error: 'Not authenticated' });
          return;
        }
        sendJson(res, 200, { user: session.user, csrfToken: session.csrfToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/logout') {
        const session = getSession(req);
        if (session) {
          if (!requireCsrf(req, res, session, ip, pathname)) return;
          db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(session.tokenHash);
          await appendVault('auth.logout', session.user.email, {});
        }
        const secure = isProd || isRequestSecure(req);
        res.setHeader('Set-Cookie', [clearCookie(SESSION_COOKIE, secure), clearCookie(CSRF_COOKIE, secure)]);
        sendJson(res, 200, { ok: true });
        return;
      }

      // --- AUTHENTICATED MFA ENROLLMENT ---
      if (method === 'POST' && pathname === '/api/auth/mfa/setup') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const secret = generateTotpSecret();
        db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?').run(secret, session.user.id);
        sendJson(res, 200, {
          secret,
          otpauthUri: `otpauth://totp/Sanad:${encodeURIComponent(session.user.email)}?secret=${secret}&issuer=Sanad`,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/mfa/confirm') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const body = await readJsonBody(req);
        strictKeys(body, ['code']);
        const userRow = db.prepare('SELECT totp_secret FROM users WHERE id = ?').get(session.user.id);
        if (!userRow?.totp_secret || !verifyTotpCode(userRow.totp_secret, body.code)) {
          sendJson(res, 400, { error: 'Invalid 6-digit TOTP code' });
          return;
        }
        db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(session.user.id);
        await appendVault('auth.mfa_enabled', session.user.email, {});
        sendJson(res, 200, { ok: true, totpEnabled: true });
        return;
      }

      // --- IN-PATH PRE-EXECUTION GATE ---
      if (method === 'POST' && pathname === '/api/gate/check') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const body = await readJsonBody(req);
        const probe = detectInjectionProbe(body);
        if (probe) {
          await logSecurityEvent({ category: probe, severity: 'high', ip, reqPath: pathname, method, actor: session.user.email, detail: { route: 'gate/check' } });
        }
        const result = await evaluateAndCreateIntent({
          body,
          actorEmail: session.user.email,
          actorId: session.user.id,
          ip,
          reqPath: pathname,
          method,
        });
        sendJson(res, result.intent.decision === 'BLOCKED' ? 403 : 200, result);
        return;
      }

      // --- UNIFIED WEBHOOK CONNECTOR (DevOps, HR, Legal, Healthcare, Finance) ---
      const webhookMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9-]+)$/);
      if (method === 'POST' && webhookMatch) {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const templateAlias = normalizeTemplateId(webhookMatch[1]);
        const body = await readJsonBody(req);
        const result = await evaluateAndCreateIntent({
          body: { ...body, catalogItemId: body.catalogItemId || (templateAlias === 'finance_bec' ? 'cat_bec_demo' : 'cat_prod_db') },
          actorEmail: session.user.email,
          actorId: session.user.id,
          ip,
          reqPath: pathname,
          method,
        });
        sendJson(res, result.intent.decision === 'BLOCKED' ? 403 : 200, { connector: webhookMatch[1], ...result });
        return;
      }

      // --- PROTECTED EXECUTION ENDPOINT (BLOCKS DIRECT BYPASS!) ---
      if (method === 'POST' && pathname === '/api/execute') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const body = await readJsonBody(req);
        strictKeys(body, ['intentId', 'executionToken', 'amountUsd']);

        const intentId = cleanString(body.intentId || '', { max: 64, field: 'intentId' });
        const tok = body.executionToken;

        // 1. Refuse missing execution ticket immediately
        if (!tok || typeof tok !== 'object' || !tok.tokenId || !tok.signatureB64) {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, reason: 'Direct execution attempted without server-signed executionToken' },
          });
          sendJson(res, 403, { error: 'Direct execution denied: valid server-signed executionToken required' });
          return;
        }

        // 2. Global kill switch check at execution time too
        if (getGlobalFreeze()) {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, reason: 'Global emergency freeze active' },
          });
          sendJson(res, 403, { error: 'Execution denied: Global Kill Switch is active' });
          return;
        }

        // 3. Look up token + intent in DB
        const tokenRow = db.prepare('SELECT * FROM execution_tokens WHERE token_id = ?').get(String(tok.tokenId));
        if (!tokenRow || tokenRow.intent_id !== intentId) {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, tokenId: tok.tokenId, reason: 'Unknown or mismatched executionToken' },
          });
          sendJson(res, 403, { error: 'Invalid executionToken' });
          return;
        }
        if (tokenRow.used_at) {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, tokenId: tok.tokenId, reason: 'Replayed single-use executionToken' },
          });
          sendJson(res, 403, { error: 'Execution token already consumed (replay blocked)' });
          return;
        }
        if (new Date(tokenRow.expires_at).getTime() <= Date.now()) {
          sendJson(res, 403, { error: 'Execution token expired' });
          return;
        }

        const intentRow = db.prepare('SELECT * FROM intents WHERE id = ?').get(intentId);
        if (!intentRow || intentRow.status !== 'APPROVED') {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, status: intentRow?.status || 'missing', reason: 'Intent not approved' },
          });
          sendJson(res, 403, { error: 'Execution denied: intent is not approved' });
          return;
        }

        // 4. Re-check mandate status (instant kill-switch enforcement even if token was issued earlier!)
        if (intentRow.mandate_id) {
          const mnd = db.prepare('SELECT status FROM mandates WHERE id = ?').get(intentRow.mandate_id);
          if (!mnd || mnd.status !== 'active') {
            await logSecurityEvent({
              category: 'gate_bypass',
              severity: 'critical',
              ip,
              reqPath: pathname,
              method,
              actor: session.user.email,
              detail: { intentId, mandateId: intentRow.mandate_id, reason: 'Mandate revoked after approval' },
            });
            sendJson(res, 403, { error: 'Execution denied: agent mandate was revoked via Kill Switch' });
            return;
          }
        }

        // 5. Verify server Ed25519 signature & ensure client did not alter amount!
        const expectedPayload = {
          tokenId: tokenRow.token_id,
          intentId: tokenRow.intent_id,
          intentHash: tokenRow.intent_hash,
          serverAmountUsd: tokenRow.server_amount_usd,
          beneficiary: intentRow.beneficiary,
          expiresAt: tokenRow.expires_at,
        };
        const sigValid = await verifyPayload(
          expectedPayload,
          tok.signatureB64,
          secrets.signingKeyPair.publicKeyJwk,
          secrets.signingKeyPair.algorithm
        );
        if (!sigValid || !safeEqual(tok.signatureB64, tokenRow.signature_b64)) {
          await logSecurityEvent({
            category: 'gate_bypass',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, reason: 'Forged executionToken signature' },
          });
          sendJson(res, 403, { error: 'Execution denied: forged executionToken signature' });
          return;
        }

        if (body.amountUsd !== undefined && Math.abs(Number(body.amountUsd) - tokenRow.server_amount_usd) > 0.01) {
          await logSecurityEvent({
            category: 'price_tampering',
            severity: 'critical',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { intentId, claimedAtExec: body.amountUsd, authorized: tokenRow.server_amount_usd },
          });
          sendJson(res, 403, { error: 'Execution denied: amount differs from signed server authorization' });
          return;
        }

        // 6. Atomically consume single-use ticket & commit execution
        const now = new Date().toISOString();
        const upd = db.prepare('UPDATE execution_tokens SET used_at = ? WHERE token_id = ? AND used_at IS NULL').run(now, tokenRow.token_id);
        if (upd.changes !== 1) {
          sendJson(res, 403, { error: 'Execution token already consumed' });
          return;
        }
        db.prepare('UPDATE intents SET status = ?, updated_at = ? WHERE id = ?').run('EXECUTED', now, intentId);
        if (intentRow.mandate_id && intentRow.server_amount_usd > 0) {
          db.prepare('UPDATE mandates SET spent_usd = spent_usd + ? WHERE id = ?').run(intentRow.server_amount_usd, intentRow.mandate_id);
        }
        const vaultEntry = await appendVault('execution.verified_commit', session.user.email, {
          intentId,
          tokenId: tokenRow.token_id,
          serverAmountUsd: tokenRow.server_amount_usd,
          beneficiary: intentRow.beneficiary,
        });
        sendJson(res, 200, {
          ok: true,
          executed: true,
          intentId,
          serverAmountUsd: tokenRow.server_amount_usd,
          vaultEntry,
        });
        return;
      }

      // --- INTENTS & MULTIPLAYER OVERSIGHT ---
      if (method === 'GET' && pathname === '/api/intents') {
        const session = requireAuth(req, res);
        if (!session) return;
        const rows = db.prepare('SELECT * FROM intents ORDER BY created_at DESC LIMIT 100').all().map(mapIntentRow);
        sendJson(res, 200, { intents: rows });
        return;
      }

      const approveMatch = pathname.match(/^\/api\/intents\/([a-z0-9_]+)\/approve$/);
      if (method === 'POST' && approveMatch) {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        if (!requireRole(res, session, ['approver', 'admin'], ip, pathname, method)) return;

        const intentId = approveMatch[1];
        const row = db.prepare('SELECT * FROM intents WHERE id = ?').get(intentId);
        if (!row) {
          sendJson(res, 404, { error: 'Intent not found' });
          return;
        }
        if (row.status !== 'PENDING') {
          sendJson(res, 409, { error: `Intent cannot be approved from status ${row.status}` });
          return;
        }
        const body = await readJsonBody(req);
        strictKeys(body, ['decision', 'note', 'totpCode']);
        const act = cleanEnum(body.decision || 'approve', ['approve', 'reject'], 'decision');
        const note = sanitizeTextForStorage(cleanString(body.note || '', { max: 300, field: 'note' }));

        if (act === 'reject') {
          const now = new Date().toISOString();
          db.prepare('UPDATE intents SET status = ?, updated_at = ? WHERE id = ?').run('REJECTED', now, intentId);
          const vaultEntry = await appendVault('oversight.rejected', session.user.email, { intentId, note });
          sendJson(res, 200, { intent: mapIntentRow(db.prepare('SELECT * FROM intents WHERE id = ?').get(intentId)), vaultEntry });
          return;
        }

        const approvals = JSON.parse(row.approvals_json);
        if (approvals.some((a) => a.approverId === session.user.id)) {
          sendJson(res, 409, { error: 'Dual-control rule: same reviewer cannot co-sign twice' });
          return;
        }
        const sig = await signPayload({ intentId, intentHash: row.intent_hash, approver: session.user.email, note }, secrets.signingKeyPair);
        approvals.push({
          approverId: session.user.id,
          approverEmail: session.user.email,
          approverRole: session.user.role,
          note,
          signatureB64: sig.signatureB64,
          timestamp: new Date().toISOString(),
        });
        const newStatus = approvals.length >= row.required_approvals ? 'APPROVED' : 'PENDING';
        const now = new Date().toISOString();
        db.prepare('UPDATE intents SET approvals_json = ?, status = ?, updated_at = ? WHERE id = ?').run(
          JSON.stringify(approvals),
          newStatus,
          now,
          intentId
        );
        const updated = mapIntentRow(db.prepare('SELECT * FROM intents WHERE id = ?').get(intentId));
        const vaultEntry = await appendVault('oversight.co_signed', session.user.email, {
          intentId,
          approvalCount: approvals.length,
          requiredApprovals: row.required_approvals,
          status: newStatus,
        });
        const executionToken = newStatus === 'APPROVED' ? await issueExecutionToken(updated) : null;
        sendJson(res, 200, { intent: updated, executionToken, vaultEntry });
        return;
      }

      // --- MANDATES & KILL SWITCH ---
      if (method === 'GET' && pathname === '/api/mandates') {
        const session = requireAuth(req, res);
        if (!session) return;
        sendJson(res, 200, { mandates: getAllMandates(), globalFreeze: getGlobalFreeze() });
        return;
      }

      if (method === 'POST' && pathname === '/api/mandates') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        if (!requireRole(res, session, ['admin'], ip, pathname, method)) return;
        const body = await readJsonBody(req);
        strictKeys(body, ['agentName', 'agentType', 'department', 'maxAmountUsd', 'ttlDays', 'scopeLabelAr', 'scopeLabelEn']);
        const agentName = cleanString(body.agentName, { min: 2, max: 64, required: true, field: 'agentName' });
        const agentType = cleanEnum(body.agentType || 'ai_agent', ['ai_agent', 'coding_agent'], 'agentType');
        const department = normalizeTemplateId(cleanString(body.department, { min: 2, max: 40, required: true, field: 'department' }));
        const maxAmountUsd = cleanInteger(body.maxAmountUsd, { min: 0, max: 10000000, field: 'maxAmountUsd', fallback: 0 });
        const ttlDays = cleanInteger(body.ttlDays, { min: 1, max: 365, field: 'ttlDays', fallback: 30 });
        const id = randomId('mnd');
        const agentId = randomId('agent');
        const now = new Date();
        const expiresAt = new Date(now.getTime() + ttlDays * 86400000).toISOString();
        db.prepare(`
          INSERT INTO mandates (
            id, agent_id, agent_name, agent_type, delegator_name, delegator_email, delegator_role,
            department, scope_label_ar, scope_label_en, max_amount_usd, spent_usd,
            allowed_tools_json, protocols_json, status, created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?, ?)
        `).run(
          id, agentId, agentName, agentType, session.user.name, session.user.email, session.user.role,
          department,
          cleanString(body.scopeLabelAr || 'تفويض محدود الصلاحية', { max: 120 }),
          cleanString(body.scopeLabelEn || 'Scoped least-privilege mandate', { max: 120 }),
          maxAmountUsd,
          JSON.stringify(['sanad.intent.submit']),
          JSON.stringify(['visa_tap', 'mastercard_vi', 'stripe_acp', 'google_ap2']),
          now.toISOString(),
          expiresAt
        );
        await appendVault('kya.mandate_issued', session.user.email, { mandateId: id, agentName, maxAmountUsd, ttlDays });
        sendJson(res, 201, { mandate: mapMandateRow(db.prepare('SELECT * FROM mandates WHERE id = ?').get(id)) });
        return;
      }

      const killMatch = pathname.match(/^\/api\/mandates\/([a-z0-9_]+)\/(kill|restore)$/);
      if (method === 'POST' && killMatch) {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        if (!requireRole(res, session, ['approver', 'admin'], ip, pathname, method)) return;
        const [, mandateId, action] = killMatch;
        const existing = db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
        if (!existing) {
          sendJson(res, 404, { error: 'Mandate not found' });
          return;
        }
        const newStatus = action === 'kill' ? 'killed' : 'active';
        if (action === 'restore' && session.user.role !== 'admin') {
          sendJson(res, 403, { error: 'Only admin can restore a killed mandate' });
          return;
        }
        db.prepare('UPDATE mandates SET status = ? WHERE id = ?').run(newStatus, mandateId);
        await appendVault(action === 'kill' ? 'killswitch.mandate_revoked' : 'killswitch.mandate_restored', session.user.email, {
          mandateId,
          agentName: existing.agent_name,
        });
        sendJson(res, 200, { mandate: mapMandateRow(db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId)) });
        return;
      }

      if (method === 'POST' && pathname === '/api/admin/freeze') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        if (!requireRole(res, session, ['admin'], ip, pathname, method)) return;
        const body = await readJsonBody(req);
        strictKeys(body, ['freeze']);
        const freeze = Boolean(body.freeze);
        db.prepare('UPDATE system_state SET value = ?, updated_at = ? WHERE key = ?').run(freeze ? 'true' : 'false', new Date().toISOString(), 'global_freeze');
        await appendVault(freeze ? 'killswitch.global_freeze_on' : 'killswitch.global_freeze_off', session.user.email, { freeze });
        sendJson(res, 200, { globalFreeze: freeze });
        return;
      }

      // --- ADMIN-ONLY POLICIES & SECURITY MONITORING ---
      if (method === 'GET' && pathname === '/api/admin/policies') {
        const session = requireAuth(req, res);
        if (!session || !requireRole(res, session, ['admin'], ip, pathname, method)) return;
        sendJson(res, 200, { policies: getAllPolicies(), vendorWhitelist: getWhitelist() });
        return;
      }

      const polMatch = pathname.match(/^\/api\/admin\/policies\/([a-z0-9_]+)$/);
      if (method === 'PATCH' && polMatch) {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        if (!requireRole(res, session, ['admin'], ip, pathname, method)) return;
        const existing = db.prepare('SELECT * FROM policies WHERE id = ?').get(polMatch[1]);
        if (!existing) {
          sendJson(res, 404, { error: 'Policy not found' });
          return;
        }
        const body = await readJsonBody(req);
        strictKeys(body, ['maxAmountUsd', 'requireDualApproval', 'requireOutOfBandFido', 'requireHumanOversight', 'blockNewIban', 'enabled']);
        db.prepare(`
          UPDATE policies SET
            max_amount_usd = ?, require_dual_approval = ?, require_out_of_band_fido = ?,
            require_human_oversight = ?, block_new_iban = ?, enabled = ?, updated_at = ?
          WHERE id = ?
        `).run(
          body.maxAmountUsd !== undefined ? cleanInteger(body.maxAmountUsd, { min: 0, max: 100000000 }) : existing.max_amount_usd,
          body.requireDualApproval !== undefined ? (body.requireDualApproval ? 1 : 0) : existing.require_dual_approval,
          body.requireOutOfBandFido !== undefined ? (body.requireOutOfBandFido ? 1 : 0) : existing.require_out_of_band_fido,
          body.requireHumanOversight !== undefined ? (body.requireHumanOversight ? 1 : 0) : existing.require_human_oversight,
          body.blockNewIban !== undefined ? (body.blockNewIban ? 1 : 0) : existing.block_new_iban,
          body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled,
          new Date().toISOString(),
          polMatch[1]
        );
        await appendVault('policy.updated', session.user.email, { policyId: polMatch[1] });
        sendJson(res, 200, { policy: mapPolicyRow(db.prepare('SELECT * FROM policies WHERE id = ?').get(polMatch[1])) });
        return;
      }

      if (method === 'GET' && pathname === '/api/admin/security-events') {
        const session = requireAuth(req, res);
        if (!session || !requireRole(res, session, ['admin'], ip, pathname, method)) return;
        const rows = db.prepare('SELECT * FROM security_events ORDER BY created_at DESC LIMIT 100').all().map((r) => ({
          id: r.id,
          category: r.category,
          severity: r.severity,
          ip: r.ip,
          path: r.path,
          method: r.method,
          actor: r.actor,
          detail: JSON.parse(r.detail_json),
          createdAt: r.created_at,
        }));
        sendJson(res, 200, { events: rows });
        return;
      }

      // --- SAFE EVIDENCE FILE UPLOAD (Magic-Byte + MIME + Size Cap) ---
      if (method === 'POST' && pathname === '/api/evidence/upload') {
        const session = requireAuth(req, res);
        if (!session || !requireCsrf(req, res, session, ip, pathname)) return;
        const body = await readJsonBody(req);
        strictKeys(body, ['filename', 'mimeType', 'contentBase64', 'intentId']);
        const rawB64 = cleanString(body.contentBase64, { min: 1, max: Math.ceil(MAX_UPLOAD_BYTES * 1.4), required: true, field: 'contentBase64' });
        const buffer = Buffer.from(rawB64, 'base64');
        const check = validateUploadedFile({
          buffer,
          mimeType: body.mimeType,
          originalName: body.filename,
        });
        if (!check.valid) {
          await logSecurityEvent({
            category: 'upload_rejected',
            severity: 'high',
            ip,
            reqPath: pathname,
            method,
            actor: session.user.email,
            detail: { reason: check.reason, mimeType: body.mimeType },
          });
          sendJson(res, 400, { error: check.reason });
          return;
        }
        if (uploadsDir) {
          fs.writeFileSync(path.join(uploadsDir, check.storedFilename), buffer, { mode: 0o600 });
        }
        const id = randomId('upl');
        db.prepare(`
          INSERT INTO uploads (id, intent_id, stored_filename, mime_type, size_bytes, sha256, uploaded_by, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(id, body.intentId || null, check.storedFilename, check.mimeType, check.sizeBytes, check.sha256, session.user.email, new Date().toISOString());
        await appendVault('evidence.uploaded', session.user.email, { uploadId: id, mimeType: check.mimeType, sizeBytes: check.sizeBytes, sha256: check.sha256 });
        sendJson(res, 201, { id, storedFilename: check.storedFilename, sizeBytes: check.sizeBytes, sha256: check.sha256 });
        return;
      }

      // --- VAULT, VERIFICATION, KYA ENVELOPE, DOSSIER & VISA 10.4 ---
      if (method === 'GET' && pathname === '/api/vault') {
        const session = requireAuth(req, res);
        if (!session) return;
        const entries = db.prepare('SELECT * FROM audit_vault ORDER BY seq ASC LIMIT 500').all().map(mapVaultRow);
        sendJson(res, 200, { entries });
        return;
      }

      if (method === 'GET' && pathname === '/api/vault/verify') {
        const session = requireAuth(req, res);
        if (!session) return;
        const entries = db.prepare('SELECT * FROM audit_vault ORDER BY seq ASC').all().map(mapVaultRow);
        const verification = await verifyVaultChain(entries);
        sendJson(res, 200, verification);
        return;
      }

      if (method === 'GET' && pathname === '/api/dossier') {
        const session = requireAuth(req, res);
        if (!session || !requireRole(res, session, ['approver', 'admin'], ip, pathname, method)) return;
        const vaultEntries = db.prepare('SELECT * FROM audit_vault ORDER BY seq ASC').all().map(mapVaultRow);
        const vaultVerification = await verifyVaultChain(vaultEntries);
        const mandates = getAllMandates();
        const intents = db.prepare('SELECT * FROM intents ORDER BY created_at DESC').all().map(mapIntentRow);
        const securityEvents = db.prepare('SELECT * FROM security_events').all();
        const dossier = await generateComplianceDossier({
          vaultEntries,
          vaultVerification,
          mandates,
          intents,
          securityEvents,
          keyPair: secrets.signingKeyPair,
          googleAuthConfigured: Boolean(secrets.googleClientId),
        });
        sendJson(res, 200, dossier);
        return;
      }

      const disputeMatch = pathname.match(/^\/api\/disputes\/([a-z0-9_]+)$/);
      if (method === 'GET' && disputeMatch) {
        const session = requireAuth(req, res);
        if (!session) return;
        const intentRow = db.prepare('SELECT * FROM intents WHERE id = ?').get(disputeMatch[1]);
        if (!intentRow) {
          sendJson(res, 404, { error: 'Intent not found' });
          return;
        }
        const intent = mapIntentRow(intentRow);
        const vaultEntries = db.prepare('SELECT * FROM audit_vault ORDER BY seq ASC').all().map(mapVaultRow);
        const mandateRow = intent.mandateId ? db.prepare('SELECT * FROM mandates WHERE id = ?').get(intent.mandateId) : null;
        const packet = await generateVisaDisputePacket({
          intent,
          vaultEntries,
          mandate: mandateRow ? mapMandateRow(mandateRow) : null,
          keyPair: secrets.signingKeyPair,
        });
        sendJson(res, 200, packet);
        return;
      }

      const kyaMatch = pathname.match(/^\/api\/kya\/([a-z0-9_]+)$/);
      if (method === 'GET' && kyaMatch) {
        const session = requireAuth(req, res);
        if (!session) return;
        const protocol = cleanEnum(urlObj.searchParams.get('protocol') || 'visa_tap', ['visa_tap', 'mastercard_vi', 'stripe_acp', 'google_ap2'], 'protocol');
        const intentRow = db.prepare('SELECT * FROM intents WHERE id = ?').get(kyaMatch[1]);
        if (!intentRow) {
          sendJson(res, 404, { error: 'Intent not found' });
          return;
        }
        const intent = mapIntentRow(intentRow);
        const mandateRow = intent.mandateId ? db.prepare('SELECT * FROM mandates WHERE id = ?').get(intent.mandateId) : null;
        const entryRow = db.prepare('SELECT * FROM audit_vault WHERE payload_json LIKE ? ORDER BY seq ASC LIMIT 1').get(`%${intent.id}%`);
        const envelope = await buildKyaEnvelope({
          protocol,
          intent,
          evaluation: intent.evaluation,
          mandate: mandateRow ? mapMandateRow(mandateRow) : null,
          vaultEntry: entryRow ? mapVaultRow(entryRow) : null,
        });
        sendJson(res, 200, envelope);
        return;
      }

      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: 'API route not found', traceId });
        return;
      }

      // Non-API -> serve hardened static build
      serveStatic(req, res, pathname);
    } catch (err) {
      if (err instanceof ValidationError || err.statusCode === 400 || err.statusCode === 413) {
        sendJson(res, err.statusCode || 400, { error: err.message, traceId });
        return;
      }
      // Never leak stack traces or internal details in production
      await logSecurityEvent({
        category: 'server_error',
        severity: 'high',
        ip,
        reqPath: pathname,
        method,
        detail: { traceId, code: err.name || 'Error' },
        alsoVault: false,
      });
      sendJson(res, 500, {
        error: isProd ? 'Internal server error' : err.message,
        traceId,
      });
    }
  });

  return {
    server,
    db,
    secrets,
    rateLimiter,
    close: () =>
      new Promise((resolve) => {
        server.close(() => {
          db.close();
          resolve();
        });
      }),
  };
}

// Direct CLI execution: node server/index.js
const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  const port = Number(process.env.SANAD_PORT || 8787);
  const { server, secrets } = await createSanadServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`[Sanad Gate] listening on http://127.0.0.1:${port}`);
    console.log(`[Sanad Gate] keyId=${secrets.signingKeyPair.keyId} alg=${secrets.signingKeyPair.algorithm} source=${secrets.source}`);
    console.log(`[Sanad Gate] Google OIDC configured: ${Boolean(secrets.googleClientId)}`);
  });
}
