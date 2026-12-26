/**
 * Sanad (سند) — Hardened SQLite Database Layer (Node.js 22 native node:sqlite)
 * - 100% Parameterized Queries / Prepared Statements (SQLi immune)
 * - DB-level Append-Only Triggers on audit_vault (blocks UPDATE and DELETE)
 * - Hashed session tokens and hashed single-use 15-min password reset tokens
 * - Authoritative server-side catalog_items table (never trusts client prices)
 * - Least-privilege repository functions & strict column projections (never returns password_hash / totp_secret)
 */

import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_POLICIES, DEFAULT_VENDOR_WHITELIST, createSeedMandates } from './core/templates.js';

export const AUTHORITATIVE_CATALOG = [
  { id: 'cat_cloud_q4', templateId: 'finance_bec', title: 'Cloud Q4 Invoice Settlement', beneficiary: 'Delta Cloud Infrastructure', unitPriceUsd: 450, isNewBankAccount: 0 },
  { id: 'cat_bec_demo', templateId: 'finance_bec', title: 'Urgent Vendor IBAN Change & Wire', beneficiary: 'Nordic Cloud Systems GmbH (Unverified IBAN)', unitPriceUsd: 123005, isNewBankAccount: 1 },
  { id: 'cat_hw_po', templateId: 'procurement', title: 'Compute Server Hardware PO', beneficiary: 'Al-Noor Enterprise Hardware LLC', unitPriceUsd: 14250, isNewBankAccount: 0 },
  { id: 'cat_msa_legal', templateId: 'legal_compliance', title: 'AI Vendor MSA Indemnity Clause', beneficiary: 'Meridian Data Governance LLP', unitPriceUsd: 85000, isNewBankAccount: 0 },
  { id: 'cat_hr_offer', templateId: 'hr_recruiting', title: 'Senior Engineer Offer (AI-Screened)', beneficiary: 'Candidate #HR-2026-0418', unitPriceUsd: 112000, isNewBankAccount: 0 },
  { id: 'cat_prod_db', templateId: 'devops_security', title: 'Production Payments DB Migration', beneficiary: 'prod-payments-primary (eu-central-1)', unitPriceUsd: 0, isNewBankAccount: 0 },
  { id: 'cat_sales_disc', templateId: 'sales_exec', title: 'Enterprise Annual Discount Override', beneficiary: 'Crescent Logistics Corp', unitPriceUsd: 14000, isNewBankAccount: 0 },
  { id: 'cat_health_phi', templateId: 'healthcare', title: 'AI-Assisted Clinical Plan Review', beneficiary: 'Clinical Record (tokenized)', unitPriceUsd: 0, isNewBankAccount: 0 },
  { id: 'cat_escrow_re', templateId: 'real_estate', title: 'Real Estate Escrow Closing Wire', beneficiary: 'Nile Escrow Trust Account', unitPriceUsd: 185000, isNewBankAccount: 1 },
];

export function openDatabase(dbPath = ':memory:') {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    try {
      fs.chmodSync(dbPath, 0o600);
    } catch {
      // ignore on non-POSIX
    }
  }

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS system_state (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('viewer', 'approver', 'admin')),
      password_hash TEXT,
      google_sub TEXT UNIQUE,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      csrf_token TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS catalog_items (
      id TEXT PRIMARY KEY,
      template_id TEXT NOT NULL,
      title TEXT NOT NULL,
      beneficiary TEXT NOT NULL,
      unit_price_usd REAL NOT NULL,
      is_new_bank_account INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS vendor_whitelist (
      name TEXT PRIMARY KEY,
      added_by TEXT,
      added_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      template_id TEXT NOT NULL,
      name_ar TEXT NOT NULL,
      name_en TEXT NOT NULL,
      max_amount_usd REAL NOT NULL,
      require_dual_approval INTEGER NOT NULL,
      require_out_of_band_fido INTEGER NOT NULL,
      require_human_oversight INTEGER NOT NULL,
      block_new_iban INTEGER NOT NULL,
      enabled INTEGER NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS mandates (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      agent_type TEXT NOT NULL,
      delegator_name TEXT NOT NULL,
      delegator_email TEXT NOT NULL,
      delegator_role TEXT NOT NULL,
      department TEXT NOT NULL,
      scope_label_ar TEXT NOT NULL,
      scope_label_en TEXT NOT NULL,
      max_amount_usd REAL NOT NULL,
      spent_usd REAL NOT NULL DEFAULT 0,
      allowed_tools_json TEXT NOT NULL,
      protocols_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active', 'revoked', 'killed')),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS intents (
      id TEXT PRIMARY KEY,
      catalog_item_id TEXT NOT NULL,
      template_id TEXT NOT NULL,
      title TEXT NOT NULL,
      beneficiary TEXT NOT NULL,
      quantity INTEGER NOT NULL,
      server_amount_usd REAL NOT NULL,
      client_claimed_amount_usd REAL,
      amount_tamper_detected INTEGER NOT NULL DEFAULT 0,
      is_new_bank_account INTEGER NOT NULL DEFAULT 0,
      contains_phi INTEGER NOT NULL DEFAULT 0,
      actor_id TEXT NOT NULL,
      actor_email TEXT NOT NULL,
      actor_type TEXT NOT NULL,
      mandate_id TEXT,
      notes TEXT,
      decision TEXT NOT NULL CHECK(decision IN ('ALLOW', 'STEP_UP', 'BLOCKED')),
      risk_score INTEGER NOT NULL,
      required_approvals INTEGER NOT NULL,
      approvals_json TEXT NOT NULL,
      evaluation_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING', 'APPROVED', 'EXECUTED', 'REJECTED', 'BLOCKED')),
      intent_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS execution_tokens (
      token_id TEXT PRIMARY KEY,
      intent_id TEXT NOT NULL REFERENCES intents(id),
      intent_hash TEXT NOT NULL,
      server_amount_usd REAL NOT NULL,
      signature_b64 TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_vault (
      seq INTEGER PRIMARY KEY,
      prev_hash TEXT NOT NULL,
      event_type TEXT NOT NULL,
      actor TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      key_id TEXT NOT NULL,
      signature_b64 TEXT NOT NULL,
      public_key_jwk_json TEXT NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS audit_vault_no_update
    BEFORE UPDATE ON audit_vault
    BEGIN
      SELECT RAISE(ABORT, 'Append-only audit_vault: UPDATE forbidden');
    END;

    CREATE TRIGGER IF NOT EXISTS audit_vault_no_delete
    BEFORE DELETE ON audit_vault
    BEGIN
      SELECT RAISE(ABORT, 'Append-only audit_vault: DELETE forbidden');
    END;

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      ip TEXT,
      path TEXT,
      method TEXT,
      actor TEXT,
      detail_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS uploads (
      id TEXT PRIMARY KEY,
      intent_id TEXT,
      stored_filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      uploaded_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  seedInitialData(db);
  return db;
}

function seedInitialData(db) {
  const now = new Date().toISOString();

  const initFreeze = db.prepare('INSERT OR IGNORE INTO system_state (key, value, updated_at) VALUES (?, ?, ?)');
  initFreeze.run('global_freeze', 'false', now);

  const insertCatalog = db.prepare(
    'INSERT OR IGNORE INTO catalog_items (id, template_id, title, beneficiary, unit_price_usd, is_new_bank_account) VALUES (?, ?, ?, ?, ?, ?)'
  );
  for (const item of AUTHORITATIVE_CATALOG) {
    insertCatalog.run(item.id, item.templateId, item.title, item.beneficiary, item.unitPriceUsd, item.isNewBankAccount);
  }

  const vendorCount = db.prepare('SELECT COUNT(*) AS c FROM vendor_whitelist').get().c;
  if (vendorCount === 0) {
    const insVendor = db.prepare('INSERT INTO vendor_whitelist (name, added_by, added_at) VALUES (?, ?, ?)');
    for (const v of DEFAULT_VENDOR_WHITELIST) {
      insVendor.run(v, 'system_seed', now);
    }
  }

  const policyCount = db.prepare('SELECT COUNT(*) AS c FROM policies').get().c;
  if (policyCount === 0) {
    const insPol = db.prepare(`
      INSERT INTO policies (
        id, template_id, name_ar, name_en, max_amount_usd,
        require_dual_approval, require_out_of_band_fido, require_human_oversight,
        block_new_iban, enabled, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const p of DEFAULT_POLICIES) {
      insPol.run(
        p.id,
        p.templateId,
        p.nameAr,
        p.nameEn,
        p.maxAmountUsd,
        p.requireDualApproval ? 1 : 0,
        p.requireOutOfBandFido ? 1 : 0,
        p.requireHumanOversight ? 1 : 0,
        p.blockNewIban ? 1 : 0,
        p.enabled ? 1 : 0,
        now
      );
    }
  }

  const mandateCount = db.prepare('SELECT COUNT(*) AS c FROM mandates').get().c;
  if (mandateCount === 0) {
    const insMnd = db.prepare(`
      INSERT INTO mandates (
        id, agent_id, agent_name, agent_type, delegator_name, delegator_email, delegator_role,
        department, scope_label_ar, scope_label_en, max_amount_usd, spent_usd,
        allowed_tools_json, protocols_json, status, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const m of createSeedMandates()) {
      insMnd.run(
        m.id, m.agentId, m.agentName, m.agentType, m.delegatorName, m.delegatorEmail, m.delegatorRole,
        m.department, m.scopeLabelAr, m.scopeLabelEn, m.maxAmountUsd, m.spentUsd,
        JSON.stringify(m.allowedTools), JSON.stringify(m.protocols), m.status, m.createdAt, m.expiresAt
      );
    }
  }
}

// --- Row Mappers ---
export function mapPolicyRow(r) {
  return {
    id: r.id,
    templateId: r.template_id,
    nameAr: r.name_ar,
    nameEn: r.name_en,
    maxAmountUsd: r.max_amount_usd,
    requireDualApproval: Boolean(r.require_dual_approval),
    requireOutOfBandFido: Boolean(r.require_out_of_band_fido),
    requireHumanOversight: Boolean(r.require_human_oversight),
    blockNewIban: Boolean(r.block_new_iban),
    enabled: Boolean(r.enabled),
    updatedAt: r.updated_at,
  };
}

export function mapMandateRow(r) {
  return {
    id: r.id,
    agentId: r.agent_id,
    agentName: r.agent_name,
    agentType: r.agent_type,
    delegatorName: r.delegator_name,
    delegatorEmail: r.delegator_email,
    delegatorRole: r.delegator_role,
    department: r.department,
    scopeLabelAr: r.scope_label_ar,
    scopeLabelEn: r.scope_label_en,
    maxAmountUsd: r.max_amount_usd,
    spentUsd: r.spent_usd,
    allowedTools: JSON.parse(r.allowed_tools_json),
    protocols: JSON.parse(r.protocols_json),
    status: r.status,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
  };
}

export function mapIntentRow(r) {
  return {
    id: r.id,
    catalogItemId: r.catalog_item_id,
    templateId: r.template_id,
    title: r.title,
    beneficiary: r.beneficiary,
    quantity: r.quantity,
    serverAmountUsd: r.server_amount_usd,
    clientClaimedAmountUsd: r.client_claimed_amount_usd,
    amountTamperDetected: Boolean(r.amount_tamper_detected),
    isNewBankAccount: Boolean(r.is_new_bank_account),
    containsPhi: Boolean(r.contains_phi),
    actorId: r.actor_id,
    actorEmail: r.actor_email,
    actorType: r.actor_type,
    mandateId: r.mandate_id,
    notes: r.notes,
    decision: r.decision,
    riskScore: r.risk_score,
    requiredApprovals: r.required_approvals,
    approvals: JSON.parse(r.approvals_json),
    evaluation: JSON.parse(r.evaluation_json),
    status: r.status,
    intentHash: r.intent_hash,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export function mapVaultRow(r) {
  return {
    seq: r.seq,
    prevHash: r.prev_hash,
    eventType: r.event_type,
    actor: r.actor,
    payload: JSON.parse(r.payload_json),
    timestamp: r.timestamp,
    entryHash: r.entry_hash,
    algorithm: r.algorithm,
    keyId: r.key_id,
    signatureB64: r.signature_b64,
    publicKeyJwk: JSON.parse(r.public_key_jwk_json),
  };
}
