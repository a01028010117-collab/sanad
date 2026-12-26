/**
 * Sanad (سند) — Model Context Protocol (MCP) Server (stdio JSON-RPC 2.0)
 * Exposes Proof-of-Intent Gate tools directly to AI coding & enterprise agents.
 * Calls the authoritative server logic (never exposes signing private keys).
 */

import readline from 'node:readline';
import { openDatabase, mapPolicyRow, mapMandateRow, mapVaultRow } from './db.js';
import { loadServerSecrets } from './secrets.js';
import { evaluateIntent } from './core/policyEngine.js';
import { verifyVaultChain } from './core/vault.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(__dirname, '..', 'data');
const db = openDatabase(process.env.SANAD_DB_PATH || path.join(dataDir, 'sanad.sqlite'));
await loadServerSecrets(dataDir);

const TOOLS = [
  {
    name: 'sanad_check_intent',
    description: 'Evaluates an agent or human action through Sanad In-Path Pre-Execution Gate before execution.',
    inputSchema: {
      type: 'object',
      properties: {
        catalogItemId: { type: 'string' },
        quantity: { type: 'number', default: 1 },
        mandateId: { type: 'string' },
        actorType: { type: 'string', enum: ['human', 'ai_agent', 'coding_agent'] },
        notes: { type: 'string' },
      },
      required: ['catalogItemId'],
    },
  },
  {
    name: 'sanad_verify_vault',
    description: 'Cryptographically verifies the SHA-256 hash chain and Ed25519 signatures of the append-only Vault.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'sanad_list_mandates',
    description: 'Lists active and revoked KYA Scoped Mandates.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function respond(id, result) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id, result })}\n`);
}

function respondError(id, code, message) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } })}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    respondError(null, -32700, 'Parse error');
    return;
  }

  try {
    if (req.method === 'initialize') {
      respond(req.id, {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'sanad-proof-of-intent-mcp', version: '1.0.0' },
      });
      return;
    }
    if (req.method === 'tools/list') {
      respond(req.id, { tools: TOOLS });
      return;
    }
    if (req.method === 'tools/call') {
      const name = req.params?.name;
      const args = req.params?.arguments || {};
      if (name === 'sanad_check_intent') {
        const item = db.prepare('SELECT * FROM catalog_items WHERE id = ?').get(String(args.catalogItemId || ''));
        if (!item) {
          respondError(req.id, -32602, 'Unknown catalogItemId');
          return;
        }
        const qty = Math.min(100, Math.max(1, Math.floor(Number(args.quantity || 1))));
        const serverAmountUsd = item.unit_price_usd * qty;
        const policies = db.prepare('SELECT * FROM policies').all().map(mapPolicyRow);
        const mandates = db.prepare('SELECT * FROM mandates').all().map(mapMandateRow);
        const whitelist = db.prepare('SELECT name FROM vendor_whitelist').all().map((r) => r.name);
        const freeze = db.prepare('SELECT value FROM system_state WHERE key = ?').get('global_freeze')?.value === 'true';
        const evaluation = evaluateIntent(
          {
            templateId: item.template_id,
            title: item.title,
            beneficiary: item.beneficiary,
            amountUsd: serverAmountUsd,
            isNewBankAccount: Boolean(item.is_new_bank_account),
            actorType: args.actorType || 'ai_agent',
            mandateId: args.mandateId || null,
            notes: String(args.notes || '').slice(0, 300),
          },
          { policies, mandates, vendorWhitelist: whitelist, globalFreeze: freeze }
        );
        respond(req.id, { content: [{ type: 'text', text: JSON.stringify({ serverAmountUsd, evaluation }, null, 2) }] });
        return;
      }
      if (name === 'sanad_verify_vault') {
        const entries = db.prepare('SELECT * FROM audit_vault ORDER BY seq ASC').all().map(mapVaultRow);
        const verification = await verifyVaultChain(entries);
        respond(req.id, { content: [{ type: 'text', text: JSON.stringify(verification, null, 2) }] });
        return;
      }
      if (name === 'sanad_list_mandates') {
        const mandates = db.prepare('SELECT * FROM mandates').all().map(mapMandateRow);
        respond(req.id, { content: [{ type: 'text', text: JSON.stringify(mandates, null, 2) }] });
        return;
      }
      respondError(req.id, -32601, `Unknown tool: ${name}`);
      return;
    }
    if (req.id !== undefined) {
      respondError(req.id, -32601, `Method not found: ${req.method}`);
    }
  } catch (err) {
    respondError(req.id, -32000, err.message);
  }
});
