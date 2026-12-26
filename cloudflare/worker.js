/**
 * Sanad (سند) — Cloudflare Worker Edge Gate (Free-Tier Ready)
 * Deploy optionally via: npx wrangler deploy cloudflare/worker.js
 * Requires secret env SANAD_SIGNING_KEY_JSON set via `wrangler secret put` (never committed!).
 */

import { evaluateIntent } from '../server/core/policyEngine.js';
import { DEFAULT_POLICIES, DEFAULT_VENDOR_WHITELIST } from '../server/core/templates.js';

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'Cache-Control': 'no-store',
    };

    // Controlled decoy route
    if (url.pathname === '/.env' || url.pathname === '/api/internal/export-keys') {
      return new Response(JSON.stringify({ error: 'Not found', reference: 'decoy-monitored' }), { status: 404, headers });
    }

    if (url.pathname === '/api/health') {
      return new Response(JSON.stringify({
        ok: true,
        runtime: 'cloudflare-workers-edge',
        service: 'sanad-proof-of-intent-gate',
        googleOidcConfigured: Boolean(env.GOOGLE_CLIENT_ID),
      }), { status: 200, headers });
    }

    if (url.pathname === '/api/execute' && request.method === 'POST') {
      return new Response(JSON.stringify({
        error: 'Direct execution denied: connect authoritative D1/token verifier before committing execution',
      }), { status: 403, headers });
    }

    if (url.pathname === '/api/gate/preview' && request.method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const evaluation = evaluateIntent(
        {
          templateId: body.templateId || 'finance_bec',
          title: 'Edge Gate Check',
          beneficiary: body.beneficiary || '',
          amountUsd: Number(body.amountUsd || 0),
          isNewBankAccount: Boolean(body.isNewBankAccount),
          actorType: 'human',
        },
        {
          policies: DEFAULT_POLICIES,
          mandates: [],
          vendorWhitelist: DEFAULT_VENDOR_WHITELIST,
          globalFreeze: env.GLOBAL_FREEZE === 'true',
        }
      );
      return new Response(JSON.stringify({ evaluation }), { status: evaluation.decision === 'BLOCKED' ? 403 : 200, headers });
    }

    return new Response(JSON.stringify({ error: 'Route not found' }), { status: 404, headers });
  },
};
