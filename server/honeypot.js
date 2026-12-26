/**
 * Sanad (سند) — Controlled Decoy / Honeypot Routes
 * Strictly isolated endpoints for monitoring & logging automated recon/bypass probes.
 * Connected to ZERO real data, ZERO signing keys, and ZERO financial logic.
 */

export const HONEYPOT_ROUTES = new Set([
  '/.env',
  '/.env.production',
  '/.git/config',
  '/wp-login.php',
  '/api/debug/config',
  '/api/internal/export-keys',
  '/api/admin/legacy-dump',
  '/api/v0/bypass-gate',
  '/api/secrets/rotate-now',
]);

export function matchHoneypot(pathname) {
  const clean = String(pathname || '').replace(/\/+$/, '') || '/';
  return HONEYPOT_ROUTES.has(clean.toLowerCase());
}

/**
 * Returns an inert, synthetic response with no real secrets or data.
 */
export function buildHoneypotResponse(pathname) {
  return {
    statusCode: 404,
    body: {
      error: 'Resource not found',
      reference: 'decoy-monitored',
      route: pathname,
    },
  };
}
