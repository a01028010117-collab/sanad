/**
 * Sanad (سند) — Mandatory Build Security Audit Script
 * Fails build if dist/ contains sourcemaps, private keys, server policy internals, or secret leaks.
 */

import fs from 'node:fs';
import path from 'node:path';

const DIST_DIR = path.resolve('dist');

const FORBIDDEN_PATTERNS = [
  { label: 'Private Key JWK field', regex: /privateKeyJwk/i },
  { label: 'PEM Private Key', regex: /BEGIN\s+(RSA|EC|PRIVATE|OPENSSH)\s+PRIVATE\s+KEY/i },
  { label: 'SourceMappingURL comment', regex: /sourceMappingURL=/i },
  { label: 'Server policy internal ID', regex: /pol_mid_dual|pol_hr_eu_ai|pol_low_auto/ },
  { label: 'Server vendor whitelist leak', regex: /Al-Noor Enterprise Hardware LLC.*Meridian Data Governance|vendorWhitelist/ },
  { label: 'Server secret loader reference', regex: /SANAD_ATTESTATION_SECRET|SANAD_SIGNING_KEY_JSON|SANAD_BOOTSTRAP_ADMIN_PASSWORD/ },
  { label: 'Google Client Secret leak', regex: /GOCSPX-[A-Za-z0-9_-]{16,}/ },
  { label: 'GitHub Token leak', regex: /gh[pousr]_[A-Za-z0-9_]{20,}/ },
  { label: 'Cloudflare API token literal', regex: /CLOUDFLARE_API_TOKEN/ },
  { label: 'SQLite append-only schema leak', regex: /audit_vault_no_delete/ },
];

function walk(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walk(full));
    else files.push(full);
  }
  return files;
}

if (!fs.existsSync(DIST_DIR)) {
  console.error('[AUDIT FAIL] dist/ directory does not exist.');
  process.exit(1);
}

const files = walk(DIST_DIR);
const failures = [];

for (const file of files) {
  if (file.endsWith('.map')) {
    failures.push(`Forbidden sourcemap file in dist/: ${path.relative(DIST_DIR, file)}`);
    continue;
  }
  if (!/\.(js|css|html|json|txt|svg)$/i.test(file)) continue;
  const content = fs.readFileSync(file, 'utf8');
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.regex.test(content)) {
      failures.push(`[${rule.label}] matched in ${path.relative(DIST_DIR, file)}`);
    }
  }
}

if (failures.length > 0) {
  console.error('[BUILD SECURITY AUDIT FAILED]');
  for (const f of failures) console.error('  -', f);
  process.exit(1);
}

console.log(`[BUILD SECURITY AUDIT PASSED] Scanned ${files.length} built artifacts in dist/ — 0 sourcemaps, 0 secrets, 0 server policy leaks.`);
