/**
 * Sanad (سند) — Thin Client API Adapter
 * Contains ZERO secrets, ZERO private keys, ZERO authoritative policy engine code.
 * Connects to the real Server-Side Gate (/api/*) via HttpOnly cookie + CSRF + Attestation.
 */

const STORAGE_KEY_API = 'sanad_api_base_v1';
const STORAGE_KEY_GOOGLE = 'sanad_google_client_id_v1';

export function getConfiguredApiBase() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY_API);
    if (saved) return saved.replace(/\/$/, '');
  } catch {
    // ignore storage restriction
  }
  return '';
}

export function setConfiguredApiBase(url) {
  const clean = String(url || '').trim().replace(/\/$/, '');
  if (clean) localStorage.setItem(STORAGE_KEY_API, clean);
  else localStorage.removeItem(STORAGE_KEY_API);
}

export function getConfiguredGoogleClientId() {
  try {
    return localStorage.getItem(STORAGE_KEY_GOOGLE) || '';
  } catch {
    return '';
  }
}

export function setConfiguredGoogleClientId(id) {
  const clean = String(id || '').trim();
  if (clean) localStorage.setItem(STORAGE_KEY_GOOGLE, clean);
  else localStorage.removeItem(STORAGE_KEY_GOOGLE);
}

export class SanadApiClient {
  constructor() {
    this.csrfToken = null;
    this.attestationToken = null;
  }

  endpoint(path) {
    const base = getConfiguredApiBase();
    return base ? `${base}${path}` : path;
  }

  async request(path, { method = 'GET', body = undefined, timeoutMs = 8000 } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (this.csrfToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }
    if (this.attestationToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      headers['X-Sanad-Attestation'] = this.attestationToken;
    }

    try {
      const resp = await fetch(this.endpoint(path), {
        method,
        credentials: 'include',
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const contentType = resp.headers.get('content-type') || '';
      const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
      if (data && typeof data === 'object' && data.csrfToken) {
        this.csrfToken = data.csrfToken;
      }
      return { ok: resp.ok, status: resp.status, data };
    } catch (err) {
      return { ok: false, status: 0, error: err.name === 'AbortError' ? 'timeout' : 'network_unreachable', data: null };
    } finally {
      clearTimeout(timer);
    }
  }

  async probeHealth() {
    const base = getConfiguredApiBase();
    if (!base && typeof window !== 'undefined' && /\.github\.io$/i.test(window.location.hostname)) {
      return { live: false, info: null };
    }
    const res = await this.request('/api/health', { timeoutMs: 2500 });
    if (res.ok && res.data && res.data.service === 'sanad-proof-of-intent-gate') {
      const att = await this.request('/api/attestation', { timeoutMs: 2500 });
      if (att.ok && att.data?.attestationToken) {
        this.attestationToken = att.data.attestationToken;
      }
      return { live: true, info: res.data };
    }
    return { live: false, info: null };
  }
}

export const api = new SanadApiClient();
