/**
 * Sanad (سند) — XSS-Safe Rendering & Formatting Helpers (Thin Client)
 */

const ESC_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

export function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ESC_MAP[ch]);
}

export function fmtUsd(n) {
  const num = Number(n || 0);
  return `$${num.toLocaleString('en-US', { maximumFractionDigits: 2 })}`;
}

export function shortHash(h, a = 8, b = 6) {
  if (!h || h.length <= a + b + 2) return h || '';
  return `${h.slice(0, a)}…${h.slice(-b)}`;
}

export function fmtTime(iso, lang = 'ar') {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(lang === 'ar' ? 'ar-EG' : 'en-US', {
      hour: '2-digit',
      minute: '2-digit',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return iso;
  }
}
