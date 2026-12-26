/**
 * Sanad (سند) — Strict Server-Side Input Validation & Probe Detection
 */

const SQLI_PATTERN = /(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|--\s*$|\/\*.*\*\/)/i;
const XSS_PATTERN = /(<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*svg\b)/i;

export function detectInjectionProbe(value) {
  if (typeof value === 'string') {
    if (SQLI_PATTERN.test(value)) return 'sqli_probe';
    if (XSS_PATTERN.test(value)) return 'xss_probe';
    return null;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value)) {
      const hit = detectInjectionProbe(v);
      if (hit) return hit;
    }
  }
  return null;
}

export function cleanString(value, { min = 0, max = 256, required = false, field = 'field' } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new ValidationError(`${field} is required`);
    return '';
  }
  if (typeof value !== 'string') {
    throw new ValidationError(`${field} must be a string`);
  }
  if (value.includes('\0')) {
    throw new ValidationError(`${field} contains forbidden null byte`);
  }
  const trimmed = value.trim();
  if (trimmed.length < min || trimmed.length > max) {
    throw new ValidationError(`${field} length must be between ${min} and ${max}`);
  }
  return trimmed;
}

export function cleanEmail(value) {
  const email = cleanString(value, { min: 5, max: 160, required: true, field: 'email' }).toLowerCase();
  if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(email)) {
    throw new ValidationError('Invalid email format');
  }
  return email;
}

export function cleanInteger(value, { min = 0, max = 1000000, field = 'number', fallback = null } = {}) {
  if (value === undefined || value === null) {
    if (fallback !== null) return fallback;
    throw new ValidationError(`${field} is required`);
  }
  const num = Number(value);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new ValidationError(`${field} must be an integer between ${min} and ${max}`);
  }
  return num;
}

export function cleanOptionalNumber(value, { min = 0, max = 100000000, field = 'amount' } = {}) {
  if (value === undefined || value === null || value === '') return null;
  const num = Number(value);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new ValidationError(`${field} must be a valid number between ${min} and ${max}`);
  }
  return num;
}

export function cleanEnum(value, allowed, field = 'value') {
  const s = cleanString(value, { min: 1, max: 64, required: true, field });
  if (!allowed.includes(s)) {
    throw new ValidationError(`${field} must be one of: ${allowed.join(', ')}`);
  }
  return s;
}

export function strictKeys(obj, allowedKeys) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new ValidationError('Request body must be a JSON object');
  }
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new ValidationError('Forbidden prototype key');
    }
    if (!allowedKeys.includes(key)) {
      throw new ValidationError(`Unexpected field: ${key}`);
    }
  }
  return obj;
}

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = 400;
  }
}

export function sanitizeTextForStorage(str) {
  return String(str || '').replace(/[\0\x08\x0B\x0C]/g, '');
}
