/**
 * Sanad (سند) — Settings (Server Gate & Google OIDC) + Authentication Modals
 */

import { esc } from '../lib/sanitize.js';
import { getConfiguredApiBase, getConfiguredGoogleClientId } from '../lib/apiClient.js';

export function renderSettingsModal(state) {
  const ar = state.lang === 'ar';
  const apiBase = getConfiguredApiBase();
  const gClientId = getConfiguredGoogleClientId() || state.serverInfo?.googleClientId || '';

  return `
    <div class="modal-backdrop" data-action="close-modal-backdrop">
      <div class="modal-card stack-sm" role="dialog" aria-modal="true">
        <div class="panel-header" style="margin-bottom:4px;">
          <div>
            <h2 class="panel-title">${ar ? 'إعدادات الخادم ومصداقية جوجل (Google OIDC)' : 'Server Gate & Google OIDC Settings'}</h2>
            <p class="panel-desc">${ar ? 'لا تُحفظ أي مفاتيح سرية في المتصفح — فقط عنوان الخادم وClient ID العام.' : 'Zero secrets stored in browser — only Server URL and public Google Client ID.'}</p>
          </div>
          <button class="btn btn-ghost btn-sm" data-action="close-modal">✕</button>
        </div>

        <form id="settings-form" class="stack-sm">
          <div class="field">
            <label for="cfg-api-base">${ar ? 'رابط خادم بوابة السند (اختياري — اتركه فارغاً لنفس النطاق)' : 'Sanad Server Gate URL (blank = same origin)'}</label>
            <input id="cfg-api-base" name="apiBase" class="input mono" placeholder="http://127.0.0.1:8787" value="${esc(apiBase)}" />
          </div>
          <div class="field">
            <label for="cfg-google-id">${ar ? 'Google OAuth Client ID (عام من Google Cloud Console)' : 'Google OAuth Client ID (public)'}</label>
            <input id="cfg-google-id" name="googleClientId" class="input mono" placeholder="xxxxx.apps.googleusercontent.com" value="${esc(gClientId)}" />
          </div>
          <div class="row-wrap">
            <button type="submit" class="btn btn-emerald">${ar ? 'حفظ وإعادة الفحص' : 'Save & Reconnect'}</button>
            <button type="button" class="btn" data-action="close-modal">${ar ? 'إغلاق' : 'Close'}</button>
          </div>
        </form>

        <div style="border-top:1px solid var(--border-hairline);padding-top:12px;">
          <div style="font-size:12.5px;font-weight:600;margin-bottom:8px;">${ar ? 'الدخول بحساب Google (يتحقق الخادم من توقيع RS256 عبر JWKS):' : 'Sign in with Google (Server RS256 JWKS verified):'}</div>
          <div id="google-btn-mount">${gClientId ? '' : `<span style="font-size:12px;color:var(--text-muted);">${ar ? 'أدخل Google Client ID أعلاه لتفعيل زر تسجيل الدخول الرسمي.' : 'Enter a Google Client ID above to mount the live Sign in with Google button.'}</span>`}</div>
        </div>
      </div>
    </div>
  `;
}

export function renderAuthModal(state) {
  const ar = state.lang === 'ar';
  const mode = state.authMode || (state.serverInfo?.needsBootstrapSetup ? 'setup' : 'login');

  return `
    <div class="modal-backdrop" data-action="close-modal-backdrop">
      <div class="modal-card stack-sm" role="dialog" aria-modal="true">
        <div class="panel-header" style="margin-bottom:4px;">
          <div>
            <h2 class="panel-title">
              ${mode === 'setup'
                ? (ar ? 'إعداد أول مسؤول (Admin) للخادم' : 'First-Run Admin Setup')
                : mode === 'register'
                  ? (ar ? 'تسجيل حساب جديد (Viewer)' : 'Register Account (Viewer)')
                  : (ar ? 'تسجيل الدخول الآمن (HttpOnly + CSRF)' : 'Secure Sign In (HttpOnly + CSRF)')}
            </h2>
            <p class="panel-desc">${ar ? 'تُشفّر كلمات المرور بـ scrypt مع Salt فريد وتُحمى الجلسات بكوكي HttpOnly.' : 'Passwords hashed with salted scrypt; sessions secured via HttpOnly SameSite=Strict cookies.'}</p>
          </div>
          <button class="btn btn-ghost btn-sm" data-action="close-modal">✕</button>
        </div>

        ${state.authError ? `<div class="notice-bar danger" role="alert">${esc(state.authError)}</div>` : ''}

        <form id="auth-form" class="stack-sm" data-auth-mode="${esc(mode)}">
          ${mode !== 'login' ? `
            <div class="field">
              <label for="auth-name">${ar ? 'الاسم' : 'Full Name'}</label>
              <input id="auth-name" name="name" class="input" required minlength="2" />
            </div>
          ` : ''}
          <div class="field">
            <label for="auth-email">${ar ? 'البريد الإلكتروني' : 'Email'}</label>
            <input id="auth-email" name="email" type="email" class="input" required />
          </div>
          <div class="field">
            <label for="auth-password">${ar ? 'كلمة المرور (10+ أحرف، كبير، صغير، رقم، رمز)' : 'Password (10+ chars, upper/lower/digit/symbol)'}</label>
            <input id="auth-password" name="password" type="password" class="input" required minlength="10" />
          </div>
          ${mode === 'login' ? `
            <div class="field">
              <label for="auth-totp">${ar ? 'رمز MFA / TOTP (إذا مفعّل)' : 'MFA / TOTP Code (if enabled)'}</label>
              <input id="auth-totp" name="totpCode" class="input mono" maxlength="6" placeholder="123456" />
            </div>
          ` : ''}
          <div class="row-wrap">
            <button type="submit" class="btn btn-emerald">${mode === 'setup' ? (ar ? 'إنشاء حساب Admin' : 'Create Admin') : mode === 'register' ? (ar ? 'إنشاء حساب' : 'Register') : (ar ? 'دخول' : 'Sign In')}</button>
            <button type="button" class="btn btn-sm" data-action="switch-auth-mode" data-mode="${mode === 'login' ? 'register' : 'login'}">
              ${mode === 'login' ? (ar ? 'حساب جديد؟' : 'Need an account?') : (ar ? 'لديك حساب؟' : 'Have an account?')}
            </button>
          </div>
        </form>
      </div>
    </div>
  `;
}
