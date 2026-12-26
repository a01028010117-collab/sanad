/**
 * Sanad (سند) — Tamper-Evident Append-Only Vault with 4D Temporal Scrubber
 */

import { esc, shortHash, fmtTime } from '../lib/sanitize.js';

export function renderVault(state) {
  const ar = state.lang === 'ar';
  const showingLiveVault = Boolean(state.liveServer && state.user);
  const allEntries = showingLiveVault ? state.vaultEntries : state.previewVault;
  const maxSeq = Math.max(1, allEntries.length);
  const scrubMax = Math.min(maxSeq, state.vaultScrubSeq || maxSeq);
  const visible = allEntries.slice(0, scrubMax);
  const verify = state.vaultVerifyResult;

  return `
    <div class="stack-md">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'خزنة الأدلة المشفّرة (Tamper-Evident Append-Only Vault)' : 'Tamper-Evident Append-Only Vault'}</h2>
            <p class="panel-desc">${ar ? 'كل سجل مربوط بسابقه عبر SHA-256 وموقّع بـ Ed25519 ومقفول بـ Triggers في SQLite لمنع UPDATE/DELETE.' : 'Every record chains SHA-256 hashes, carries an Ed25519 signature, and is protected by SQLite UPDATE/DELETE triggers.'}</p>
          </div>
          <div class="row-wrap">
            <button class="btn btn-emerald btn-sm" data-action="verify-vault">${ar ? 'تحقق من سلامة السلسلة' : 'Verify Chain Integrity'}</button>
            <button class="btn btn-sm" data-action="export-vault-json">${ar ? 'تصدير JSON موقّع' : 'Export Signed JSON'}</button>
          </div>
        </div>

        ${!showingLiveVault ? `
          <div class="notice-bar preview" style="margin-bottom:14px;">
            <span>${ar ? 'معاينة تسلسل زمني ثابتة — سجّل الدخول إلى بوابة الخادم لعرض سجلات الخزنة الفعلية.' : 'Preview vault timeline — sign in to the live Server Gate to inspect real append-only records.'}</span>
          </div>
        ` : ''}

        ${verify ? `
          <div class="notice-bar ${verify.valid ? 'live' : 'danger'}" style="margin-bottom:14px;">
            <strong>${verify.valid ? (ar ? 'سلسلة التجزئة والتواقيع سليمة 100%' : 'Hash Chain & Signatures 100% Intact') : (ar ? 'تحذير: اكتُشف تلاعب!' : 'ALERT: Tampering Detected!')}</strong>
            <span class="mono">${verify.valid ? `checked=${esc(verify.checkedCount)} head=${esc(shortHash(verify.headHash))}` : esc(verify.reason || '')}</span>
          </div>
        ` : ''}

        <div class="scrubber-wrap" style="margin-bottom:16px;">
          <div class="row-wrap" style="justify-content:space-between;font-size:12.5px;font-weight:600;">
            <span>${ar ? 'مستعرض الزمن (4D Time-Scrubber): استرجاع حالة الخزنة' : '4D Time-Scrubber: Replay Vault State'}</span>
            <span class="mono">t = ${scrubMax} / ${maxSeq}</span>
          </div>
          <input type="range" id="vault-scrubber" min="1" max="${maxSeq}" value="${scrubMax}" />
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>${ar ? 'الحدث' : 'Event'}</th>
                <th>${ar ? 'المنفّذ' : 'Actor'}</th>
                <th>${ar ? 'تجزئة السجل' : 'Entry Hash'}</th>
                <th>${ar ? 'السابق' : 'Prev Hash'}</th>
                <th>${ar ? 'التوقيت' : 'Timestamp'}</th>
              </tr>
            </thead>
            <tbody>
              ${[...visible].reverse().map((e) => `
                <tr>
                  <td class="mono">${esc(e.seq)}</td>
                  <td><span class="badge ${e.eventType?.includes('bypass') || e.eventType?.includes('kill') || e.eventType?.includes('honeypot') ? 'badge-crimson' : e.eventType?.includes('step_up') ? 'badge-amber' : 'badge-emerald'}">${esc(e.eventType)}</span></td>
                  <td>${esc(e.actor)}</td>
                  <td class="mono" title="${esc(e.entryHash)}">${esc(shortHash(e.entryHash))}</td>
                  <td class="mono" style="color:var(--text-muted);">${esc(shortHash(e.prevHash))}</td>
                  <td style="font-size:12px;color:var(--text-secondary);">${fmtTime(e.timestamp, state.lang)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;
}
