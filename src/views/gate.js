/**
 * Sanad (سند) — In-Path Pre-Execution Gate Simulator View
 * Includes live server-side price verification check, direct-execution bypass test,
 * and safe magic-byte evidence file upload check.
 */

import { PUBLIC_CATALOG_OPTIONS, KYA_PROTOCOLS } from '../../shared/constants.js';
import { esc, fmtUsd } from '../lib/sanitize.js';

export function renderGate(state) {
  const ar = state.lang === 'ar';
  const r = state.lastGateResult;
  const bypass = state.lastBypassTest;
  const uploadRes = state.lastUploadResult;
  const mandates = state.liveServer ? state.mandates : state.previewMandates;

  return `
    <div class="stack-md">
      <div class="grid-2">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">${ar ? 'إرسال عملية إلى بوابة الاعتراض (In-Path Gate)' : 'Submit Action to In-Path Gate'}</h2>
              <p class="panel-desc">${ar ? 'لا يثق الخادم بالسعر القادم من العميل — بل يحسب المبلغ المرجعي من قاعدة البيانات.' : 'Server ignores client-claimed amounts and computes authoritative pricing from SQLite.'}</p>
            </div>
          </div>

          <form id="gate-form" class="stack-sm">
            <div class="field">
              <label for="gate-catalog">${ar ? 'القالب والعملية (مرجع الخادم)' : 'Template & Catalog Item (Server Reference)'}</label>
              <select id="gate-catalog" name="catalogItemId" class="select">
                ${PUBLIC_CATALOG_OPTIONS.map((c) => `
                  <option value="${esc(c.id)}" ${state.gateDraft.catalogItemId === c.id ? 'selected' : ''}>${ar ? esc(c.labelAr) : esc(c.labelEn)}</option>
                `).join('')}
              </select>
            </div>

            <div class="grid-2">
              <div class="field">
                <label for="gate-actor">${ar ? 'نوع المنفّذ' : 'Actor Type'}</label>
                <select id="gate-actor" name="actorType" class="select">
                  <option value="ai_agent">${ar ? 'وكيل ذكاء اصطناعي' : 'AI Agent'}</option>
                  <option value="coding_agent">${ar ? 'وكيل برمجة' : 'Coding Agent'}</option>
                  <option value="human">${ar ? 'مستخدم بشري' : 'Direct Human'}</option>
                </select>
              </div>
              <div class="field">
                <label for="gate-mandate">${ar ? 'التفويض (KYA Mandate)' : 'KYA Mandate'}</label>
                <select id="gate-mandate" name="mandateId" class="select">
                  <option value="">${ar ? 'بدون تفويض' : 'None'}</option>
                  ${mandates.map((m) => `<option value="${esc(m.id)}">${esc(m.agentName)} (${esc(m.status)})</option>`).join('')}
                </select>
              </div>
            </div>

            <div class="grid-2">
              <div class="field">
                <label for="gate-qty">${ar ? 'الكمية' : 'Quantity'}</label>
                <input id="gate-qty" name="quantity" type="number" min="1" max="50" value="1" class="input" />
              </div>
              <div class="field">
                <label for="gate-tamper">${ar ? 'محاكاة تلاعب عميل بالمبلغ ($ اختياري)' : 'Simulate Client Price Tamper ($ optional)'}</label>
                <input id="gate-tamper" name="clientClaimedAmountUsd" type="number" min="0" placeholder="${ar ? 'مثال: 1 دولار للاختبار' : 'e.g. 1 to test tamper check'}" class="input" />
              </div>
            </div>

            <div class="field">
              <label for="gate-network">${ar ? 'بروتوكول توافق KYA' : 'KYA Interoperability Protocol'}</label>
              <select id="gate-network" name="paymentNetwork" class="select">
                ${KYA_PROTOCOLS.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}
              </select>
            </div>

            <div class="field">
              <label for="gate-notes">${ar ? 'ملاحظات (اختبر إدخال كلمة "patient diagnosis" لفحص PHI)' : 'Notes (try "patient diagnosis" for PHI check)'}</label>
              <textarea id="gate-notes" name="notes" rows="2" class="textarea" placeholder="${ar ? 'وصف العملية...' : 'Action rationale...'}"></textarea>
            </div>

            <label class="row-wrap" style="font-size:13px;cursor:pointer;">
              <input type="checkbox" name="overrideNewIban" />
              <span>${ar ? 'طلب تغيير رقم حساب بنكي (IBAN) جديد' : 'Flag unverified vendor IBAN change'}</span>
            </label>

            <div class="row-wrap" style="margin-top:6px;">
              <button type="submit" class="btn btn-emerald">${ar ? 'فحص وتوثيق عبر البوابة' : 'Evaluate via Server Gate'}</button>
              <button type="button" class="btn btn-danger" data-action="test-bypass">${ar ? 'اختبر تجاوز البوابة مباشرة' : 'Test Direct Bypass Attack'}</button>
            </div>
          </form>
        </section>

        <section class="panel stack-sm">
          <div class="panel-header" style="margin-bottom:6px;">
            <div>
              <h2 class="panel-title">${ar ? 'نتيجة الفحص والتنفيذ' : 'Gate Verdict & Execution Ticket'}</h2>
              <p class="panel-desc">${ar ? 'التذكرة الموقّعة أحادية الاستخدام ومطلوبة قبل تنفيذ أي أمر حساس.' : 'Single-use Ed25519 ticket required before protected execution.'}</p>
            </div>
          </div>

          ${r ? `
            <div class="notice-bar ${r.intent.decision === 'ALLOW' ? 'live' : r.intent.decision === 'BLOCKED' ? 'danger' : 'preview'}">
              <strong>${esc(r.intent.decision)} · ${ar ? 'مخاطر' : 'Risk'} ${esc(r.evaluation.riskScore)}/100</strong>
              <span>${ar ? 'السعر الخادمي المعتمد:' : 'Server Amount:'} <strong>${fmtUsd(r.intent.serverAmountUsd)}</strong></span>
            </div>
            <ul style="margin:6px 0;padding-inline-start:18px;font-size:13px;">
              ${(r.evaluation.reasons || []).map((rs) => `<li style="margin-bottom:4px;">${ar ? esc(rs.textAr) : esc(rs.textEn)}</li>`).join('')}
            </ul>
            ${r.executionToken && state.liveServer ? `
              <button class="btn btn-primary btn-sm" data-action="commit-execution">${ar ? 'تنفيذ العملية باستخدام التذكرة الموقّعة' : 'Execute with Signed Server Ticket'}</button>
            ` : ''}
            <pre class="code-box">${esc(JSON.stringify({ status: r.intent.status, amountTamperDetected: r.intent.amountTamperDetected, kyaEnvelope: r.kyaEnvelope }, null, 2))}</pre>
          ` : `
            <div style="padding:28px;text-align:center;color:var(--text-muted);background:var(--bg-subtle);border-radius:12px;">
              ${ar ? 'أرسل عملية من النموذج لمشاهدة قرار البوابة والتوقيع الرقمي وتذكرة التنفيذ.' : 'Submit an intent to inspect the Gate verdict, KYA envelope, and execution ticket.'}
            </div>
          `}

          ${bypass ? `
            <div class="notice-bar danger" style="margin-top:8px;">
              <strong>${ar ? 'اختبار تجاوز مباشر:' : 'Direct Bypass Result:'} HTTP ${esc(bypass.status)}</strong>
              <span>${esc(bypass.message)}</span>
            </div>
          ` : ''}
        </section>
      </div>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'فحص رفع مستندات الأدلة (Magic Bytes + حد 2MB)' : 'Safe Evidence Upload (Magic Bytes + 2MB Cap)'}</h2>
            <p class="panel-desc">${ar ? 'يقبل فقط PDF/PNG/JPEG/TXT/JSON مع فحص التوقيع الثنائي ومنع ملفات SVG وHTML والملفات التنفيذية.' : 'Accepts only PDF/PNG/JPEG/TXT/JSON verified via magic bytes; blocks SVG/HTML/executables.'}</p>
          </div>
        </div>
        <div class="row-wrap">
          <input type="file" id="evidence-file-input" class="input" style="max-width:340px;" />
          <button class="btn btn-sm" data-action="upload-evidence">${ar ? 'فحص ورفع المستند' : 'Inspect & Upload'}</button>
          ${uploadRes ? `<span class="badge ${uploadRes.ok ? 'badge-emerald' : 'badge-crimson'}">${esc(uploadRes.message)}</span>` : ''}
        </div>
      </section>
    </div>
  `;
}
