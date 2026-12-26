/**
 * Sanad (سند) — Compliance Auto-Dossier, Insurance Bridge, Visa 10.4 & Security Monitor
 */

import { esc, fmtTime } from '../lib/sanitize.js';

export function renderCompliance(state) {
  const ar = state.lang === 'ar';
  const dossier = state.lastDossier;
  const secEvents = state.securityEvents || [];

  return `
    <div class="stack-md">
      <div class="grid-2">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">${ar ? 'حقيبة الامتثال والتأمين السيبراني (Auto-Dossier)' : 'Compliance & Cyber Insurance Auto-Dossier'}</h2>
              <p class="panel-desc">${ar ? 'تصدير فوري بصيغة JSON موقّع بـ Ed25519 أو تقرير PDF للطباعة يغطي EU AI Act وCoalition وSOC 2.' : 'One-click signed JSON or printable PDF covering EU AI Act, Coalition insurance controls, and SOC 2.'}</p>
            </div>
          </div>
          <div class="row-wrap">
            <button class="btn btn-emerald" data-action="generate-dossier">${ar ? 'توليد حقيبة التدقيق' : 'Generate Audit Dossier'}</button>
            <button class="btn" data-action="print-dossier">${ar ? 'طباعة / حفظ PDF' : 'Print / Save PDF'}</button>
          </div>
          ${dossier ? `<pre class="code-box" style="margin-top:14px;">${esc(JSON.stringify(dossier, null, 2))}</pre>` : `
            <div style="margin-top:14px;padding:18px;background:var(--bg-subtle);border-radius:10px;font-size:13px;color:var(--text-secondary);">
              ${ar ? 'تتضمن الحقيبة: سلامة سلسلة SHA-256، جاهزية EU AI Act (المادتان 19 و26 و99)، ضوابط MFA والتوقيع المزدوج للتأمين السيبراني، ومحاولات التجاوز المحجوبة.' : 'Includes: SHA-256 integrity proof, EU AI Act Art. 19/26/99 status, cyber-insurance MFA/dual-control evidence, and blocked bypass metrics.'}
            </div>
          `}
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">${ar ? 'درع النزاعات وردّ الاعتراضات (Visa Dispute 10.4)' : 'Visa 10.4 Dispute & Chargeback Shield'}</h2>
              <p class="panel-desc">${ar ? 'إصدار حزمة أدلة متوافقة مع قاعدة Visa 10.4 (احتفاظ 120 يوماً لإيصالات أوامر الوكلاء).' : 'Packages 120-day agent authorization receipts compliant with Visa Dispute Condition 10.4.'}</p>
            </div>
          </div>
          <ul style="margin:0 0 12px;padding-inline-start:18px;font-size:13px;color:var(--text-secondary);">
            <li>${ar ? 'ربط رقم الطلب بهوية الإنسان المفوِّض والوكيل المنفّذ.' : 'Links order receipt to human principal & agent delegate.'}</li>
            <li>${ar ? 'إثبات السعر الخادمي المعتمد وعدم التلاعب بالمبلغ.' : 'Proves authoritative server-side price with zero tampering.'}</li>
            <li>${ar ? 'توقيع رقمي Ed25519 صالح للتحقق المستقل لمدة 120 يوماً.' : 'Ed25519-signed packet retained for >=120 days.'}</li>
          </ul>
          <button class="btn btn-primary btn-sm" data-action="export-dispute-latest">${ar ? 'توليد حزمة نزاع لآخر عملية' : 'Export Latest Dispute Packet'}</button>
          ${state.lastDispute ? `<pre class="code-box" style="margin-top:14px;">${esc(JSON.stringify(state.lastDispute, null, 2))}</pre>` : ''}
        </section>
      </div>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'رصد الاختراق ومصائد التمويه (Honeypot & Security Events — Admin)' : 'Honeypot & Security Events Monitor (Admin Only)'}</h2>
            <p class="panel-desc">${ar ? 'يسجّل محاولات التجاوز المباشر، تلاعب الأسعار، أخطاء CSRF، وفحص المسارات الوهمية المغلقة.' : 'Tracks bypass attempts, price tampering, CSRF failures, and isolated decoy route probes.'}</p>
          </div>
          <button class="btn btn-sm" data-action="refresh-security-events">${ar ? 'تحديث السجل الأمني' : 'Refresh Events'}</button>
        </div>

        ${secEvents.length === 0 ? `
          <div style="padding:16px;background:var(--bg-subtle);border-radius:10px;font-size:13px;color:var(--text-secondary);">
            ${state.liveServer
              ? (ar ? 'لا توجد أحداث أمنية مسجلة (أو يتطلب صلاحية Admin لعرضها).' : 'No security events loaded (requires Admin role).')
              : (ar ? 'عند تشغيل الخادم الحقيقي تظهر هنا كل محاولات الدخول للمصائد الوهمية مثل <code>/.env</code> و<code>/api/internal/export-keys</code> و<code>/api/v0/bypass-gate</code>.' : 'When connected to the live server, probes to decoy routes such as <code>/.env</code> and <code>/api/internal/export-keys</code> appear here.')}
          </div>
        ` : `
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>${ar ? 'الفئة' : 'Category'}</th>
                  <th>${ar ? 'الخطورة' : 'Severity'}</th>
                  <th>${ar ? 'المسار' : 'Route'}</th>
                  <th>${ar ? 'الفاعل / IP' : 'Actor / IP'}</th>
                  <th>${ar ? 'التوقيت' : 'Time'}</th>
                </tr>
              </thead>
              <tbody>
                ${secEvents.map((ev) => `
                  <tr>
                    <td><span class="badge ${ev.severity === 'critical' ? 'badge-crimson' : 'badge-amber'}">${esc(ev.category)}</span></td>
                    <td>${esc(ev.severity)}</td>
                    <td class="mono">${esc(ev.method)} ${esc(ev.path)}</td>
                    <td class="mono">${esc(ev.actor || ev.ip)}</td>
                    <td style="font-size:12px;">${fmtTime(ev.createdAt, state.lang)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `}
      </section>
    </div>
  `;
}
