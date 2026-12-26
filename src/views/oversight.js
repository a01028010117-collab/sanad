/**
 * Sanad (سند) — Multiplayer Oversight & Instant Kill Switch View
 */

import { esc, fmtUsd, fmtTime } from '../lib/sanitize.js';

export function renderOversight(state) {
  const ar = state.lang === 'ar';
  const intents = state.liveServer ? state.intents : [];
  const mandates = state.liveServer ? state.mandates : state.previewMandates;
  const pending = intents.filter((i) => i.status === 'PENDING');

  return `
    <div class="stack-md">
      <section class="panel" style="border-color:${state.globalFreeze ? 'rgba(185,28,28,0.4)' : 'var(--border-hairline)'};">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'مفتاح الإيقاف الفوري الشامل (Global Kill Switch)' : 'Global Emergency Kill Switch'}</h2>
            <p class="panel-desc">${ar ? 'يعزل جميع الوكلاء والعمليات الحساسة فوراً ويمنع أي تنفيذ حتى يتم رفعه من مسؤول (Admin).' : 'Freezes all agents and sensitive executions immediately until cleared by an Admin.'}</p>
          </div>
          <button class="btn ${state.globalFreeze ? 'btn-emerald' : 'btn-danger'}" data-action="toggle-global-freeze">
            ${state.globalFreeze ? (ar ? 'إلغاء التجميد الشامل' : 'Lift Global Freeze') : (ar ? 'تفعيل الإيقاف الفوري الشامل' : 'Activate Global Freeze')}
          </button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'إشراف الوكلاء والموصلات (سحب فوري لكل وكيل)' : 'Agent & Mandate Revocation Controls'}</h2>
            <p class="panel-desc">${ar ? 'اسحب صلاحية أي وكيل آلي في لحظته — سترفض البوابة أي تذكرة تنفيذ سابقة صادرة له.' : 'Revoke any agent immediately — even previously issued tickets are rejected at execution time.'}</p>
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>${ar ? 'الوكيل' : 'Agent'}</th>
                <th>${ar ? 'المفوِّض البشري' : 'Human Delegator'}</th>
                <th>${ar ? 'السقف المالي' : 'Budget Cap'}</th>
                <th>${ar ? 'الحالة' : 'Status'}</th>
                <th>${ar ? 'التحكم' : 'Action'}</th>
              </tr>
            </thead>
            <tbody>
              ${mandates.map((m) => `
                <tr>
                  <td><strong>${esc(m.agentName)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted);">${esc(m.id)}</div></td>
                  <td>${esc(m.delegatorName)}</td>
                  <td class="mono">${m.maxAmountUsd > 0 ? `${fmtUsd(m.spentUsd || 0)} / ${fmtUsd(m.maxAmountUsd)}` : (ar ? 'بإشراف بشري' : 'Human sign-off')}</td>
                  <td><span class="badge ${m.status === 'active' ? 'badge-emerald' : 'badge-crimson'}">${esc(m.status)}</span></td>
                  <td>
                    <button class="btn btn-sm ${m.status === 'active' ? 'btn-danger' : ''}" data-action="toggle-mandate" data-id="${esc(m.id)}" data-status="${esc(m.status)}">
                      ${m.status === 'active' ? (ar ? 'إيقاف فوري' : 'Kill Now') : (ar ? 'استعادة' : 'Restore')}
                    </button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'قائمة الانتظار والموافقات المزدوجة (Multiplayer Queue)' : 'Pending Dual-Approval Queue'}</h2>
            <p class="panel-desc">${ar ? 'العمليات المعلّقة التي تتطلب توقيع مراجع أو اثنين مختلفين (Dual Control).' : 'Held intents awaiting one or two distinct cryptographic reviewer co-signatures.'}</p>
          </div>
        </div>
        ${pending.length === 0 ? `
          <div style="padding:20px;background:var(--bg-subtle);border-radius:10px;color:var(--text-secondary);font-size:13px;">
            ${state.liveServer
              ? (ar ? 'لا توجد عمليات معلّقة حالياً. جرّب إرسال سيناريو BEC من صفحة البوابة.' : 'No pending intents. Trigger a BEC or over-cap request from the Gate Simulator.')
              : (ar ? 'اربط خادم السند (<code>npm run start:api</code>) وسجّل الدخول كـ Admin/Approver لتنفيذ الموافقات المزدوجة الموقّعة.' : 'Connect a live Sanad Server and sign in as Admin/Approver to co-sign pending intents.')}
          </div>
        ` : `
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>${ar ? 'العملية' : 'Intent'}</th>
                  <th>${ar ? 'المبلغ الخادمي' : 'Server Amount'}</th>
                  <th>${ar ? 'المخاطر' : 'Risk'}</th>
                  <th>${ar ? 'التواقيع' : 'Co-Signs'}</th>
                  <th>${ar ? 'الإجراء' : 'Decision'}</th>
                </tr>
              </thead>
              <tbody>
                ${pending.map((i) => `
                  <tr>
                    <td><strong>${esc(i.title)}</strong><div style="font-size:12px;color:var(--text-muted);">${esc(i.beneficiary)} · ${fmtTime(i.createdAt, state.lang)}</div></td>
                    <td class="mono">${fmtUsd(i.serverAmountUsd)}</td>
                    <td><span class="badge ${i.riskScore >= 80 ? 'badge-crimson' : 'badge-amber'}">${esc(i.riskScore)}/100</span></td>
                    <td class="mono">${esc((i.approvals || []).length)} / ${esc(i.requiredApprovals)}</td>
                    <td class="row-wrap">
                      <button class="btn btn-emerald btn-sm" data-action="approve-intent" data-id="${esc(i.id)}" data-decision="approve">${ar ? 'توقيع موافقة' : 'Co-Sign'}</button>
                      <button class="btn btn-danger btn-sm" data-action="approve-intent" data-id="${esc(i.id)}" data-decision="reject">${ar ? 'رفض' : 'Reject'}</button>
                    </td>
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
