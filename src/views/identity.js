/**
 * Sanad (سند) — Human & KYA Identity Graph + Multi-Protocol Adapter View
 */

import { KYA_PROTOCOLS } from '../../shared/constants.js';
import { esc, fmtUsd } from '../lib/sanitize.js';

export function renderIdentity(state) {
  const ar = state.lang === 'ar';
  const mandates = state.liveServer ? state.mandates : state.previewMandates;
  const proto = state.selectedKyaProtocol || 'visa_tap';

  const sampleEnvelope = state.lastKyaEnvelope || {
    standard: KYA_PROTOCOLS.find((p) => p.id === proto)?.name || proto,
    note: ar
      ? 'أرسل عملية في بوابة الاعتراض لتوليد حزمة موقّعة من الخادم بهذا البروتوكول.'
      : 'Submit an intent in Gate Simulator to generate a server-signed envelope for this protocol.',
    humanPrincipal: mandates[0]?.delegatorName || 'CFO',
    agentDelegate: mandates[0]?.agentName || 'TreasuryOps-Agent',
    status: mandates[0]?.status || 'active',
  };

  return `
    <div class="stack-md">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'محرك الهوية المركّبة (Human + KYA Identity Graph)' : 'Human & KYA Identity Graph'}</h2>
            <p class="panel-desc">${ar ? 'يربط الإنسان المفوِّض بالوكيل الآلي بسقف مالي وزمني وحالة صلاحية فورية قابلة للسحب.' : 'Links human delegators to AI agents with scoped budget caps, TTL expiry, and instant revocation.'}</p>
          </div>
        </div>

        <div class="grid-3">
          ${mandates.map((m) => `
            <div class="kpi-card">
              <div class="row-wrap" style="justify-content:space-between;margin-bottom:8px;">
                <span class="badge ${m.status === 'active' ? 'badge-emerald' : 'badge-crimson'}">${esc(m.status)}</span>
                <span class="mono" style="font-size:11px;color:var(--text-muted);">${esc(m.department)}</span>
              </div>
              <div style="font-weight:700;font-size:14.5px;">${esc(m.agentName)}</div>
              <div style="font-size:12.5px;color:var(--text-secondary);margin-top:2px;">${ar ? 'المفوِّض:' : 'Delegator:'} ${esc(m.delegatorName)}</div>
              <div class="mono" style="font-size:12px;margin-top:8px;color:var(--accent-emerald);">
                ${m.maxAmountUsd > 0 ? `${fmtUsd(m.spentUsd || 0)} / ${fmtUsd(m.maxAmountUsd)}` : (ar ? 'سقف: يتطلب موافقة بشرية' : 'Cap: Human approval required')}
              </div>
              <div class="row-wrap" style="margin-top:8px;gap:5px;">
                ${(m.protocols || []).map((p) => `<span class="badge badge-neutral" style="font-size:10px;">${esc(p)}</span>`).join('')}
              </div>
            </div>
          `).join('')}
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'طبقة المواءمة لبروتوكولات KYA المتفرّقة (Interoperability Adapter)' : 'KYA Protocol Interoperability Adapter'}</h2>
            <p class="panel-desc">${ar ? 'إصدار نفس الإثبات الموقّع بأربع صيغ معتمدة لتفادي الاحتكار لمعيار واحد.' : 'Emits the same server-verified proof across all four 2026 agentic commerce standards.'}</p>
          </div>
          <div class="row-wrap">
            ${KYA_PROTOCOLS.map((p) => `
              <button class="btn btn-sm ${proto === p.id ? 'btn-primary' : ''}" data-action="select-kya-proto" data-proto="${esc(p.id)}">${esc(p.id)}</button>
            `).join('')}
          </div>
        </div>
        <pre class="code-box">${esc(JSON.stringify(sampleEnvelope, null, 2))}</pre>
      </section>
    </div>
  `;
}
