/**
 * Sanad (سند) — Overview & 4D Spatial Sandbox View
 * Showcases the 4D Proof-of-Intent pipeline (3D layered parallax + real-time temporal axis)
 * and the 3 interactive scenarios required for the MVP.
 */

import { PUBLIC_TEMPLATES, PUBLIC_BENCHMARKS } from '../../shared/constants.js';
import { PREVIEW_SCENARIOS } from '../lib/previewData.js';
import { esc, fmtUsd } from '../lib/sanitize.js';

export function renderOverview(state) {
  const ar = state.lang === 'ar';
  const scenario = PREVIEW_SCENARIOS[state.activeScenario] || PREVIEW_SCENARIOS.bec_vendor_change;
  const tone = state.globalFreeze ? 'crimson' : scenario.tone;
  const layerActiveClass = tone === 'crimson' ? 'active-crimson' : tone === 'amber' ? 'active-amber' : 'active-emerald';
  const roi = (PUBLIC_BENCHMARKS.fbiIc3AvgBecLossUsd / PUBLIC_BENCHMARKS.midMarketAcvUsd).toFixed(2);

  return `
    <div class="stack-md">
      <div class="notice-bar ${state.liveServer ? 'live' : 'preview'}">
        <span>
          ${state.liveServer
            ? (ar
              ? `متصل بخادم السند الحقيقي <span dir="ltr" style="display:inline-block;">(${esc(state.serverInfo?.algorithm || 'Ed25519')} • keyId: <code class="mono">${esc(state.serverInfo?.keyId || '')}</code>)</span>`
              : `Connected to live Sanad Server Gate (${esc(state.serverInfo?.algorithm || 'Ed25519')} • keyId: <code class="mono">${esc(state.serverInfo?.keyId || '')}</code>)`)
            : (ar
              ? 'وضع المعاينة التفاعلية الثابتة (بدون خادم متصل): الواجهة منفصلة كلياً عن مفاتيح التوقيع ومنطق السياسات. شغّل <code>npm run start:api</code> أو اربط عنوان الخادم من الإعدادات للتوقيع الفعلي.'
              : 'Static Preview Mode (no backend connected): Client holds zero signing keys or policy internals. Run <code>npm run start:api</code> or configure a Server Gate URL in Settings for live Ed25519 signing.')}
        </span>
        <button class="btn btn-sm" data-action="open-settings">${ar ? 'إعدادات الربط وجوجل' : 'Server & Google Setup'}</button>
      </div>

      <section class="hero-grid">
        <div class="hero-copy">
          <div class="hero-eyebrow">${ar ? 'بوابة ثقة وتوثيق إلزامية داخل المسار' : 'Mandatory In-Path Proof-of-Intent Layer'}</div>
          <h1 class="hero-h1">${ar ? 'أثبت النية والصلاحية قبل خروج أي دولار أو تنفيذ أي قرار حساس' : 'Prove Intent & Authority Before Funds Move or Actions Execute'}</h1>
          <p class="hero-lead">
            ${ar
              ? 'يفصل «سند» بالكامل بين طبقة العرض والعميل وبين بوابة التحقق الخادمية الموقّعة بـ Ed25519. يربط الإنسان والوكيل الآلي بسقف مالي وزمني، ويوقف احتيال البريد المؤسسي (BEC) والتزييف العميق في لحظته.'
              : 'Sanad strictly separates the untrusted client from an Ed25519-signed Server-Side Gate. It binds humans and AI agents to scoped limits and stops BEC & deepfake wire fraud before execution.'}
          </p>
          <div class="row-wrap">
            <button class="btn btn-emerald" data-nav="gate">${ar ? 'اختبر بوابة الاعتراض الآن' : 'Launch Gate Simulator'}</button>
            <button class="btn" data-nav="oversight">${ar ? 'لوحة الإشراف وزر الإيقاف' : 'Oversight & Kill Switch'}</button>
          </div>
          <div class="grid-3" style="margin-top:6px;">
            <div class="kpi-card">
              <div class="kpi-label">${ar ? 'متوسط حادثة BEC (2025)' : 'Avg BEC Loss (2025)'}</div>
              <div class="kpi-value">${fmtUsd(PUBLIC_BENCHMARKS.fbiIc3AvgBecLossUsd)}</div>
              <div class="kpi-hint">${ar ? 'FBI IC3 — 86% تحويلات بنكية' : 'FBI IC3 — 86% wire/ACH'}</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">${ar ? 'مضاعف استرداد التكلفة' : 'Single-Incident ROI'}</div>
              <div class="kpi-value">${esc(roi)}x</div>
              <div class="kpi-hint">${ar ? 'حادثة واحدة مقابل اشتراك سنوي' : '1 stopped BEC vs mid-market ACV'}</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">${ar ? 'الاحتفاظ بسجل الأدلة' : 'Audit Retention'}</div>
              <div class="kpi-value">${PUBLIC_BENCHMARKS.visa104RetentionDays} ${ar ? 'يوم' : 'days'}</div>
              <div class="kpi-hint">${ar ? 'معيار Visa 10.4 + EU AI Act' : 'Visa 10.4 & EU AI Act ready'}</div>
            </div>
          </div>
        </div>

        <div class="stage-4d-wrap">
          <div class="stage-4d state-${tone}" id="stage-4d" data-tilt-stage>
            <div class="stage-4d-header">
              <span class="stage-4d-label">SANAD-GATE · 4D TEMPORAL PIPELINE</span>
              <span class="badge ${tone === 'crimson' ? 'badge-crimson' : tone === 'amber' ? 'badge-amber' : 'badge-emerald'}">
                ${state.globalFreeze ? (ar ? 'تجميد شامل' : 'GLOBAL FREEZE') : esc(scenario.decision)} · ${esc(scenario.riskScore)}/100
              </span>
            </div>

            <div class="layers-stack-4d">
              <div class="layer-card-4d" style="--depth:1;">
                <div>
                  <div class="layer-title-4d">01 · ${ar ? 'طبقة النية (العميل / الوكيل غير الموثوق)' : 'Intent Layer (Untrusted Client / Agent)'}</div>
                  <div class="layer-sub-4d">${esc(scenario.beneficiary)}</div>
                </div>
                <span class="mono" style="font-size:12px;">${fmtUsd(scenario.amountUsd)}</span>
              </div>
              <div class="layer-card-4d" style="--depth:2;">
                <div>
                  <div class="layer-title-4d">02 · ${ar ? 'هوية الإنسان + الوكيل (Human & KYA)' : 'Human & KYA Identity Graph'}</div>
                  <div class="layer-sub-4d">${ar ? 'فحص التفويض والسقف المالي وحالة السحب الفوري' : 'Mandate cap, expiry & instant revocation check'}</div>
                </div>
                <span class="mono" style="font-size:11px;">KYA</span>
              </div>
              <div class="layer-card-4d ${layerActiveClass}" style="--depth:3;">
                <div>
                  <div class="layer-title-4d">03 · ${ar ? 'بوابة الاعتراض الخادمية (Server-Side Gate)' : 'Authoritative Server-Side Gate'}</div>
                  <div class="layer-sub-4d">${ar ? 'تسعير مرجعي من الخادم + تدرّج المخاطر + رفض التجاوز' : 'Server pricing, risk tiers & bypass blocking'}</div>
                </div>
                <span class="mono" style="font-size:11px;">${state.globalFreeze ? 'LOCKED' : esc(scenario.decision)}</span>
              </div>
              <div class="layer-card-4d" style="--depth:4;">
                <div>
                  <div class="layer-title-4d">04 · ${ar ? 'خزنة الأدلة المتسلسلة (Ed25519 + Hash Chain)' : 'Tamper-Evident Vault (Ed25519)'}</div>
                  <div class="layer-sub-4d">${ar ? 'قفل التنفيذ وتوقيع الإثبات في الزمن t₀ → tₙ' : 'Append-only SQLite triggers · time axis t₀ → tₙ'}</div>
                </div>
                <span class="mono" style="font-size:11px;">t=${state.vaultTick || 4}</span>
              </div>
            </div>

            <div>
              <div class="row-wrap" style="justify-content:space-between;margin-bottom:8px;font-size:11.5px;color:rgba(247,249,252,.72);">
                <span>${ar ? 'المحور الزمني (البُعد الرابع): تدفّق التحقق الحي' : 'Temporal Axis (4D): Live Verification Flow'}</span>
                <span class="mono">${tone === 'crimson' ? 'INTERCEPTED' : tone === 'amber' ? 'HELD FOR SIGN-OFF' : 'VERIFIED COMMIT'}</span>
              </div>
              <div class="time-axis-4d"><div class="time-pulse-4d"></div></div>
            </div>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'بيئة الاختبار التفاعلية (3 سيناريوهات جاهزة)' : 'Interactive Sandbox (3 Ready Scenarios)'}</h2>
            <p class="panel-desc">${ar ? 'انقر أي سيناريو لمشاهدة استجابة البوابة وتدفّق الإشارة رباعي الأبعاد والأثر المالي المحتمل.' : 'Select any scenario to inspect the 4D gate response and projected financial impact.'}</p>
          </div>
          <button class="btn btn-primary btn-sm" data-action="run-active-scenario">${ar ? 'تشغيل في بوابة الاعتراض' : 'Send to Gate Simulator'}</button>
        </div>

        <div class="grid-3">
          ${Object.values(PREVIEW_SCENARIOS).map((s) => `
            <button class="scenario-btn ${state.activeScenario === s.id ? `selected ${s.tone}` : ''}" data-action="select-scenario" data-id="${esc(s.id)}">
              <div class="row-wrap" style="width:100%;justify-content:space-between;">
                <strong style="font-size:13.5px;">${ar ? esc(s.titleAr) : esc(s.titleEn)}</strong>
                <span class="badge ${s.tone === 'crimson' ? 'badge-crimson' : s.tone === 'amber' ? 'badge-amber' : 'badge-emerald'}">${fmtUsd(s.amountUsd)}</span>
              </div>
              <span style="font-size:12.5px;color:var(--text-secondary);">${ar ? esc(s.descAr) : esc(s.descEn)}</span>
            </button>
          `).join('')}
        </div>

        <div class="grid-2" style="margin-top:16px;">
          <div style="background:var(--bg-subtle);padding:15px 16px;border-radius:12px;">
            <div style="font-size:12px;font-weight:600;color:var(--text-muted);margin-bottom:4px;">${ar ? 'قرار البوابة والأثر المالي' : 'Gate Decision & Financial Impact'}</div>
            <div style="font-size:14px;font-weight:600;margin-bottom:6px;">${ar ? esc(scenario.reasonAr) : esc(scenario.reasonEn)}</div>
            <div style="font-size:13px;color:var(--accent-emerald);font-weight:600;">${ar ? esc(scenario.financialImpactAr) : esc(scenario.financialImpactEn)}</div>
          </div>
          <pre class="code-box">${esc(JSON.stringify(scenario.envelope, null, 2))}</pre>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'نواة واحدة تخدم 8 وظائف (قالب الدخول: payments-vendor-guard)' : 'One Core, 8 Cross-Function Templates'}</h2>
            <p class="panel-desc">${ar ? 'نقطة الدخول المركّزة هي حماية أوامر الدفع وحسابات الموردين، مع قابلية توسّع فورية لكل الأقسام.' : 'Focused wedge on payments & vendor bank protection, expanding horizontally across departments.'}</p>
          </div>
        </div>
        <div class="grid-4">
          ${PUBLIC_TEMPLATES.map((t) => `
            <div class="kpi-card" style="padding:14px;">
              <div class="row-wrap" style="justify-content:space-between;margin-bottom:6px;">
                <span class="mono" style="font-size:11px;color:var(--text-muted);">${esc(t.id)}</span>
                ${t.euAiActHighRisk ? `<span class="badge badge-amber">Annex III</span>` : ''}
              </div>
              <div style="font-size:13.5px;font-weight:700;">${ar ? esc(t.labelAr) : esc(t.labelEn)}</div>
              <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">${ar ? esc(t.protectedAr) : esc(t.protectedEn)}</div>
            </div>
          `).join('')}
        </div>
      </section>
    </div>
  `;
}
