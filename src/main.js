/**
 * Sanad (سند) — Hardened Thin Client Entry Point
 * Zero private keys, zero policy internals, zero secrets bundled into dist/.
 */

import './styles/tokens.css';
import './styles/layout.css';
import './styles/components.css';

import { BRAND_SEAL_SVG, ICONS } from './components/icons.js';
import { renderSettingsModal, renderAuthModal } from './components/modals.js';
import { renderOverview } from './views/overview.js';
import { renderGate } from './views/gate.js';
import { renderOversight } from './views/oversight.js';
import { renderVault } from './views/vault.js';
import { renderIdentity } from './views/identity.js';
import { renderCompliance } from './views/compliance.js';
import { renderDevelopers } from './views/developers.js';
import { api, setConfiguredApiBase, setConfiguredGoogleClientId, getConfiguredGoogleClientId } from './lib/apiClient.js';
import { mountGoogleSignInButton } from './lib/googleIdentity.js';
import { PREVIEW_SCENARIOS, PREVIEW_MANDATES, PREVIEW_VAULT_TIMELINE } from './lib/previewData.js';
import { esc } from './lib/sanitize.js';

const NAV_ITEMS = [
  { id: 'overview', labelAr: 'نظرة عامة ومختبر 4D', labelEn: 'Overview & 4D Lab' },
  { id: 'gate', labelAr: 'بوابة الاعتراض (Gate)', labelEn: 'In-Path Gate' },
  { id: 'oversight', labelAr: 'الإشراف وزر الإيقاف', labelEn: 'Oversight & Kill Switch' },
  { id: 'vault', labelAr: 'خزنة الأدلة المشفّرة', labelEn: 'Audit Vault' },
  { id: 'identity', labelAr: 'هوية الإنسان + KYA', labelEn: 'Human & KYA Graph' },
  { id: 'compliance', labelAr: 'الامتثال والمصائد الأمنية', labelEn: 'Compliance & Honeypots' },
  { id: 'developers', labelAr: 'المطورون وAPI / MCP', labelEn: 'Developers & MCP' },
];

const state = {
  lang: 'ar',
  view: 'overview',
  sidebarOpen: false,
  liveServer: false,
  serverInfo: null,
  user: null,
  globalFreeze: false,
  activeScenario: 'bec_vendor_change',
  selectedKyaProtocol: 'visa_tap',
  gateDraft: { catalogItemId: 'cat_bec_demo' },
  lastGateResult: null,
  lastBypassTest: null,
  lastUploadResult: null,
  lastKyaEnvelope: null,
  lastDossier: null,
  lastDispute: null,
  vaultVerifyResult: null,
  vaultScrubSeq: null,
  vaultTick: 4,
  intents: [],
  mandates: [],
  vaultEntries: [],
  securityEvents: [],
  previewMandates: structuredClone(PREVIEW_MANDATES),
  previewVault: structuredClone(PREVIEW_VAULT_TIMELINE),
  modal: null,
  authMode: null,
};

function toast(msg, type = 'success') {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function syncServerData() {
  if (!state.liveServer || !state.user) return;
  const [mnd, ints, vlt] = await Promise.all([
    api.request('/api/mandates'),
    api.request('/api/intents'),
    api.request('/api/vault'),
  ]);
  if (mnd.ok) {
    state.mandates = mnd.data.mandates || [];
    state.globalFreeze = Boolean(mnd.data.globalFreeze);
  }
  if (ints.ok) state.intents = ints.data.intents || [];
  if (vlt.ok) {
    state.vaultEntries = vlt.data.entries || [];
    state.vaultTick = state.vaultEntries.length;
    state.vaultScrubSeq = state.vaultEntries.length;
  }
  if (state.user.role === 'admin') {
    const sec = await api.request('/api/admin/security-events');
    if (sec.ok) state.securityEvents = sec.data.events || [];
  }
}

async function checkServerConnection() {
  const probe = await api.probeHealth();
  state.liveServer = probe.live;
  state.serverInfo = probe.info;
  if (probe.live && probe.info) {
    state.globalFreeze = Boolean(probe.info.globalFreeze);
    if (probe.info.authenticated) {
      const me = await api.request('/api/auth/me');
      state.user = me.ok ? me.data.user : null;
      if (state.user) await syncServerData();
    } else {
      state.user = null;
    }
  } else {
    state.user = null;
  }
  render();
}

function mountModalExtras() {
  if (state.modal === 'settings') {
    const el = document.getElementById('google-btn-mount');
    const clientId = getConfiguredGoogleClientId() || state.serverInfo?.googleClientId || '';
    if (el && clientId) {
      mountGoogleSignInButton(el, clientId, async (credential) => {
        if (!state.liveServer) {
          toast(state.lang === 'ar' ? 'اربط خادم السند للتحقق من توقيع Google RS256.' : 'Connect Sanad Server for Google RS256 verification.', 'warning');
          return;
        }
        const res = await api.request('/api/auth/google', { method: 'POST', body: { credential } });
        if (res.ok) {
          state.user = res.data.user;
          state.modal = null;
          await syncServerData();
          toast(state.lang === 'ar' ? 'تم تسجيل الدخول الموثّق عبر Google!' : 'Verified Google Sign-In complete!');
          render();
        } else {
          toast(res.data?.error || 'Google verification failed', 'error');
        }
      }).catch(() => {
        toast(state.lang === 'ar' ? 'تعذّر تحميل سكربت Google Identity حالياً.' : 'Could not load Google Identity script.', 'warning');
      });
    }
  }
}

function bind4DTilt() {
  const stage = document.querySelector('[data-tilt-stage]');
  if (!stage) return;
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  stage.addEventListener('pointermove', (e) => {
    const rect = stage.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width - 0.5;
    const py = (e.clientY - rect.top) / rect.height - 0.5;
    stage.style.transform = `rotateY(${(px * 9).toFixed(2)}deg) rotateX(${(-py * 8).toFixed(2)}deg)`;
  });
  stage.addEventListener('pointerleave', () => {
    stage.style.transform = 'rotateY(0deg) rotateX(0deg)';
  });
}

function renderActiveView() {
  switch (state.view) {
    case 'gate': return renderGate(state);
    case 'oversight': return renderOversight(state);
    case 'vault': return renderVault(state);
    case 'identity': return renderIdentity(state);
    case 'compliance': return renderCompliance(state);
    case 'developers': return renderDevelopers(state);
    case 'overview':
    default: return renderOverview(state);
  }
}

function render() {
  const ar = state.lang === 'ar';
  document.documentElement.lang = ar ? 'ar' : 'en';
  document.documentElement.dir = ar ? 'rtl' : 'ltr';

  const pendingCount = state.liveServer ? state.intents.filter((i) => i.status === 'PENDING').length : 0;
  const activeNav = NAV_ITEMS.find((n) => n.id === state.view) || NAV_ITEMS[0];

  const app = document.getElementById('app');
  app.innerHTML = `
    <div class="app-shell">
      <div class="sidebar-scrim ${state.sidebarOpen ? 'open' : ''}" data-action="close-sidebar"></div>
      <aside class="sidebar ${state.sidebarOpen ? 'open' : ''}">
        <div class="brand-row">
          <div class="brand-mark">${BRAND_SEAL_SVG}</div>
          <div>
            <div class="brand-title">${ar ? 'سند · Sanad' : 'Sanad · سند'}</div>
            <div class="brand-sub">${ar ? 'إثبات النية والتنفيذ الموثّق' : 'Proof-of-Intent Layer'}</div>
          </div>
        </div>

        <nav class="nav-list" aria-label="Main navigation">
          ${NAV_ITEMS.map((item) => `
            <button class="nav-item ${state.view === item.id ? 'active' : ''}" data-nav="${esc(item.id)}">
              <span class="nav-item-main">${ICONS[item.id] || ''}<span>${ar ? esc(item.labelAr) : esc(item.labelEn)}</span></span>
              ${item.id === 'oversight' && pendingCount > 0 ? `<span class="nav-badge amber">${pendingCount}</span>` : ''}
            </button>
          `).join('')}
        </nav>

        <div class="sidebar-footer">
          <div class="integrity-chip">
            <span class="status-dot ${state.globalFreeze ? 'crimson' : state.liveServer ? '' : 'amber'}"></span>
            <span>${state.globalFreeze ? (ar ? 'تجميد شامل مفعّل' : 'Global Freeze Active') : state.liveServer ? (ar ? 'بوابة الخادم متصلة' : 'Server Gate Live') : (ar ? 'معاينة ثابتة معزولة' : 'Isolated Preview')}</span>
          </div>
          <div class="mono" style="font-size:10.5px;opacity:0.6;">Ed25519 · SHA-256 · KYA</div>
        </div>
      </aside>

      <div class="main-area">
        ${state.globalFreeze ? `
          <div class="freeze-banner">
            <span>${ar ? 'تحذير: مفتاح الإيقاف الفوري الشامل مفعّل — كافة عمليات التنفيذ مجمّدة.' : 'EMERGENCY: Global Kill Switch is active — all executions are frozen.'}</span>
            <button class="btn btn-sm" style="background:#fff;color:#991b1b;border:0;" data-action="toggle-global-freeze">${ar ? 'إلغاء التجميد' : 'Lift Freeze'}</button>
          </div>
        ` : ''}

        <header class="topbar">
          <div class="topbar-start">
            <button class="mobile-menu-btn" data-action="toggle-sidebar" aria-label="Toggle Menu">${ICONS.menu}</button>
            <h1 class="topbar-title">${ar ? esc(activeNav.labelAr) : esc(activeNav.labelEn)}</h1>
          </div>
          <div class="topbar-actions">
            <button class="btn btn-sm" data-action="toggle-lang">${ar ? 'EN' : 'عربي'}</button>
            <button class="btn btn-sm" data-action="open-settings">${ar ? 'الإعدادات' : 'Settings'}</button>
            ${state.liveServer ? (
              state.user
                ? `<span class="badge badge-emerald">${esc(state.user.email)} (${esc(state.user.role)})</span><button class="btn btn-sm" data-action="logout">${ar ? 'خروج' : 'Logout'}</button>`
                : `<button class="btn btn-primary btn-sm" data-action="open-auth">${ar ? 'دخول / إعداد' : 'Sign In / Setup'}</button>`
            ) : ''}
          </div>
        </header>

        <main class="view-container">
          ${renderActiveView()}
        </main>
      </div>
    </div>
    ${state.modal === 'settings' ? renderSettingsModal(state) : ''}
    ${state.modal === 'auth' ? renderAuthModal(state) : ''}
  `;

  bind4DTilt();
  mountModalExtras();
}

// --- Event Delegation ---
document.addEventListener('click', async (e) => {
  const navBtn = e.target.closest('[data-nav]');
  if (navBtn) {
    state.view = navBtn.dataset.nav;
    state.sidebarOpen = false;
    render();
    return;
  }

  const actEl = e.target.closest('[data-action]');
  if (!actEl) return;
  const action = actEl.dataset.action;

  if (action === 'close-modal-backdrop' && e.target !== actEl) return;

  switch (action) {
    case 'toggle-sidebar':
      state.sidebarOpen = !state.sidebarOpen;
      render();
      break;
    case 'close-sidebar':
      state.sidebarOpen = false;
      render();
      break;
    case 'toggle-lang':
      state.lang = state.lang === 'ar' ? 'en' : 'ar';
      render();
      break;
    case 'open-settings':
      state.modal = 'settings';
      render();
      break;
    case 'open-auth':
      state.modal = 'auth';
      state.authError = null;
      state.authMode = state.serverInfo?.needsBootstrapSetup ? 'setup' : 'login';
      render();
      break;
    case 'switch-auth-mode':
      state.authError = null;
      state.authMode = actEl.dataset.mode;
      render();
      break;
    case 'close-modal':
    case 'close-modal-backdrop':
      state.modal = null;
      state.authError = null;
      render();
      break;
    case 'select-scenario':
      state.activeScenario = actEl.dataset.id;
      state.vaultTick = (state.vaultTick % 9) + 1;
      render();
      break;
    case 'run-active-scenario': {
      const s = PREVIEW_SCENARIOS[state.activeScenario];
      if (s) state.gateDraft.catalogItemId = s.catalogItemId;
      state.view = 'gate';
      render();
      break;
    }
    case 'select-kya-proto':
      state.selectedKyaProtocol = actEl.dataset.proto;
      render();
      break;
    case 'logout':
      await api.request('/api/auth/logout', { method: 'POST' });
      api.csrfToken = null;
      state.user = null;
      toast(state.lang === 'ar' ? 'تم تسجيل الخروج.' : 'Signed out.');
      render();
      break;
    case 'test-bypass': {
      if (state.liveServer && state.user) {
        const res = await api.request('/api/execute', {
          method: 'POST',
          body: { intentId: state.lastGateResult?.intent?.id || 'int_forged_bypass' },
        });
        state.lastBypassTest = { status: res.status, message: res.data?.error || 'Blocked' };
        await syncServerData();
        toast(`HTTP ${res.status}: ${state.lastBypassTest.message}`, res.ok ? 'warning' : 'success');
      } else {
        state.lastBypassTest = {
          status: 403,
          message: state.lang === 'ar'
            ? 'محاكاة: رفض الخادم التنفيذ المباشر بدون تذكرة Ed25519 أحادية الاستخدام وسجّل محاولة الاختراق.'
            : 'Preview: Server Gate rejects direct execution without a single-use Ed25519 ticket and logs the attempt.',
        };
      }
      render();
      break;
    }
    case 'commit-execution': {
      if (!state.lastGateResult?.executionToken) return;
      const res = await api.request('/api/execute', {
        method: 'POST',
        body: {
          intentId: state.lastGateResult.intent.id,
          executionToken: state.lastGateResult.executionToken,
        },
      });
      if (res.ok) {
        state.lastGateResult.intent.status = 'EXECUTED';
        state.lastGateResult.executionToken = null;
        await syncServerData();
        toast(state.lang === 'ar' ? 'تم التنفيذ الموثّق وإقفال التذكرة!' : 'Verified execution committed & ticket consumed!');
      } else {
        toast(res.data?.error || 'Execution denied', 'error');
      }
      render();
      break;
    }
    case 'upload-evidence': {
      const input = document.getElementById('evidence-file-input');
      const file = input?.files?.[0];
      if (!file) {
        toast(state.lang === 'ar' ? 'اختر ملفاً أولاً.' : 'Select a file first.', 'warning');
        return;
      }
      if (!state.liveServer || !state.user) {
        state.lastUploadResult = { ok: false, message: state.lang === 'ar' ? 'يتطلب ربط الخادم وتسجيل الدخول لفحص Magic Bytes.' : 'Connect live server and sign in for magic-byte inspection.' };
        render();
        return;
      }
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = '';
      for (let i = 0; i < buf.length; i += 1) bin += String.fromCharCode(buf[i]);
      const res = await api.request('/api/evidence/upload', {
        method: 'POST',
        body: {
          filename: file.name,
          mimeType: file.type || 'application/octet-stream',
          contentBase64: btoa(bin),
        },
      });
      state.lastUploadResult = res.ok
        ? { ok: true, message: `Stored UUID: ${res.data.storedFilename}` }
        : { ok: false, message: res.data?.error || 'Rejected' };
      await syncServerData();
      render();
      break;
    }
    case 'toggle-global-freeze': {
      if (state.liveServer && state.user) {
        const res = await api.request('/api/admin/freeze', { method: 'POST', body: { freeze: !state.globalFreeze } });
        if (res.ok) {
          state.globalFreeze = res.data.globalFreeze;
          await syncServerData();
          toast(state.globalFreeze ? 'Global Kill Switch ACTIVE' : 'Global Freeze Lifted', state.globalFreeze ? 'warning' : 'success');
        } else {
          toast(res.data?.error || 'Admin role required', 'error');
        }
      } else {
        state.globalFreeze = !state.globalFreeze;
        toast(state.globalFreeze ? (state.lang === 'ar' ? 'تم تفعيل التجميد في المعاينة.' : 'Freeze toggled in preview.') : (state.lang === 'ar' ? 'تم إلغاء التجميد.' : 'Freeze lifted.'));
      }
      render();
      break;
    }
    case 'toggle-mandate': {
      const id = actEl.dataset.id;
      const cur = actEl.dataset.status;
      const next = cur === 'active' ? 'kill' : 'restore';
      if (state.liveServer && state.user) {
        const res = await api.request(`/api/mandates/${id}/${next}`, { method: 'POST' });
        if (res.ok) {
          await syncServerData();
          toast(next === 'kill' ? 'Agent revoked via Kill Switch' : 'Agent restored');
        } else {
          toast(res.data?.error || 'Denied', 'error');
        }
      } else {
        const m = state.previewMandates.find((x) => x.id === id);
        if (m) m.status = next === 'kill' ? 'killed' : 'active';
      }
      render();
      break;
    }
    case 'approve-intent': {
      const res = await api.request(`/api/intents/${actEl.dataset.id}/approve`, {
        method: 'POST',
        body: { decision: actEl.dataset.decision, note: 'Reviewed via Sanad Oversight UI' },
      });
      if (res.ok) {
        if (res.data.executionToken) {
          state.lastGateResult = { ...state.lastGateResult, intent: res.data.intent, executionToken: res.data.executionToken };
        }
        await syncServerData();
        toast(state.lang === 'ar' ? 'تم تسجيل التوقيع.' : 'Co-signature recorded.');
      } else {
        toast(res.data?.error || 'Failed', 'error');
      }
      render();
      break;
    }
    case 'verify-vault': {
      if (state.liveServer && state.user) {
        const res = await api.request('/api/vault/verify');
        if (res.ok) state.vaultVerifyResult = res.data;
      } else {
        state.vaultVerifyResult = {
          valid: true,
          checkedCount: state.previewVault.length,
          headHash: state.previewVault[state.previewVault.length - 1].entryHash,
        };
      }
      render();
      break;
    }
    case 'export-vault-json':
      downloadJson('sanad-audit-vault.json', state.liveServer ? state.vaultEntries : state.previewVault);
      toast(state.lang === 'ar' ? 'تم تصدير الخزنة.' : 'Vault exported.');
      break;
    case 'generate-dossier': {
      if (state.liveServer && state.user) {
        const res = await api.request('/api/dossier');
        if (res.ok) {
          state.lastDossier = res.data;
          downloadJson('sanad-compliance-dossier.json', res.data);
        } else {
          toast(res.data?.error || 'Requires approver/admin role', 'error');
        }
      } else {
        state.lastDossier = {
          schema: 'sanad.compliance_dossier.preview',
          frameworks: ['EU AI Act Art. 19/26/99', 'Coalition Cyber Insurance 2026', 'SOC 2 / ISO 42001'],
          note: 'Connect live server for Ed25519-signed dossier.',
        };
      }
      render();
      break;
    }
    case 'print-dossier':
      window.print();
      break;
    case 'export-dispute-latest': {
      if (state.liveServer && state.user && state.intents.length > 0) {
        const res = await api.request(`/api/disputes/${state.intents[0].id}`);
        if (res.ok) {
          state.lastDispute = res.data;
          downloadJson(`sanad-visa-10-4-${state.intents[0].id}.json`, res.data);
        }
      } else {
        state.lastDispute = {
          rule: 'Visa Dispute Condition 10.4 (120-day receipt)',
          previewOnly: true,
          sampleIntentId: 'int_preview_bec',
        };
      }
      render();
      break;
    }
    case 'refresh-security-events':
      await syncServerData();
      render();
      break;
    default:
      break;
  }
});

document.addEventListener('input', (e) => {
  if (e.target.id === 'vault-scrubber') {
    state.vaultScrubSeq = Number(e.target.value);
    render();
  }
});

document.addEventListener('submit', async (e) => {
  if (e.target.id === 'settings-form') {
    e.preventDefault();
    const fd = new FormData(e.target);
    setConfiguredApiBase(fd.get('apiBase'));
    setConfiguredGoogleClientId(fd.get('googleClientId'));
    state.modal = null;
    await checkServerConnection();
    toast(state.liveServer ? (state.lang === 'ar' ? 'تم الاتصال بخادم السند!' : 'Connected to Sanad Server!') : (state.lang === 'ar' ? 'تم الحفظ (وضع المعاينة).' : 'Saved (Preview Mode).'));
    return;
  }

  if (e.target.id === 'auth-form') {
    e.preventDefault();
    const mode = e.target.dataset.authMode || 'login';
    const fd = new FormData(e.target);
    const body = { email: fd.get('email'), password: fd.get('password') };
    if (mode !== 'login') body.name = fd.get('name');
    if (mode === 'login' && fd.get('totpCode')) body.totpCode = fd.get('totpCode');
    const endpoint = mode === 'setup' ? '/api/auth/setup' : mode === 'register' ? '/api/auth/register' : '/api/auth/login';
    const res = await api.request(endpoint, { method: 'POST', body });
    if (res.ok) {
      state.user = res.data.user;
      state.authError = null;
      state.modal = null;
      if (state.serverInfo) state.serverInfo.needsBootstrapSetup = false;
      await syncServerData();
      toast(state.lang === 'ar' ? 'تم تسجيل الدخول الآمن.' : 'Authenticated securely.');
      render();
    } else {
      state.authError = `HTTP ${res.status}: ${res.data?.error || 'Authentication failed'}`;
      toast(state.authError, 'error');
      render();
    }
    return;
  }

  if (e.target.id === 'gate-form') {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      catalogItemId: fd.get('catalogItemId'),
      quantity: Number(fd.get('quantity') || 1),
      actorType: fd.get('actorType'),
      mandateId: fd.get('mandateId') || null,
      paymentNetwork: fd.get('paymentNetwork'),
      notes: fd.get('notes') || '',
      overrideNewIban: fd.get('overrideNewIban') === 'on',
    };
    const tamper = fd.get('clientClaimedAmountUsd');
    if (tamper !== null && tamper !== '') payload.clientClaimedAmountUsd = Number(tamper);

    if (state.liveServer && state.user) {
      const res = await api.request('/api/gate/check', { method: 'POST', body: payload });
      if (res.data?.intent) {
        state.lastGateResult = res.data;
        state.lastKyaEnvelope = res.data.kyaEnvelope;
        await syncServerData();
        toast(`${res.data.intent.decision} · Risk ${res.data.evaluation.riskScore}`, res.data.intent.decision === 'ALLOW' ? 'success' : 'warning');
      } else {
        toast(res.data?.error || 'Gate request failed', 'error');
      }
    } else {
      const match = Object.values(PREVIEW_SCENARIOS).find((s) => s.catalogItemId === payload.catalogItemId) || PREVIEW_SCENARIOS.bec_vendor_change;
      state.lastGateResult = {
        intent: { decision: match.decision, status: match.decision === 'ALLOW' ? 'APPROVED' : 'PENDING', serverAmountUsd: match.amountUsd, amountTamperDetected: payload.clientClaimedAmountUsd !== undefined },
        evaluation: {
          riskScore: payload.clientClaimedAmountUsd !== undefined ? 94 : match.riskScore,
          reasons: [{ textAr: match.reasonAr, textEn: match.reasonEn }],
        },
        kyaEnvelope: match.envelope,
        executionToken: null,
      };
      state.lastKyaEnvelope = match.envelope;
      toast(state.lang === 'ar' ? 'نتيجة معاينة ثابتة (اربط الخادم للتوقيع الفعلي).' : 'Static preview result (connect server for live signing).', 'warning');
    }
    render();
  }
});

// Boot
render();
checkServerConnection();
