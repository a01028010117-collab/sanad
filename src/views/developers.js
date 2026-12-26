/**
 * Sanad (سند) — Plug-in Connectors, REST API, Webhooks, MCP & Cloudflare Edge Hub
 */

export function renderDevelopers(state) {
  const ar = state.lang === 'ar';
  return `
    <div class="stack-md">
      <div class="grid-2">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">${ar ? 'تشغيل الخادم المحلي وبروتوكول MCP' : 'Local Server & MCP Quickstart'}</h2>
              <p class="panel-desc">${ar ? 'صفر اعتمادات خارجية في وقت التشغيل — Node.js 22 فقط مع node:sqlite.' : 'Zero runtime dependencies — pure Node.js 22 with native node:sqlite.'}</p>
            </div>
          </div>
          <pre class="code-box">git clone https://github.com/a01028010117-collab/sanad.git
cd sanad
npm install
npm test                # All security, bypass & vault tests
npm run build           # Terser hardened dist/ + secret audit
npm run start:api       # Live Gate API on http://127.0.0.1:8787
npm run start:mcp       # stdio MCP server for AI agents</pre>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">${ar ? 'الموصلات والويب هوك الموحّدة (Webhooks)' : 'Unified Webhook Connectors'}</h2>
              <p class="panel-desc">${ar ? 'كل قسم يتصل بنفس النواة عبر مسار Webhook موحّد:' : 'Every department connects to the same core via a unified webhook:'}</p>
            </div>
          </div>
          <pre class="code-box">POST /api/webhooks/payments-vendor-guard
POST /api/webhooks/devops_security
POST /api/webhooks/hr_recruiting
POST /api/webhooks/legal_compliance
POST /api/webhooks/healthcare

# Protected Execution (rejects direct bypass with HTTP 403!)
POST /api/execute  { intentId, executionToken }</pre>
        </section>
      </div>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'نقاط التمويه المغلقة للمراقبة (Decoy / Honeypot Routes)' : 'Isolated Decoy / Honeypot Routes'}</h2>
            <p class="panel-desc">${ar ? 'معزولة تماماً عن قاعدة البيانات الحقيقية والمفاتيح والمنطق المالي — تسجّل محاولات الفحص فقط.' : 'Strictly isolated from real data, keys, and financial logic — logs recon probes only.'}</p>
          </div>
        </div>
        <pre class="code-box">/.env
/.git/config
/api/debug/config
/api/internal/export-keys
/api/admin/legacy-dump
/api/v0/bypass-gate</pre>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">${ar ? 'ربط Cloudflare Workers وGoogle Cloud OIDC (مجاني)' : 'Free Cloudflare Workers & Google OIDC Setup'}</h2>
            <p class="panel-desc">${ar ? 'لا يتم تخزين أي مفاتيح API داخل المستودع أو الواجهة.' : 'Zero API keys or secrets are ever committed to Git or bundled into dist/.'}</p>
          </div>
        </div>
        <pre class="code-box"># 1. Google Identity (Free, 1 min)
# Create Web OAuth Client ID at: https://console.cloud.google.com/apis/credentials
# Add origin: https://a01028010117-collab.github.io
GOOGLE_CLIENT_ID=&lt;YOUR_PUBLIC_CLIENT_ID&gt; npm run start:api

# 2. Optional Cloudflare Workers Free Tier
# Configure server signing secret via CLI (see cloudflare/wrangler.toml)
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler deploy cloudflare/worker.js</pre>
      </section>
    </div>
  `;
}
