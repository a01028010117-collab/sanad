# سند (Sanad) — Proof-of-Intent & Verified Execution Layer

طبقة إثبات النية والتنفيذ الموثّق (Server-Side Proof-of-Intent Gate) مبنية ببنية **صفر اعتمادات تشغيل خارجية** (Node.js 22 + `node:sqlite` + Web Crypto `Ed25519` + Google OIDC JWKS) مع فصل صارم بين **الواجهة الرفيعة (`src/`)** و**البوابة الحاكمة على الخادم (`server/`)**.

- **المعاينة الحية المجانية (GitHub Pages):** `https://a01028010117-collab.github.io/sanad/`
- **المستودع:** `https://github.com/a01028010117-collab/sanad`

---

## شجرة المشروع

```text
sanad/
├── index.html                        # Arabic-first RTL shell + SEO + inline brand seal
├── vite.config.js                    # Terser minification, top-level mangling, zero sourcemaps
├── package.json                      # Zero runtime dependencies (vite + terser dev-only)
├── .env.example                      # Optional GOOGLE_CLIENT_ID & SANAD_PORT
├── .github/workflows/deploy-pages.yml# Automated test + build audit + GitHub Pages deploy
├── shared/
│   └── constants.js                  # Public non-sensitive labels ONLY (no secrets/rules)
├── server/                           # Authoritative Server-Side Gate (never bundled in dist/)
│   ├── index.js                      # Hardened HTTP API + Auth + CSRF + RBAC + Bypass Guard
│   ├── db.js                         # Native node:sqlite prepared statements + append-only triggers
│   ├── secrets.js                    # Server-only Ed25519 signing keys (env or chmod 0600)
│   ├── security.js                   # scrypt, RFC 6238 TOTP MFA, cookies, CSP/HSTS, upload check
│   ├── validate.js                   # Strict input schema + SQLi/XSS probe detection
│   ├── rateLimit.js                  # Sliding-window rate limiter (429 + Retry-After)
│   ├── googleAuth.js                 # Real Google OIDC RS256 verification via Google JWKS
│   ├── honeypot.js                   # Closed isolated decoy routes (logging only)
│   ├── mcp-server.js                 # stdio MCP JSON-RPC 2.0 server for AI agents
│   └── core/
│       ├── crypto.js                 # Ed25519 / ECDSA-P256 + SHA-256 canonical JSON
│       ├── templates.js              # 8 templates (payments-vendor-guard wedge)
│       ├── policyEngine.js           # Dynamic risk-tiered gate & mandate enforcement
│       ├── vault.js                  # Hash-chained Ed25519 append-only verifier
│       ├── kyaAdapter.js             # Visa TAP, Mastercard VI, Stripe ACP, Google AP2
│       └── dossier.js                # EU AI Act Dossier & Visa 10.4 120-day Dispute Shield
├── cloudflare/
│   ├── worker.js                     # Free-tier Cloudflare Worker edge gate template
│   └── wrangler.toml                 # Secret-free Wrangler config
├── scripts/
│   └── audit-build.js                # Fails build if dist/ contains secrets/maps/server rules
├── src/                              # Hardened thin client with 4D temporal motion
│   ├── styles/                       # Porcelain Swiss-editorial CSS3 tokens & 4D animations
│   ├── lib/                          # API client, XSS escaper, Google Identity Services loader
│   ├── components/                   # Icons, Settings (Google/Server), Auth modals
│   └── views/                        # Overview 4D Lab, Gate, Oversight/KillSwitch, Vault, KYA, Compliance, Developers
└── tests/
    └── security-and-core.test.js     # Full security, bypass, replay, RBAC, CSRF, upload & vault suite
```

---

## التشغيل المحلي السريع (3 أوامر فقط)

```bash
npm install
npm test          # تشغيل جميع اختبارات الأمان والتجاوز والسلسلة المشفرة
npm run build     # بناء الإنتاج المصغّر + فحص أمني تلقائي لـ dist/
npm run start:api # تشغيل البوابة الخادمية الحقيقية على http://127.0.0.1:8787
```

لتشغيل خادم **MCP** لربطه بوكلاء البرمجة الذكية:
```bash
npm run start:mcp
```

---

## تفعيل مصداقية Google (Google Sign-In / OIDC) — مجاني

1. افتح [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials) وأنشئ **OAuth 2.0 Client ID (Web application)** مجاناً.
2. أضف النطاقات المعتمدة (Authorized JavaScript origins): `https://a01028010117-collab.github.io` و `http://127.0.0.1:8787`.
3. شغّل الخادم بمتغير `GOOGLE_CLIENT_ID=<YOUR_CLIENT_ID> npm run start:api` أو أدخل الـ Client ID العام داخل نافذة **الإعدادات** في الواجهة.

> **تنبيه أمني:** لا تضع أبداً `GOOGLE_CLIENT_SECRET` أو مفاتيح التوقيع أو `CLOUDFLARE_API_TOKEN` داخل الواجهة أو مستودع Git.

---

## ملاحظات ومخاطر تحتاج مراجعة بشرية قبل الإنتاج الفعلي

- عند النشر على استضافة ثابتة مثل GitHub Pages، تعمل الواجهة في **وضع معاينة معزول** (بدون مفاتيح توقيع أو منطق سياسات). للتنفيذ الفعلي الموقّع يجب تشغيل `server/index.js` خلف HTTPS (Reverse Proxy مثل Caddy/Nginx/Cloudflare Tunnel) أو تكييف `cloudflare/worker.js` مع Cloudflare D1.
- واجهة `/api/auth/reset/request` تُخفي رمز إعادة التعيين تماماً في وضع الإنتاج (`NODE_ENV=production`) وتحتاج ربط مزوّد بريد (مثل Resend/SES) لإرسال الرابط للمستخدم.
- تُستخدم `node:sqlite` المدمجة في Node 22 (لا تزال مصنّفة كـ ExperimentalWarning في Node 22)؛ للبيئات المؤسسية عالية التوافر يُنصح بالترقية إلى PostgreSQL مع مستخدم DB منفصل بأقل صلاحيات (`INSERT/SELECT` فقط على `audit_vault`).
