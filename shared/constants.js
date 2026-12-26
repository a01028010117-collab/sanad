/**
 * Sanad (سند) — Public Non-Sensitive Display Constants
 * Safe for bundling in client/SDK builds.
 * Contains ZERO secrets, ZERO signing keys, ZERO policy thresholds, and ZERO whitelists.
 */

export const PUBLIC_BENCHMARKS = Object.freeze({
  fbiIc3AvgBecLossUsd: 123005,
  ibmAvgBreachCostUsd: 4990000,
  ibmHealthcareBreachUsd: 6640000,
  midMarketAcvUsd: 44400,
  visa104RetentionDays: 120,
});

export const PUBLIC_TEMPLATES = Object.freeze([
  {
    id: 'finance_bec',
    labelAr: 'المالية والخزينة (حماية BEC)',
    labelEn: 'Finance & Treasury (BEC Shield)',
    protectedAr: 'منع متوسط خسارة BEC (~123 ألف دولار)',
    protectedEn: 'Prevents avg BEC loss (~$123K)',
    euAiActHighRisk: false,
  },
  {
    id: 'procurement',
    labelAr: 'المشتريات وسلاسل الإمداد',
    labelEn: 'Procurement & Supply Chain',
    protectedAr: 'منع التسرب المالي خارج الميزانية',
    protectedEn: 'Prevents off-budget spend',
    euAiActHighRisk: false,
  },
  {
    id: 'legal_compliance',
    labelAr: 'القانونية والامتثال',
    labelEn: 'Legal & Compliance',
    protectedAr: 'تقليص مخاطر المادة 99 (EU AI Act)',
    protectedEn: 'Mitigates EU AI Act Art. 99 risk',
    euAiActHighRisk: false,
  },
  {
    id: 'hr_recruiting',
    labelAr: 'الموارد البشرية والتوظيف',
    labelEn: 'HR & Recruiting (Annex III)',
    protectedAr: 'توافق مع ملحق III (ديسمبر 2027)',
    protectedEn: 'EU AI Act Annex III readiness',
    euAiActHighRisk: true,
  },
  {
    id: 'devops_security',
    labelAr: 'هندسة البرمجيات والأمن (DevOps)',
    labelEn: 'DevOps & Cybersecurity',
    protectedAr: 'إثبات SOC 2 و ISO 42001',
    protectedEn: 'SOC 2 / ISO 42001 evidence',
    euAiActHighRisk: false,
  },
  {
    id: 'sales_exec',
    labelAr: 'المبيعات والوكالات',
    labelEn: 'Sales & Revenue Ops',
    protectedAr: 'حماية هامش الربح ومنع النزاعات',
    protectedEn: 'Protects gross margin',
    euAiActHighRisk: false,
  },
  {
    id: 'healthcare',
    labelAr: 'القطاع الصحي والبحث العلمي',
    labelEn: 'Healthcare & Clinical AI',
    protectedAr: 'حجب بيانات PHI قبل المغادرة',
    protectedEn: 'PHI egress guardrail ($6.64M avg)',
    euAiActHighRisk: true,
  },
  {
    id: 'real_estate',
    labelAr: 'العقارات والمهن الحرة',
    labelEn: 'Real Estate & Escrow',
    protectedAr: 'حماية التحويلات العقارية الكبرى',
    protectedEn: 'Escrow wire hijack protection',
    euAiActHighRisk: false,
  },
]);

export const PUBLIC_CATALOG_OPTIONS = Object.freeze([
  { id: 'cat_cloud_q4', templateId: 'finance_bec', labelAr: 'تسوية فاتورة سحابة Q4 (مرجع الخادم)', labelEn: 'Cloud Q4 Invoice Settlement (Server Ref)', qtyAllowed: true },
  { id: 'cat_bec_demo', templateId: 'finance_bec', labelAr: 'طلب تغيير حساب بنكي لمورد (سيناريو BEC)', labelEn: 'Vendor Bank Change Request (BEC Scenario)', qtyAllowed: false },
  { id: 'cat_hw_po', templateId: 'procurement', labelAr: 'أمر شراء خادم حوسبة (مرجع الخادم)', labelEn: 'Compute Server PO (Server Ref)', qtyAllowed: true },
  { id: 'cat_msa_legal', templateId: 'legal_compliance', labelAr: 'اعتماد بند تعويض في عقد MSA', labelEn: 'MSA Indemnity Clause Sign-Off', qtyAllowed: false },
  { id: 'cat_hr_offer', templateId: 'hr_recruiting', labelAr: 'عرض وظيفي بعد فرز AI (ملحق III)', labelEn: 'Offer Letter after AI Screening (Annex III)', qtyAllowed: false },
  { id: 'cat_prod_db', templateId: 'devops_security', labelAr: 'ترحيل مخطط قاعدة بيانات الإنتاج', labelEn: 'Production DB Schema Migration', qtyAllowed: false },
  { id: 'cat_sales_disc', templateId: 'sales_exec', labelAr: 'استثناء خصم تجاري لصفقة سنوية', labelEn: 'Annual Deal Discount Override', qtyAllowed: true },
  { id: 'cat_health_phi', templateId: 'healthcare', labelAr: 'تأكيد خطة علاجية (فحص PHI)', labelEn: 'Clinical AI Plan (PHI Check)', qtyAllowed: false },
  { id: 'cat_escrow_re', templateId: 'real_estate', labelAr: 'تحويل إغلاق صفقة عقارية', labelEn: 'Escrow Closing Wire', qtyAllowed: false },
]);

export const KYA_PROTOCOLS = Object.freeze([
  { id: 'visa_tap', name: 'Visa TAP (Trusted Agent Protocol)' },
  { id: 'mastercard_vi', name: 'Mastercard Verifiable Intent' },
  { id: 'stripe_acp', name: 'Stripe / OpenAI ACP' },
  { id: 'google_ap2', name: 'Google AP2 (Agent Payments)' },
]);
