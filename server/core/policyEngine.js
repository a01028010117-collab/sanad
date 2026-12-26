/**
 * Sanad (سند) — Dynamic Policy & Risk-Tiered Pre-Execution Gate Engine
 * Evaluates every human or AI-agent intent BEFORE execution occurs.
 */

import { getTemplateById } from './templates.js';

const PHI_PATTERNS = [
  /\b(ssn|national\s?id|mrn|diagnosis|patient\s?id|medical\s?record)\b/i,
  /(رقم قومي|تشخيص|مريض|سجل طبي|بيانات صحية)/i,
  /\b\d{3}-\d{2}-\d{4}\b/,
];

export function detectSensitivePhi(text = '') {
  if (!text) return false;
  return PHI_PATTERNS.some((re) => re.test(text));
}

/**
 * Evaluates an intent against kill switches, scoped mandates, vendor whitelist,
 * PHI/PII guardrails, and dynamic policies.
 *
 * Returns a deterministic gate verdict:
 * - 'ALLOW'     : safe to execute immediately (still sealed in Vault)
 * - 'STEP_UP'   : held in Pre-Execution Gate; requires human sign-off / FIDO2 / dual approval
 * - 'BLOCKED'   : hard-blocked (kill switch active, mandate revoked/expired, limit exceeded, PHI leak)
 */
export function evaluateIntent(intent, context = {}) {
  const {
    policies = [],
    mandates = [],
    vendorWhitelist = [],
    globalFreeze = false,
    now = new Date(),
  } = context;

  const template = getTemplateById(intent.templateId);
  const amount = Math.max(0, Number(intent.amountUsd || 0));
  const reasons = [];
  let riskScore = template.riskWeight || 15;
  let hardBlock = false;
  let requireDualApproval = false;
  let requireOutOfBandFido = false;
  let requireHumanOversight = Boolean(template.euAiActHighRisk);
  let matchedPolicyIds = [];

  // 1. Global emergency freeze check
  if (globalFreeze) {
    hardBlock = true;
    riskScore = 100;
    reasons.push({
      code: 'GLOBAL_KILL_SWITCH',
      severity: 'critical',
      textAr: 'تم تفعيل مفتاح الإيقاف الفوري الشامل — كافة العمليات الحساسة مجمّدة.',
      textEn: 'Global Emergency Kill Switch is active — all sensitive executions are frozen.',
    });
  }

  // 2. Scoped mandate & KYA identity check (for agents or delegated calls)
  const mandate = intent.mandateId
    ? mandates.find((m) => m.id === intent.mandateId)
    : null;

  if (intent.actorType === 'ai_agent' || intent.actorType === 'coding_agent') {
    if (!mandate) {
      hardBlock = true;
      riskScore = Math.max(riskScore, 92);
      reasons.push({
        code: 'MISSING_KYA_MANDATE',
        severity: 'critical',
        textAr: 'لا يوجد تفويض KYA صالح مرتبط بهذا الوكيل الذكي.',
        textEn: 'No valid KYA Scoped Mandate attached to this AI agent.',
      });
    } else if (mandate.status === 'killed' || mandate.status === 'revoked') {
      hardBlock = true;
      riskScore = 100;
      reasons.push({
        code: 'MANDATE_REVOKED',
        severity: 'critical',
        textAr: `تم إيقاف/سحب تفويض الوكيل (${mandate.agentName}) عبر Kill Switch.`,
        textEn: `Agent mandate (${mandate.agentName}) has been revoked via Kill Switch.`,
      });
    } else if (new Date(mandate.expiresAt).getTime() < now.getTime()) {
      hardBlock = true;
      riskScore = Math.max(riskScore, 90);
      reasons.push({
        code: 'MANDATE_EXPIRED',
        severity: 'critical',
        textAr: `انتهت صلاحية تفويض الوكيل (${mandate.agentName}).`,
        textEn: `Agent mandate (${mandate.agentName}) has expired.`,
      });
    } else if (mandate.maxAmountUsd > 0 && amount + Number(mandate.spentUsd || 0) > mandate.maxAmountUsd) {
      requireDualApproval = true;
      requireOutOfBandFido = true;
      riskScore += 32;
      reasons.push({
        code: 'MANDATE_LIMIT_EXCEEDED',
        severity: 'high',
        textAr: `المبلغ يتجاوز السقف المتبقي للتفويض ($${(mandate.maxAmountUsd - Number(mandate.spentUsd || 0)).toLocaleString()}).`,
        textEn: `Amount exceeds remaining mandate budget ($${(mandate.maxAmountUsd - Number(mandate.spentUsd || 0)).toLocaleString()}).`,
      });
    }
  }

  // 3. PHI / PII egress detection
  const combinedText = `${intent.title || ''} ${intent.notes || ''} ${intent.beneficiary || ''}`;
  const phiHit = Boolean(intent.containsPhi) || detectSensitivePhi(combinedText);
  if (phiHit && intent.templateId === 'healthcare') {
    hardBlock = true;
    riskScore = Math.max(riskScore, 95);
    reasons.push({
      code: 'PHI_EGRESS_BLOCKED',
      severity: 'critical',
      textAr: 'تم رصد بيانات طبية أو شخصية حساسة (PII/PHI) — حُظرت العملية قبل المغادرة.',
      textEn: 'Unmasked PII/PHI detected — blocked before external egress.',
    });
  } else if (phiHit) {
    requireOutOfBandFido = true;
    riskScore += 22;
    reasons.push({
      code: 'PII_DETECTED',
      severity: 'high',
      textAr: 'احتمال وجود بيانات شخصية حساسة في وصف العملية.',
      textEn: 'Potential sensitive PII detected in intent payload.',
    });
  }

  // 4. BEC / Vendor Bank Account anomaly check
  const beneficiaryNorm = String(intent.beneficiary || '').trim().toLowerCase();
  const isWhitelisted =
    !beneficiaryNorm ||
    vendorWhitelist.some((v) => v.trim().toLowerCase() === beneficiaryNorm);

  if (intent.isNewBankAccount) {
    riskScore += 38;
    requireDualApproval = true;
    requireOutOfBandFido = true;
    requireHumanOversight = true;
    reasons.push({
      code: 'NEW_BANK_ACCOUNT',
      severity: 'high',
      textAr: 'تغيير مفاجئ في بيانات الحساب البنكي/IBAN — خطر احتيال BEC أو تزييف عميق.',
      textEn: 'Unverified vendor bank/IBAN change — elevated BEC & deepfake risk.',
    });
  }

  if (!isWhitelisted && amount >= 5000) {
    riskScore += 18;
    requireHumanOversight = true;
    reasons.push({
      code: 'UNLISTED_BENEFICIARY',
      severity: 'medium',
      textAr: 'المستفيد غير مسجّل في القائمة البيضاء المعتمدة.',
      textEn: 'Beneficiary is not in the approved vendor whitelist.',
    });
  }

  // 5. Dynamic Policy Matching
  const activePolicies = policies.filter((p) => p.enabled !== false);
  let matchedLowAuto = false;

  for (const pol of activePolicies) {
    const templateMatches = pol.templateId === '*' || pol.templateId === intent.templateId;
    if (!templateMatches) continue;

    if (pol.id === 'pol_low_auto' && amount > 0 && amount <= pol.maxAmountUsd && !intent.isNewBankAccount && !phiHit) {
      matchedLowAuto = true;
      matchedPolicyIds.push(pol.id);
      continue;
    }

    const amountTriggered = pol.maxAmountUsd === 0 || amount >= pol.maxAmountUsd;
    if (!amountTriggered) continue;

    matchedPolicyIds.push(pol.id);
    if (pol.requireDualApproval) {
      requireDualApproval = true;
      riskScore += 14;
    }
    if (pol.requireOutOfBandFido) {
      requireOutOfBandFido = true;
      riskScore += 12;
    }
    if (pol.requireHumanOversight) {
      requireHumanOversight = true;
      riskScore += 8;
    }
    if (pol.blockNewIban && intent.isNewBankAccount) {
      reasons.push({
        code: 'POLICY_CHALLENGE_IBAN',
        severity: 'high',
        textAr: `السياسة (${pol.nameAr}) تجمد تعديلات الآيبان حتى التحقق خارج القناة.`,
        textEn: `Policy (${pol.nameEn}) holds IBAN changes until out-of-band verification.`,
      });
    }
  }

  if (amount >= 100000) riskScore += 20;
  else if (amount >= 25000) riskScore += 12;
  else if (amount >= 5000) riskScore += 6;

  if (template.euAiActHighRisk && !matchedPolicyIds.includes('pol_hr_eu_ai') && !reasons.some((r) => r.code === 'EU_AI_ACT_OVERSIGHT')) {
    reasons.push({
      code: 'EU_AI_ACT_OVERSIGHT',
      severity: 'medium',
      textAr: 'نظام عالي الخطورة وفق EU AI Act — يلزم توقيع مراجع بشري وحفظ السجل ≥ 6 أشهر.',
      textEn: 'EU AI Act high-risk category — requires human oversight & >=6-month log retention.',
    });
  }

  riskScore = Math.min(100, Math.max(5, Math.round(riskScore)));

  let decision = 'ALLOW';
  if (hardBlock) {
    decision = 'BLOCKED';
  } else if (requireDualApproval || requireOutOfBandFido || (requireHumanOversight && !matchedLowAuto)) {
    decision = 'STEP_UP';
  }

  const requiredApprovals = decision === 'BLOCKED' ? 0 : requireDualApproval ? 2 : requireHumanOversight ? 1 : 0;

  if (reasons.length === 0 && decision === 'ALLOW') {
    reasons.push({
      code: 'POLICY_ALLOW',
      severity: 'info',
      textAr: 'ضمن الحدود المسموح بها — سُجلت النية بتوقيع رقمي في الخزنة.',
      textEn: 'Within scoped limits — intent sealed cryptographically in the Vault.',
    });
  }

  return {
    decision,
    riskScore,
    riskTier: riskScore >= 80 ? 'critical' : riskScore >= 55 ? 'high' : riskScore >= 30 ? 'medium' : 'low',
    requiredApprovals,
    requireDualApproval,
    requireOutOfBandFido,
    requireHumanOversight,
    matchedPolicyIds: [...new Set(matchedPolicyIds)],
    mandateStatus: mandate ? mandate.status : intent.actorType === 'human' ? 'direct_human' : 'missing',
    isWhitelisted,
    euAiActHighRisk: Boolean(template.euAiActHighRisk),
    reasons,
    evaluatedAt: now.toISOString(),
  };
}
