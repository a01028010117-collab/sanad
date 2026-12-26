/**
 * Sanad (سند) — Server-Side Human & KYA Identity Interoperability Adapter
 * Translates any verified Sanad intent into interoperable envelopes for:
 *   - Visa Trusted Agent Protocol (TAP)
 *   - Mastercard Agent Pay & Verifiable Intent
 *   - Stripe / OpenAI Agentic Commerce Protocol (ACP)
 *   - Google Agent Payments Protocol (AP2)
 */

import { sha256Hex } from './crypto.js';

export async function buildKyaEnvelope({ protocol, intent, evaluation, mandate, vaultEntry }) {
  const proofRef = vaultEntry?.entryHash || (await sha256Hex(JSON.stringify(intent)));
  const delegator = mandate?.delegatorEmail || intent.actorEmail || 'unassigned';
  const agentId = mandate?.agentId || intent.actorId || 'direct_human';
  const common = {
    sanadProofHash: proofRef,
    signatureAlgorithm: vaultEntry?.algorithm || 'Ed25519',
    signatureB64: vaultEntry?.signatureB64 || null,
    serverKeyId: vaultEntry?.keyId || null,
    mandateStatus: mandate?.status || 'direct_human',
    gateDecision: evaluation?.decision || 'STEP_UP',
    riskScore: evaluation?.riskScore ?? null,
    issuedAt: vaultEntry?.timestamp || new Date().toISOString(),
  };

  switch (protocol) {
    case 'visa_tap':
      return {
        standard: 'Visa Trusted Agent Protocol (TAP)',
        specVersion: '2026.1',
        tapHeaders: {
          'Signature-Input': `sig1=("@authority" "@path" "created");keyid="${common.serverKeyId}";alg="ed25519"`,
          'X-Sanad-Proof-Hash': common.sanadProofHash,
        },
        agentIdentity: {
          agentId,
          delegatingPrincipal: delegator,
          scopedCapUsd: mandate?.maxAmountUsd ?? 0,
          revoked: mandate?.status === 'killed' || mandate?.status === 'revoked',
        },
        intentReceipt: {
          intentId: intent.id,
          amountUsd: intent.serverAmountUsd,
          beneficiary: intent.beneficiary,
          retentionDays: 120,
          verdict: common.gateDecision,
        },
        proof: common,
      };
    case 'mastercard_vi':
      return {
        standard: 'Mastercard Agent Pay & Verifiable Intent',
        specVersion: '2026.1',
        verifiableIntent: {
          type: 'VerifiableIntentCredential',
          issuer: 'did:web:sanad.trust-gate',
          subject: {
            humanPrincipal: delegator,
            agentDelegate: agentId,
            mandateId: mandate?.id || null,
          },
          constraints: {
            maxAmountUsd: mandate?.maxAmountUsd ?? 0,
            expiresAt: mandate?.expiresAt || null,
            requiresDualControl: Boolean(evaluation?.requireDualApproval),
          },
          actionDigest: common.sanadProofHash,
        },
        proof: common,
      };
    case 'stripe_acp':
      return {
        standard: 'Stripe / OpenAI Agentic Commerce Protocol (ACP)',
        specVersion: '2026.1',
        checkoutAttestation: {
          intent_id: intent.id,
          shared_payment_scope: {
            currency: 'usd',
            server_verified_amount_cents: Math.round(Number(intent.serverAmountUsd || 0) * 100),
            merchant: intent.beneficiary,
          },
          human_in_the_loop: Boolean(evaluation?.requireHumanOversight),
          delegate_id: agentId,
          policy_verdict: common.gateDecision.toLowerCase(),
        },
        proof: common,
      };
    case 'google_ap2':
    default:
      return {
        standard: 'Google AP2 (Agent Payments Protocol)',
        specVersion: '2026.1',
        ap2Mandate: {
          mandateType: intent.serverAmountUsd > 0 ? 'CartMandate' : 'IntentMandate',
          principalIdentity: delegator,
          agentId,
          allowedTools: mandate?.allowedTools || [],
          humanApprovalVerified: Boolean(intent.approvedBy?.length),
          euAiActAnnexIII: Boolean(evaluation?.euAiActHighRisk),
          tamperEvidentHash: common.sanadProofHash,
        },
        proof: common,
      };
  }
}
