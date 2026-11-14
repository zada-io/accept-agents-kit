// Runs the published test vectors through a signed-approval implementation. Shared by the kit's selftest and by
// ZADA's own test suite (test/pap-vectors.test.js), so the kit a shop receives is held to the same answers.
//   api: { papTermsHash, papVerifyApproval, papVerifyReceipt, verifyAgentRequest }   vectors: the parsed vectors.json
//   (v1) or vectors-v2.json (v2: agent_requests, and receipts that name the agent and carry the company's amount)
// → [{ kind, name, expect, got, pass }]
export async function runVectors(api, vectors) {
  const out = [], seen = new Map(), codeOf = async (p) => { try { await p; return 'ok' } catch (e) { return e.code ?? `uncoded: ${e.message}` } }
  for (const f of vectors.fingerprints ?? []) { const got = await api.papTermsHash(f.operation).catch((e) => `error: ${e.message}`); out.push({ kind: 'fingerprint', name: f.name, expect: f.terms_hash, got, pass: got === f.terms_hash }) }
  const keyFor = async (iss, kid) => (iss === vectors.service.issuer ? vectors.service.jwks.keys.find((k) => k.kid === kid) ?? null : null)
  const seenJti = async (jti, exp) => { if (seen.has(jti)) return true; seen.set(jti, exp); return false }
  for (const a of vectors.approvals ?? []) {
    const got = await codeOf(api.papVerifyApproval(a.approval, { operation: a.operation, audience: vectors.company.audience, acceptedServices: vectors.company.accepted_services, keyFor, seenJti, now: vectors.now,
      approvedBy: a.confirm.approved_by, sub: a.confirm.sub, jkt: a.confirm.jkt, ...(a.options ?? {}) }))
    out.push({ kind: 'approval', name: a.name, expect: a.expect, got, pass: got === a.expect })
  }
  // every field the vector names must be in the answer with the same value (nested objects: field by field)
  const holds = (want, have) => Object.entries(want).every(([k, v]) => (v && typeof v === 'object' && !Array.isArray(v) ? have?.[k] && typeof have[k] === 'object' && holds(v, have[k]) : JSON.stringify(have?.[k]) === JSON.stringify(v)))
  const requestSeen = new Map(), requestSeenJti = async (jti, exp) => { if (requestSeen.has(jti)) return true; requestSeen.set(jti, exp); return false }
  for (const r of vectors.agent_requests ?? []) {
    let got, pass
    try {
      const answer = await api.verifyAgentRequest(r.confirm_body, r.operation, { audience: vectors.company.audience, acceptedServices: vectors.company.accepted_services, keyFor, seenJti: requestSeenJti, now: vectors.now, ...r.options })
      got = answer.ok ? 'ok' : answer.error
      pass = got === r.expect && (!answer.ok || !r.result || holds(r.result, answer))
      if (got === r.expect && !pass) got = 'ok, but the answer does not hold the expected fields'
    } catch (e) { got = `threw: ${e.message}`; pass = false }
    out.push({ kind: 'request', name: r.name, expect: r.expect, got, pass })
  }
  for (const r of vectors.receipts ?? []) {
    let claims = null
    const got = await codeOf((async () => { claims = await api.papVerifyReceipt(r.receipt, { keys: vectors.company.jwks.keys, issuer: vectors.company.audience, operation: r.operation, termsHash: r.terms_hash, approvalJti: r.approval.jti, approvalIss: r.approval.iss, ...(r.agent !== undefined ? { agent: r.agent } : {}) }) })())
    const pass = got === r.expect && (got !== 'ok' || !r.claims || holds(r.claims, claims))
    out.push({ kind: 'receipt', name: r.name, expect: r.expect, got: got === r.expect && !pass ? 'ok, but the receipt does not carry the expected claims' : got, pass })
  }
  return out
}

// The step-up approval vectors (vectors-step-up.json, 13 Nov 2026): the company's signed approval request as the
// service checks it, the person's signed answer, and a step-up approval through verifyAgentRequest.
//   api: { papVerifyApprovalRequest, papVerifyStepUpAnswer, verifyAgentRequest, … }
export async function runStepUpVectors(api, vectors) {
  const out = [], codeOf = async (p) => { try { await p; return 'ok' } catch (e) { return e.code ?? `uncoded: ${e.message}` } }
  for (const q of vectors.requests ?? []) {
    const got = await codeOf(api.papVerifyApprovalRequest(q.request, { service: vectors.service.issuer, company: vectors.company, now: vectors.now }))
    out.push({ kind: 'request', name: q.name, expect: q.expect, got, pass: got === q.expect })
  }
  for (const a of vectors.answers ?? []) {
    let res = null
    const got = await codeOf((async () => { res = await api.papVerifyStepUpAnswer(a.answer, { requestId: a.request_id, termsHash: a.terms_hash, now: vectors.now }) })())
    const pass = got === a.expect && (got !== 'ok' || ((!a.decision || res.decision === a.decision) && (!a.jkt || res.jkt === a.jkt)))
    out.push({ kind: 'answer', name: a.name, expect: a.expect, got, pass })
  }
  out.push(...await runVectors(api, { ...vectors, approvals: [], receipts: [], fingerprints: [] }))
  return out
}
