# Shop kit: checking ZADA's signed approvals

For a company that accepts orders or other operations from AI agents and wants proof that the customer approved
them. This kit is the company's side of the **signed-approval extension** to the Personal Agent Protocol
(`SPECIFICATION.md` in this folder). It is published at https://github.com/zada-io/accept-agents-kit under the
Apache License 2.0 (`LICENSE`, `NOTICE`).

ZADA builds these files from its own source; do not edit them here, each release replaces them. Every release lists
the SHA-256 of each file in `SHA256SUMS`: check them with `shasum -a 256 -c SHA256SUMS` (macOS) or
`sha256sum -c SHA256SUMS` (Linux).

## What is in the kit

| File | What it is |
|---|---|
| `zada-signed-approval.js` | One JavaScript module, no dependencies, WebCrypto only. Runs on Node 20+, Deno, Bun and edge workers. |
| `zada-agent-signals.js` | The same module plus the checkers for other evidence (13 Nov 2026): Web Bot Auth signatures, x401 proofs, AP2 and Verifiable Intent mandates. Larger. Use one file or the other, not both. |
| `zada-company-signin.js` | Sign-in for personal agents, your side (19 Nov 2026): `createCompanySignin`. Stands alone; see "Let an agent sign in for a customer" below. |
| `vectors.json` | Test cases with known answers: fingerprints, approvals (one for every reason code) and receipts. Language-neutral. |
| `vectors-step-up.json` | The step-up approval (13 Nov 2026): approval requests, the person's answers, a step-up approval through `verifyAgentRequest`. |
| `vectors-v2.json` | The agent, principal and amount claims (13 Nov 2026), `verifyAgentRequest` cases and receipts that state your amount. |
| `selftest.js` | `node selftest.js` runs every vector through the module on your machine. |
| `check-discovery.js` | `node check-discovery.js your-domain.example` reads what your shop publishes and says what is missing. |
| `run-vectors.js` | The loop `selftest.js` uses; read it if you port the check to another language. |
| `SPECIFICATION.md` | The extension itself. Section 5.4 lists every check; section 7 the errors. |
| `LICENSE`, `NOTICE` | Apache License 2.0. |
| `SHA256SUMS` | The SHA-256 of every other file in this release. |

## The idea in four lines

1. You propose an operation (an order): an id, a revision, a summary, the exact terms, an expiry.
2. The customer's agent brings it to ZADA. ZADA applies the customer's rules or asks a person, then signs an approval
   that names a **fingerprint** of your terms.
3. The agent confirms with you and hands over the approval.
4. You compute the same fingerprint **from your own stored copy** and compare. If anything was changed on the way,
   the fingerprints differ and you refuse.

## The handshake: one call (13 Nov 2026)

`verifyAgentRequest` checks the approval in the request against your own copy of the operation and tells you, in
one answer, which agent sent it (an id for your shop only), for whom, how sure ZADA is of that person, and for how much. It fetches nothing
but ZADA's key set (cache it).

```js
import { verifyAgentRequest } from './zada-signed-approval.js'

const answer = await verifyAgentRequest(body, storedOperation, {
  audience: 'https://auth.your-shop.example', acceptedServices: [ZADA], keyFor,
  sub: session.userId,
  seenJti: async (jti, exp) => usedApprovals.checkAndRemember(jti, exp),
  expectAmount: { amount: 600000, currency: 'SEK' },   // from YOUR terms
  require: ['agent', 'amount'],                        // optional: refuse approvals that do not state these
  minAssurance: { person: 'contact' },                  // optional: refuse a person nobody verified (identity_too_weak);
                                                        // 'contact' = a ZADA ID (phone and e-mail verified), 'document' = a scanned passport
})
if (!answer.ok) return respond(403, { error: 'approval_invalid', reason: answer.error, extension: 'zada.io/signed-approval' })
answer.agent                    // 'za1:…' the same agent at your shop every time, a different id elsewhere
answer.principal.id             // 'zp1:…' the same customer at your shop every time, a different id elsewhere
answer.principal.assurance_level // 'document/software', and identity_source, input_type, approver, organisation
answer.intent.amount            // 600000, with currency and amount_stated_by ('agent' = the assistant stated it)
await orders.keepApproval(storedOperation.operation_id, body.extensions['zada.io/signed-approval'].approval) // your evidence
```

`answer.error` is a reason code from section 7, including `amount_mismatch` (the person was shown another amount
than your terms say), `claim_missing` and `identity_too_weak` (the approval's identity is below your `minAssurance`; a
browser key nobody verified is `self/software`, a ZADA ID `document/software`). A refusal does not use the approval up. Approvals signed before 13 Nov
2026 still pass, with `null` for the new fields, unless you `require` them. What it does not say: who carries a loss
if something goes wrong. There is no rulebook for that yet.

## More than one signal on a request (13 Nov 2026)

If agents also sign their requests (Web Bot Auth), or bring an x401 proof or a payment mandate, import
`zada-agent-signals.js` instead and pass the evidence to the same call. You get one answer and a list of signals.

```js
import { verifyAgentRequest, agentSignalCheckers } from './zada-agent-signals.js'

const checkers = agentSignalCheckers({
  directories: ['https://agent-maker.example'],   // the key directories you accept (Web Bot Auth's Signature-Agent)
  keyFor: async (keyid, { tag }) => myAgentKeys.get(keyid) ?? null, // optional: agent keys you hold yourself (e.g. a card network's)
})
const answer = await verifyAgentRequest(body, storedOperation, {
  ...theOptionsAbove, checkers,
  evidence: { agent_signature: { method: req.method, url: publicUrlOfThisRequest, headers, body: rawBody } },
  require: ['approval', 'agent_signature'],          // this action: the person's yes AND the agent's own signature
  seenNonce: async (nonce, exp) => usedNonces.checkAndRemember(nonce, exp),
})
answer.signals // [{ kind: 'approval', verified: true, issuer: 'https://mcp.zada.io', … }, { kind: 'agent_signature', verified: true, issuer: '<directory>', … }]
```

The agent's signature is checked first. Tags `web-bot-auth`, Visa's `agent-browser-auth` / `agent-payer-auth` and
Mastercard's `Agent-pay-auth` are accepted; Ed25519 or P-256; at most 8 minutes from created to expires; a nonce is
used once. A required signal that is missing gives `signal_missing`; one that fails, `signal_invalid`. One that you did not
require is listed and changes nothing. Specification section 12 has the details.

## When the agent has no approval service: the approval link (13 Nov 2026)

If you require a signed approval and the agent confirms without one, you can send the person to ZADA instead of
refusing. You sign an approval request with the key you already publish for receipts; ZADA shows the person your own
terms on its page; the person approves in any browser; you collect the approval when the agent retries.

```js
import { requestApproval, collectApproval } from './zada-signed-approval.js'

// on a confirm with no approval
if (!stored.stepUp) stored.stepUp = await requestApproval({ service: ZADA, issuer: 'https://auth.your-shop.example', domain: 'your-shop.example',
  kid: 'receipts-1', privateKey, operation: storedOperation, amount: 4900, currency: 'USD', sub: session.userId })
// …and on the retried confirm
const got = await collectApproval(stored.stepUp)   // { status: 'pending' | 'approved' | 'declined' | 'expired', approval? }
if (got.status === 'approved') { /* check got.approval with verifyAgentRequest, as any other approval */ }
else return respond(403, { error: 'extension_required', extension: 'zada.io/signed-approval', approval_status: got.status, approval_url: stored.stepUp.approval_url })
```

For an action that needs a verified person, pass your minimum: `requestApproval({ …, minAssurance: { person:
'contact' } })` refuses with `assurance_not_offered` before sending anything, because a link approval is a browser key
(`self/software`). Then do not offer a link: tell the agent the person must approve in their ZADA app. And check every
approval with the same `minAssurance` in `verifyAgentRequest` (`identity_too_weak`).

**Kit 1.5.0 adds the level `contact`** (self < contact < document < government): a ZADA ID, which proves a verified
phone number and e-mail address. `document` now means a scanned passport. Kits before 1.5.0 do not know `contact` and
refuse such a person whenever a `minAssurance.person` is set, so update before you rely on it.

Give the agent `approval_url` only. Keep `collect_token` to yourself. An approval made this way says `input_type:
software_key` and names no agent: you know a person said yes in a browser, not who they are. Section 11 of the
specification has the details and the abuse limits.

## Let an agent sign in for a customer (19 Nov 2026)

Checking an approval tells you a person agreed to one operation. It does not tell you which of your customers the agent
is acting for. For that the customer signs in, once, on **your own page**, and the agent gets a token that stands for
that customer. `zada-company-signin.js` is that sign-in service in one file: the agent is identified by a document it
publishes (no registration, no shared secret), proves itself with a signed assertion, and the token is bound to a key
only the agent holds. You bring a store, your sign-in page, and the list of agents you accept.

```js
import { createCompanySignin } from './zada-company-signin.js'

const signin = createCompanySignin({
  issuer: 'https://your-company.example', domain: 'your-company.example',
  clients: ['https://mcp.zada.io/oauth/pap-agent.json'],   // the agents you let sign in: ZADA's here
  scopes: ['account'],
  store,   // yours: { get(key), set(key, value, secondsToLive), del(key) } over a table or a key-value store
})
```

| Route on your site | What you do |
|---|---|
| `GET /.well-known/oauth-authorization-server` | answer `signin.metadata()` |
| `GET /.well-known/oauth-protected-resource` | answer `signin.protectedResource()` |
| `GET /oauth/authorize` | `const a = await signin.authorizeRequest(query)`. `a.redirect`: send the browser there. `a.error`: show an error, never redirect. Otherwise show **your** sign-in page; `a.request.client_name` is who asks. |
| `POST /oauth/authorize` | when the customer has signed in and agreed: redirect to `(await signin.approve(query, yourCustomerId)).redirect`. If they decline: `(await signin.deny(query)).redirect`. |
| `POST /oauth/token` | `const r = await signin.token(formBody, headers)`, answer `r.status` and `r.body` |
| `POST /oauth/revoke` | `const r = await signin.revoke(formBody)`, the same |
| your API | `const who = await signin.authenticate({ authorization, dpop, method, url })`. `who.user` is `yourCustomerId`; `null` means not signed in. |

In `poppy.json`, name the access you offer: `"auth": { "issuer": "https://your-company.example", "scopes": { "account": "…" } }`.

What it checks for you: the agent is one you listed and its return address is one it publishes; the code is used once,
within two minutes, with PKCE; the agent's assertion was made for your issuer and never used before; a token bound to
a key is useless without that key, for another request, or after sign-out. The store keeps only hashes of tokens.

What stays yours: who your customer is (your sign-in), what the page says, and what a signed-in agent may read. A
change should still need the customer's approval: keep `required_when: "always"` and check it as below.

The routes can live on another host than your site (a sign-in page on your site, the token endpoint on an API host):
pass `endpoints: { authorize, token, revoke }` with the full addresses. The two `.well-known` documents must still be
served from the issuer and from your domain, and may be static files holding what `metadata()` and
`protectedResource()` return. `url` in `authenticate` must be the address the agent called.

## When the agent is not connected to ZADA yet (19 Nov 2026)

Most people who arrive will not have ZADA. Say so where an agent will read it, and send the person to one page:
**`https://agents.zada.io/start`** (get access, open ZADA Home or ZADA Work, connect the assistant; also as plain text
at `/start.txt`). Three places are enough:

- **Your guide for agents:** "If you do not have the ZADA tools `company_signin` and `company_call`: you can still read
  what we publish at <your public addresses>. For anything about the customer's own account, tell the customer to
  connect you to ZADA first: https://agents.zada.io/start . Never ask for a password or a code."
- **Your `401` answers** on signed-in routes: add a `help` field with the same sentence.
- **An `llms.txt` on your site** and one page for customers that says what their assistant can do with you and links
  to the page above.

What you publish for everyone (a catalogue, opening hours) should work with no sign-in and no ZADA at all.

## Level 1: check an approval

```js
import { papVerifyApproval } from './zada-signed-approval.js'

const ZADA = 'https://mcp.zada.io'
let keys = null // cache ZADA's key set; fetch again once when you meet a kid you do not know
const keyFor = async (iss, kid) => {
  if (iss !== ZADA) return null
  const find = () => keys?.find((k) => k.kid === kid) ?? null
  if (!find()) keys = (await (await fetch(`${ZADA}/.well-known/jwks.json`)).json()).keys
  return find()
}

// inside your confirm handler, when the operation is about to be performed
try {
  const approval = await papVerifyApproval(body.extensions['zada.io/signed-approval'].approval, {
    operation: storedOperation,          // YOUR copy: { operation_id, revision, summary, terms, expires_at, user_approval_required }
    audience: 'https://auth.your-shop.example', // your own auth.issuer
    acceptedServices: [ZADA],
    keyFor,
    approvedBy: body.approved_by,        // from the confirm request
    sub: session.userId,                 // optional: the session's user id
    seenJti: async (jti, exp) => usedApprovals.checkAndRemember(jti, exp), // true if seen before; keep until exp
  })
  await orders.keepApproval(storedOperation.operation_id, body.extensions['zada.io/signed-approval'].approval)
  // approval.approved_by, approval.approver, approval.organisation are now safe to read
} catch (e) {
  return respond(403, { error: 'approval_invalid', reason: e.code, extension: 'zada.io/signed-approval' })
}
```

`e.code` is one of the reason codes in section 7 of the specification. `vectors.json` has a case for each.

### Orders for a company

Two claims matter when the customer is an organisation:

- **`approver: "organisation"`** means the organisation's own organiser or a named approver answered, in person,
  under the organisation's approval rules. By default the check treats this as the customer's own approval. Pass
  `approvers: ['user']` if you need the person whose agent it is, in person. Pass `approvers: ['user',
  'organisation', 'delegate']` to accept someone the person appointed as well.
- **`organisation`** is `{ name, tax_id?, country?, source: "self_declared" }`: the organisation as it describes
  itself in ZADA. It is **not** checked against a registry. Compare it with your own customer record before you
  invoice. It is present only when the agent asked ZADA to include it.

### Amounts

Write money in the terms as whole numbers of the smallest unit with a currency, for example
`{ "amount": 600000, "currency": "SEK" }`. Fractions cannot be fingerprinted reliably and are refused.

## Level 2: sign a receipt

When the operation is final, sign what you did with a key you publish on your own domain:

```js
import { papSignReceipt } from './zada-signed-approval.js'

operation.extensions = { 'zada.io/signed-approval': {
  approval_verified: true,
  approval: { iss: approval.iss, jti: approval.jti },
  receipt: await papSignReceipt({ issuer: 'https://auth.your-shop.example', kid: 'receipts-1', privateKey, operation, approval: answer.claims,
    amount: 600000, currency: 'SEK' }), // what YOU charged; the receipt also names the agent and a fingerprint of your wording
} }
```

`privateKey` is a WebCrypto ES256 (P-256) signing key. Publish its public half as a JWK Set at the `jwks_uri` you
list in your discovery file.

## What you publish

In `https://your-shop.example/.well-known/poppy.json`, next to `operations`:

```json
"zada.io/signed-approval": {
  "version": "1",
  "level": 1,
  "accepted_services": ["https://mcp.zada.io"],
  "required_when": "always"
}
```

Then run `node check-discovery.js your-shop.example`.

## Porting to another language

The check is a JWS (ES256) verification, a SHA-256 over canonical JSON (RFC 8785) of four fields, and the
comparisons in section 5.4. Run your implementation over `vectors.json` and `vectors-v2.json`: check every approval at the time `now`, in
order, and compare your answer with `expect`. The `fingerprints` list gives the canonical text and the hash for
each operation, so you can find a canonicalisation difference before you touch signatures.

## Status

The extension is ZADA's own draft; it is not part of the Personal Agent Protocol and has not been reviewed by its
authors. The protocol is still changing: its next version computes the fingerprint differently, and ZADA will send a
new kit build when that is settled. Your logic stays the same.
