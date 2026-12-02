# Signed approval and receipt

An extension to the [Personal Agent Protocol](https://personalagentprotocol.org) operations extension.

| | |
|---|---|
| Extension name | `zada.io/signed-approval` |
| Version | `1` |
| Builds on | Personal Agent Protocol draft 0.2 (checked against it on 19 Oct 2026), `operations` extension version 1 (0.2 changed it only in its section 5.1: show or check `terms` next to `summary` before asking for approval) |
| Status | Draft. Published by ZADA under a domain it controls, as the protocol allows. It is not part of the protocol and has not been reviewed or endorsed by its authors. |

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14 (RFC 2119, RFC 8174) when in capitals.
"The specification" means the Personal Agent Protocol specification, and "the operations extension" its `operations`
extension. Section numbers such as "operations 5.2" refer to those documents.

## 1. Introduction

The operations extension lets a Company propose an action and a Personal Agent confirm it. The Personal Agent says
how the User approved (`approved_by`), and the Company takes its word. The operations extension is plain about the
limit: a confirmation "doesn't prove that the User saw the terms or approved them" (operations 8). A Company that
needs more is told to send the User to its own website.

This extension adds two things, without sending the User anywhere:

| Level | What it adds | Who signs | What the Company must do |
|---|---|---|---|
| **1. Signed approval** | The confirm request carries an approval signed by an **Approval Service** the User chose. It names the exact terms by a fingerprint. | The Approval Service | Check the signature, and compare the fingerprint with **its own copy** of the revision. Keep the approval. Sign nothing. |
| **2. Countersigned receipt** | The final operation carries a receipt of what the Company did. | The Company | Everything in level 1, and sign the result with a key it publishes. |

A Company can adopt level 1 with a signature check and a hash. Level 2 is level 1 plus one signature.

The point of level 1 is that nobody has to trust the Personal Agent's retelling of the terms. The approval names a
fingerprint of the terms. The Company computes the same fingerprint from the revision it issued. If the User, or the
User's rules, were shown anything else, the two differ and the Company refuses.

The point of level 2 is that the User ends up holding the Company's own signed statement of what was done, bound to
the approval it acted on, instead of a record that exists only in the Company's systems.

## 2. Terms

| Term | Meaning |
|---|---|
| Approval Service | A service the User has chosen to decide, on the User's behalf, whether an operation may be confirmed: by applying a permission the User gave earlier, or by asking a person. It signs approvals. It is identified by an HTTPS URL, its **issuer**. It is not the Personal Agent, and it does not sign in at the Company. |
| Approver | The person who answers when the Approval Service asks. Usually the User. In an organisation it can be someone the User agreed may answer for them. |
| Terms fingerprint | A SHA-256 hash over four fields of one revision of an operation (section 4). |
| Signed approval | A signed token from the Approval Service saying that one revision's terms were approved, and how (section 5). |
| Receipt | A signed token from the Company saying what it did with a confirmed operation (section 6). |

User, Personal Agent, Company, Session, User ID, operation, revision and `approved_by` are used as the specification
and the operations extension define them.

## 3. Advertising support

### 3.1 Company

A Company that supports this extension lists it in `extensions` in its `poppy.json`, next to `operations`:

```json
"extensions": {
  "operations": { "version": "1", "endpoint": "https://api.example.com/poppy/operations" },
  "zada.io/signed-approval": {
    "version": "1",
    "level": 2,
    "accepted_services": ["https://approvals.example.net"],
    "required_when": "user_approval_required",
    "jwks_uri": "https://example.com/.well-known/jwks.json"
  }
}
```

| Field | Req. | Description |
|---|---|---|
| `version` | Yes | `"1"`. |
| `level` | Yes | `1` or `2`. |
| `accepted_services` | Yes | The issuers of the Approval Services whose approvals the Company accepts. How a Company decides which services to accept is outside this extension. |
| `required_when` | Yes | When the Company refuses a confirm that carries no signed approval: `"always"`, `"user_approval_required"` (only for operations whose `user_approval_required` is `true`), or `"never"` (approvals are checked when present and never demanded). |
| `jwks_uri` | Level 2 | An HTTPS URL of a JWK Set (RFC 7517) with the public keys the Company signs receipts with. Its host MUST be `organization.domain`, a subdomain of it, or the host of `auth.issuer`. |

### 3.2 Personal Agent

A Personal Agent that supports the extension lists it in `extensions` in its client metadata document
(specification 4.1), with the issuer of the Approval Service it uses when it has one fixed service:

```json
"extensions": {
  "operations": { "version": "1" },
  "zada.io/signed-approval": { "version": "1", "service": "https://approvals.example.net" }
}
```

`service` is optional: a Personal Agent whose Users each choose their own Approval Service leaves it out.

### 3.3 Approval Service

An Approval Service is identified by its issuer, an HTTPS URL with no query or fragment. It MUST publish the public
keys it signs approvals with as a JWK Set at `{issuer}/.well-known/jwks.json`, each key with a `kid`. It MUST publish
a new key before signing with it and keep an old key published until every approval signed with it has expired.

## 4. The terms fingerprint

The terms fingerprint of a revision is:

```
terms_hash = base64url( SHA-256( JCS( { "operation_id", "revision", "summary", "terms" } ) ) )
```

- The object has exactly these four members, with the values of that revision of the operation. If the operation has
  no `terms`, the member `terms` is `null`.
- JCS is the JSON Canonicalization Scheme (RFC 8785). base64url is without padding.
- No other field takes part: not `state`, `expires_at`, `url`, `confirmation` or `result`.

The operations extension requires that everything that affects the action is in the revision's `summary`, and in
`terms` if present, and that a revision never changes once issued (operations 3, 3.1). The fingerprint therefore names
everything the User agrees to. Both sides can compute it, so it needs no signature of its own.

Companies SHOULD write amounts in `terms` as strings or as whole numbers of minor units, as the operations
extension's own example does. Fractional JSON numbers are valid under RFC 8785 but are a common source of
disagreement between implementations.

## 5. Level 1: the signed approval

### 5.1 Getting an approval

Before confirming, the Personal Agent passes the proposed operation, **exactly as the Company returned it**, to the
User's Approval Service, with the Company's domain. How it reaches the service is between the two of them; this
extension does not define that interface.

The Approval Service:

- MUST identify the Company itself, from the domain: it fetches the Company's `poppy.json`, checks `organization.domain`
  and the issuer's `poppy_domains` as the specification requires of a Personal Agent (specification 3, 3.2), and uses
  `auth.issuer` as the approval's audience. It MUST NOT take the audience from the Personal Agent.
- MUST decide from the operation it was given: either a permission the User gave earlier covers the Company, the
  action and every term of this revision and is still in effect, or it asks an Approver.
- When it asks an Approver, MUST show them the Company's name and the revision's `summary` as the Company wrote it,
  and MUST take the answer through its own interface.
- MUST NOT issue an approval with `approved_by: "standing_permission"` for an operation whose
  `user_approval_required` is `true`.
- MUST NOT issue an approval when the answer is no, when the proposal has expired, or when the permission it relied
  on has been withdrawn.
- MUST issue at most one approval per decision. Asked again for the same revision, it returns the same approval or
  none.

The Approval Service never signs in at the Company and needs no token for it. It reads only what the Company
publishes for everyone.

When the Company issues a new revision, the earlier approval does not cover it (operations 5.1). The Personal Agent
asks again with the new revision.

### 5.2 The approval

A signed approval is a JWS in compact form (RFC 7515), signed with ES256.

Header:

| Field | Value |
|---|---|
| `alg` | `ES256` |
| `typ` | `zada-operation-approval+jwt` (`orindus-approval+jwt` before 16 Oct 2026, still accepted) |
| `kid` | The signing key's `kid` in the Approval Service's key set (3.3) |

Claims:

| Claim | Req. | Meaning |
|---|---|---|
| `iss` | Yes | The Approval Service's issuer. |
| `aud` | Yes | The Company's `auth.issuer`, as a single string. |
| `operation_id`, `revision` | Yes | The revision that was approved. |
| `terms_hash` | Yes | The terms fingerprint of that revision (section 4), computed by the Approval Service from the operation it was given. |
| `approved_by` | Yes | `user`: an Approver answered yes to these terms through the Approval Service's interface. `standing_permission`: a permission given earlier covered them, and nobody was asked. The same two values as the operations extension. |
| `approver` | No | `delegate` when the Approver was not the User but someone the User agreed may answer for them. `organisation` when the Personal Agent acts for an organisation and that organisation's organiser or a named approver answered, in person, under the organisation's approval rules: for such an agent the organisation is the principal, so this is the principal's own approval (added 12 Nov 2026). Left out when the User answered. Only with `approved_by: user`. |
| `organisation` | No | The organisation the Personal Agent acts for, when the Personal Agent asked for it to be named: `{ "name", "tax_id"?, "country"?, "source": "self_declared" }`. Everything in it is what the organisation wrote about itself at the Approval Service; `source` says so, and no other value is defined. The Approval Service MUST NOT put a person's name or contact details here. A Company that invoices on credit compares it with its own customer record (added 12 Nov 2026). The Approval Service names an organisation only after a person approved this operation having been shown exactly these values (never under a standing permission); ZADA fixes them into the request when the Personal Agent asks, so the person's signed answer covers them (12 Nov 2026). |
| `sub` | No | The User ID the Personal Agent uses for this User at this Company (specification 4.2), when the Personal Agent gave it to the Approval Service. The Approval Service MUST NOT invent one, and MUST NOT put any other identifier of the User here. |
| `cnf` | No | `{ "jkt": "…" }`: the RFC 7638 thumbprint of the key the Personal Agent will prove with DPoP on the confirm request, when the Personal Agent gave it. |
| `iat`, `exp` | Yes | When the approval was issued and when it expires, in seconds since 1970. |
| `input_type` | Yes (since 10 Nov 2026) | How the Approver unlocked the answer, as PAP draft 0.4 names it: `biometric` (Face ID / Touch ID), `passcode`, `device_key` (a secure-element key that signed after an unlock the app did not name), `software_key` (a browser key, nothing asked), or `none` (a standing permission: nobody was asked). The value list is ZADA's until 0.4 is tagged. |
| `approved_at` | Yes (since 10 Nov 2026) | When the Approver answered (RFC 3339). For `approved_by: user` it is the time in the Approver's own signed answer; for a standing permission it is the moment the Approval Service decided. |
| `jti` | Yes | A unique id for the approval, with at least 128 bits that cannot be guessed. |
| `agent` | No (since 13 Nov 2026) | Which Personal Agent this is, as an id that is the same each time at this Company and different at every other: `za1:` + `base64url( HMAC-SHA256( K, "zada-pap-agent/1" LF agent_id LF aud ) )`, with the same `K` as `principal` and the Approval Service's real agent id. A Company recognises the same agent again; two Companies cannot tell they saw the same one. The Approval Service MUST NOT send the real agent id here, and leaves the claim out when it has no `K`. Its own record keeps the real id and states which pairwise id it sent (section 8). |
| `agent_attestation` | No (since 13 Nov 2026) | What the Approval Service observed about the client that asked, blinded per Company: 1 to 8 entries `{ "type", "value", "source": "observed", "name"? }`, where `type` and `name` are as observed (e.g. `oauth_client`, `Grok`) and `value` is `zb1:` + `base64url( HMAC-SHA256( K, "zada-pap-attestation/1" LF type LF value LF aud ) )`, because an OAuth client id or a key fingerprint is the same at every Company. `partner` entries name a partner, not a person, and are sent as they are. Entries the agent only declared are not sent. |
| `principal` | No (since 13 Nov 2026) | Who the Personal Agent acts for, as an id that is the same each time at this Company and different at every other: `zp1:` + `base64url( HMAC-SHA256( K, "zada-pap-principal/1" LF binding LF aud ) )`, where `K` is a key only the Approval Service holds (32 bytes or more), `binding` the Approval Service's own id for the person (or, for a business agent, the person acting for the business) and `aud` this approval's `aud`. Not a name, not the Approval Service's account id, and not linkable across Companies without `K`. A Company may use it to recognise a returning customer; it MUST NOT treat it as proof of a legal identity. |
| `approval_request` | No (since 13 Nov 2026) | Only in an approval made through a step-up link (section 11): the `jti` of the Company's own signed approval request that the person answered. |
| `amount`, `currency`, `amount_stated_by` | No (since 13 Nov 2026), all three or none | The amount the Approver was shown when deciding, in whole minor units with a 3-letter currency, and whose figure it is: `agent` (the Personal Agent stated it; the Approval Service did not read it from the terms) or `company` (read from the Company's terms). A Company compares it with its own terms (5.4). |

No claim in an approval says who carries a loss. That needs a rulebook the parties agree to, and none exists yet
(TODO: a `liability` reference once one does; section 10).

Expiry: `exp` MUST NOT be later than the proposal's `expires_at`, and `exp − iat` MUST NOT exceed 900 seconds.
Approval Services SHOULD use 300 seconds or less.

### 5.3 Carrying it in the confirm

The Personal Agent sends the approval in the confirm request (operations 5.2), in an `extensions` object keyed by
this extension's name:

```json
POST https://api.example.com/poppy/operations/exc_5Rt2/confirm

{
  "revision": 1,
  "approved_by": "user",
  "extensions": {
    "zada.io/signed-approval": { "approval": "eyJhbGciOiJFUzI1NiIsInR5cCI6Im9yaW5kdXMtYXBwcm92YWwrand0Iiwia2lkIjoiazEifQ…" }
  }
}
```

`revision` and `approved_by` keep their meaning and MUST agree with the approval. A Company that does not support the
extension ignores the `extensions` member, as the specification requires for fields it does not recognise
(specification 3.3), and the confirm proceeds as the operations extension describes.

### 5.4 What the Company checks

The Company first applies the checks of the operations extension, in its order (operations 5.2). In particular a
confirm for a revision that is not the latest returns `terms_changed`, and a confirm for an operation that is no longer
`proposed` returns the operation as it is, without looking at the approval, so a repeated confirm stays safe.

Then, when the operation is about to be performed:

1. If the request carries no approval: when `required_when` demands one for this operation, the Company MUST refuse
   with `extension_required` and this extension's name in `extension`. Otherwise it continues without one.
2. If it carries one, the Company MUST check all of the following, and MUST refuse with `approval_invalid` if any
   fails (section 7):
   - `typ` is `zada-operation-approval+jwt` (`orindus-approval+jwt` before 16 Oct 2026, still accepted) and `alg` is `ES256`.
   - `iss` is one of its `accepted_services`.
   - The signature verifies with the key `kid` from that service's key set (5.6).
   - `aud` is the Company's own `auth.issuer`.
   - `exp` is in the future, `exp − iat` is at most 900 seconds, and `exp` is not later than the operation's
     `expires_at`.
   - `operation_id` and `revision` are those of the operation being confirmed.
   - `terms_hash` equals the terms fingerprint the Company computes **from its own stored revision**. It MUST NOT
     compute it from anything in the request.
   - `approved_by` equals the `approved_by` in the request body, and is `user` when the operation's
     `user_approval_required` is `true`.
   - If the approval has `sub`: it equals the Session's User ID.
   - If the approval has `cnf` and the request carried a DPoP Proof: `cnf.jkt` is the thumbprint of that proof's key.
   - `jti` has not been accepted before (5.5).
3. It stores the approval with the operation, for as long as it keeps the operation.

A Company MAY additionally refuse an approval whose `approver` is `delegate` for operations where it needs the User
in person. It then returns `user_approval_required`.

An approval whose `approver` is `organisation` is the approval of the party the agent acts for. A Company SHOULD accept
it where it requires the user's own approval, and MAY refuse it, with `user_approval_required`, where it needs the
individual in person. The reference check (`papVerifyApproval`) accepts `user` and `organisation` and refuses
`delegate` unless the Company says otherwise (`approvers`).


Since 13 Nov 2026, also: the new claims of 5.2, where present, MUST be well formed (`malformed` otherwise); an
approval without them is valid. A Company that wants them MAY require them (`claim_missing`), and SHOULD compare a
stated `amount` and `currency` with its own terms (`amount_mismatch`). Both checks run before the `jti` is
remembered, so a refused request does not use the approval up. The kit's `verifyAgentRequest` does all of this in one
call and returns the agent, the principal and the intent (section 5.7).

### 5.5 Replay

Three things together stop an approval from being used twice or elsewhere:

- **The operation binding.** An approval names one `operation_id` and one `revision` at one Company (`aud`). The
  operations extension already makes the Company perform an operation at most once. This is the main protection.
- **`jti`.** The Company MUST remember the `jti` of every approval it accepts until that approval's `exp`, and MUST
  refuse a second approval with the same `jti`. It records the `jti` only when every other check has passed, so a
  failed confirm does not use an approval up.
- **`cnf`**, when present and the request carries a DPoP Proof: a copied approval is useless to another agent.

### 5.6 Finding and trusting the key

The Company fetches `{iss}/.well-known/jwks.json` over HTTPS and uses the key whose `kid` is in the approval's
header. It SHOULD cache the key set according to its HTTP caching headers, and SHOULD fetch it again once when it
meets a `kid` it does not know.

Trust has two steps, and this extension defines only the second:

1. **The Company decides which Approval Services it accepts**, and lists them in `accepted_services`. Nothing here
   says how: a contract, an industry list, a registry. An approval from a service outside the list is refused.
2. **The key belongs to that service** because it is published under the service's issuer URL over HTTPS.

The approval is signed with the Approval Service's key, not with the Approver's own key. Where an Approval Service
also holds a signature the Approver made on their own device over the same terms, that signature stays in the User's
record (section 8).

### 5.7 The merchant handshake (13 Nov 2026)

One offline call that a Company makes on the confirm, with nothing to fetch but the Approval Service's key set:

```
verifyAgentRequest(confirm_body, own_operation, options)
  → { ok: true, agent, agent_attestation,
      principal: { id, sub, approved_by, approver, organisation, identity_source, assurance_level, signature_type, input_type, approved_at, key_thumbprint },
      intent:    { operation_id, revision, terms_hash, operation_hash, summary_hash, amount, currency, amount_stated_by, approval_expires_at },
      approval_jti, approval_iss, claims }
  | { ok: false, error, error_description }
```

`confirm_body` is the request as received: the confirm of 5.3, or PAP 0.4's `operation_approval` (the approval as
a member named after this extension, beside `approver`). `own_operation` is the Company's stored copy. `options`
are those of 5.4 plus `require` (any of `agent`, `principal`, `amount`, `identity`), `expectAmount`
(`{ amount, currency }` from the Company's terms) and, since 13 Nov 2026, `minAssurance` (`{ person?, key? }`: the
lowest identity the action takes, person `self` < `document` < `government`, key `software` < `hardware` <
`hardware_biometric`; below it, or with no `assurance_level`, is `identity_too_weak`). A browser key nobody verified
is `self/software`; a ZADA ID is `document/software` (`docs/identity-claims.md`). Fields an older approval does not carry are `null`. `error` is a
reason code of section 7.

## 6. Level 2: the countersigned receipt

### 6.1 What the Company signs

When an operation reaches a final state (`succeeded`, `failed`, `cancelled`, `expired`) after a confirm that carried
an approval, a level 2 Company signs a receipt: a JWS in compact form, ES256.

Header: `alg` `ES256`, `typ` `zada-operation-receipt+jwt`, `kid` the signing key's `kid` in the key set at the
Company's `jwks_uri` (3.1).

Claims:

| Claim | Meaning |
|---|---|
| `iss` | The Company's `auth.issuer`. |
| `iat` | When the receipt was signed. |
| `operation_id`, `revision` | The revision that was confirmed. |
| `terms_hash` | The terms fingerprint of that revision, computed by the Company. |
| `state` | The final state. |
| `result_hash` | `base64url( SHA-256( JCS( { "state", "result" } ) ) )`, with the operation's final `state` and `result`. |
| `confirmation` | The operation's `confirmation` object: `revision`, `approved_by`, `confirmed_at`. |
| `approval` | `{ "iss", "jti" }` of the signed approval the Company acted on. |
| `amount`, `currency` | Optional, both or neither (since 13 Nov 2026): what the Company itself charged or will charge for this operation, in whole minor units. A verifier sets it beside the amount the Approver was shown; a difference is evidence, not an invalid receipt. |
| `summary_hash` | Optional (since 13 Nov 2026): `base64url( SHA-256( JCS( summary ) ) )` of the wording the Company proposed, so the wording can be matched on its own (it is also inside `terms_hash`). Left out when the Company wrote no summary. |
| `agent` | Optional (since 13 Nov 2026): the `agent` of the approval the Company acted on, copied from it, so the Company's pairwise id. A receiver that knows the approval refuses a receipt naming another agent (`agent_mismatch`). |

The receipt carries a fingerprint of the result, not the result. The result itself travels in the operation, as
before, and can be shown to a third party or withheld.

### 6.2 Where it travels

The Company adds an `extensions` member to the operation it returns from confirm and from every later read of that
operation (operations 5.2, 6):

```json
{
  "operation_id": "exc_5Rt2",
  "revision": 1,
  "state": "succeeded",
  "confirmation": { "revision": 1, "approved_by": "user", "confirmed_at": "…" },
  "result": { "summary": "Exchange placed. $70.00 was charged to the card ending in 4242.", "data": { "exchange_id": "exc_5Rt2" } },
  "extensions": {
    "zada.io/signed-approval": {
      "approval_verified": true,
      "approval": { "iss": "https://approvals.example.net", "jti": "apr_7c1e0b52a9d44f3e" },
      "receipt": "eyJhbGciOiJFUzI1NiIsInR5cCI6Im9yaW5kdXMtb3BlcmF0aW9uLXJlY2VpcHQrand0In0…"
    }
  }
}
```

- `approval_verified` and `approval` are present from the moment the Company has accepted a signed approval, at
  either level.
- `receipt` is present at level 2 once the operation is final. While it is `in_progress` there is none.

The Personal Agent hands the final operation to the Approval Service, which is how the receipt reaches the User's
record.

### 6.3 What the receiver checks

Whoever relies on a receipt (the Approval Service when it files the User's record, or anyone shown the record later)
MUST check that:

- The signature verifies with the key `kid` from the key set at the Company's `jwks_uri`, taken from the Company's
  own `poppy.json`, and that URL is under the Company's domain or its issuer's (3.1).
- `iss` is the Company's `auth.issuer`, the audience of the approval.
- `operation_id`, `revision` and `terms_hash` are those of the approval.
- `state` and `result_hash` match the operation it was given.
- `approval.iss` and `approval.jti` are those of the approval that was issued.

A receipt that fails any check is not evidence of anything and MUST NOT be recorded as the Company's statement. The
outcome is then recorded as reported by the Personal Agent, with the reason the receipt was rejected.

A Company's keys change over time. An Approval Service that wants a receipt to stay checkable SHOULD keep, with the
receipt, the public key it verified it with and where it fetched it.

## 7. Errors

The operations endpoint returns these in addition to the errors of the operations extension:

| Error | Status | Meaning |
|---|---|---|
| `extension_required` | 403 | Defined by the specification. Here: the Company confirms this operation only with a signed approval. `extension` is `zada.io/signed-approval`. |
| `approval_invalid` | 403 | The request carried an approval that failed a check in 5.4. `extension` names this extension, `reason` says which check, and `operation` has the current operation. The operation stays `proposed`. |

`reason` is one of: `malformed`, `service_not_accepted`, `key_not_found`, `bad_signature`, `wrong_audience`,
`expired`, `lifetime_too_long`, `outlives_operation`, `operation_mismatch`, `revision_mismatch`, `terms_mismatch`,
`approved_by_mismatch`, `user_approval_required`, `wrong_user`, `wrong_key`, `replayed`, and since 13 Nov 2026
`claim_missing`, `amount_mismatch`, `identity_too_weak`, `signal_missing` and `signal_invalid` (5.4, 12). For a receipt (6.3)
also `agent_mismatch`. The step-up's codes are in 11.2.

After `approval_invalid` the Personal Agent MUST NOT retry with the same approval. For `revision_mismatch` and
`terms_mismatch` it reads the operation and asks its Approval Service again with the current revision.

## 8. What this proves, and what it does not

**A signed approval proves** that the named Approval Service signed, at the stated time, that one exact revision of
one operation at one Company was approved, and whether a person answered or an earlier permission was applied.
Because the Company compares the fingerprint with its own revision, it also knows the approved terms are its terms,
whatever the Personal Agent displayed or relayed.

**A receipt proves** that the Company's key signed, at the stated time, that it brought that revision to that final
state with that result, acting on that approval.

**Neither proves:**

- **That a person saw or understood the terms.** `approved_by: "user"` is the Approval Service's statement that an
  Approver answered yes to the summary through its interface. The Company cannot see that interface either. The trust
  the operations extension places in the Personal Agent is moved to a party the Company chose to accept; it is not
  removed. With `standing_permission`, nobody looked at this operation at all.
- **That the Approver was the User.** The approval is signed by the Approval Service, not by the person. How a
  service knows its Approvers, and whether it keeps a signature made on the Approver's own device, is the service's
  matter and is visible only in the User's record.
- **That the permission was the right one.** The Company learns that a permission covered the terms, not what the
  permission says. Its limits stay with the User.
- **What kind of action it is, or what it costs, in a way the Approval Service can check.** `terms` has keys the
  Company defines. An Approval Service that applies a rule such as "under $20" relies on the Personal Agent's reading
  of the terms, or on asking a person.
- **That the Company did what the receipt says.** A receipt is the Company's signed statement. It makes the statement
  attributable and fixed; it does not make it true.
- **That the Company's key was its key**, beyond the fact that it was published under the Company's domain when the
  receipt was checked.
- **Who pays when something goes wrong.** An approval and a receipt are evidence. They allocate no liability.
- **Anything about payment.** The protocol lists payments as an open topic; this extension moves no money.
- **Anything after `exp`.** A permission withdrawn between the approval and the confirm is not seen by the Company.
  The short lifetime narrows that window and does not close it.
- **Anything about actions that never become an operation.**

### 8.1 Tying the pairwise agent id back to the agent (13 Nov 2026)

The Company sees only `za1:…`. ZADA's own record of the operation (signed by the Approval Service and logged)
carries the real agent id twice over: in the mandate it was issued for, and in `result.pap_agent = { "agent",
"pairwise" }`, which ZADA writes when the agent reports the outcome. An offline verifier checks that
`pap_agent.pairwise` equals the approval's `agent` (and the receipt's), and that `pap_agent.agent` equals the
mandate's agent. That pair is ZADA's signed statement, not something a verifier can recompute: it needs `K`, which
only ZADA holds. ZADA (or anyone it gives `K` to) can recompute it from the real id and the Company's issuer.

## 9. Security and privacy considerations

- **The fingerprint must come from the Company's own copy.** A Company that hashes the operation in the request, or
  trusts the `terms_hash` without recomputing it, has no protection at all.
- **Audience.** Without the `aud` check, an approval for one Company could be offered to another that happens to use
  the same operation ids.
- **Bearer Session Tokens.** The specification lets MCP use Bearer tokens without DPoP. There `cnf` cannot be checked
  and a stolen approval is limited only by the operation binding, `aud`, `jti` and its lifetime.
- **No new identifier for the User.** The approval carries the User ID the Company already knows, or none. The
  specification makes User IDs different at each Company so Companies cannot match Users; an Approval Service MUST NOT
  weaken that with an identifier of its own.
- **What the Approval Service learns.** It sees the Company, the summary and the terms of every operation it is asked
  about. Users should choose it with that in mind, and it should say how long it keeps them.
- **What the Company learns.** Which Approval Service the User uses, and whether a person or a permission approved.
- **Key compromise.** A stolen Approval Service key can approve anything at every Company that accepts the service.
  Companies remove the service from `accepted_services`; the service rotates its key (3.3).

## 10. Open points

- **Where an extension puts its fields in another extension's messages.** The specification says only that unknown
  fields are ignored. The `extensions` member in the confirm body and in the operation object mirrors `poppy.json`
  and is this draft's choice.
- **A list of accepted Approval Services does not scale.** A shared registry would, and none exists.
- **A proof of approval defined by the protocol itself.** If one appears, this extension should align with it or
  shrink to the receipt.
- **A plain name.** Extensions defined with the protocol have plain names. If this were adopted there it would need
  one.
- **A common shape for money in `terms`.** Without it, an Approval Service cannot check an amount on its own.
- **Who carries a loss.** No claim says it. TODO: once a rulebook exists that Companies, Approval Services and card
  issuers agree to, add a `liability` claim that names it and its version. Until then the approval says what was
  approved, by whom and for how much, and nothing about liability (13 Nov 2026).
- **The pairwise key.** Rotating `K` changes every principal and every pairwise agent id; a Company would see returning customers as new ones.
  It should be rotated only with notice. A person who later links a stronger identity at the Approval Service may get
  a new `binding`, and so a new principal at every Company.
- **The interface between a Personal Agent and an Approval Service** is left undefined on purpose. Interoperable
  Approval Services would need it.

## 11. Step-up: an approval link for an agent with no Approval Service (13 Nov 2026)

Sections 5 to 7 assume the Personal Agent has an Approval Service. Many agents have none. Without this section a
Company that requires a signed approval can only refuse them. With it, the Company sends the person to ZADA instead,
and gets the same signed approval as in section 5.

### 11.1 The flow

1. The agent confirms with no approval. The Company signs an **approval request** (11.2) and posts it to the
   Approval Service: `POST {service}/pap/step-up {"request": "<JWS>"}`. The service answers `201` with `id`,
   `approval_url` (`{service}/approve/{id}`), `collect_url`, `collect_token` and `expires_at`.
2. The Company refuses the confirm with `extension_required`, as in 5.4, and adds `approval_status: "pending"`,
   `approval_url` and `approval_expires_at`. It keeps `collect_url` and `collect_token` with the operation. It never
   gives the token to the agent.
3. The agent gives the link to the person. The page, served by the Approval Service, shows the Company as the service
   found it (name and domain), the Company's own `summary` and `terms`, the price the Company stated and the expiry.
   The person approves or declines with a key the page makes in the browser (11.3).
4. The Approval Service files a signed record of the answer in its public log (11.5) and shows the person the entry.
5. The agent sends the same confirm again. The Company calls `GET {collect_url}` with
   `Authorization: Bearer {collect_token}`. On `{"status": "approved", "approval": "<JWS>"}` it checks the approval
   exactly as in 5.4 and goes on. On `pending` it answers as in step 2 with the same link. On `declined` it refuses with
   `approval_status: "declined"` and makes no new link. On `expired` or `approval_expired` it makes a new request.

The kit has two calls for this: `requestApproval({ service, issuer, domain, kid, privateKey, operation, amount,
currency, sub })` and `collectApproval({ collect_url, collect_token })`.

### 11.2 The approval request

A JWS, ES256, header `typ` `zada-approval-request+jwt` and `kid` of a key in the Company's own `jwks_uri` (3.1; the
receipt key is fine). Claims: `iss` (the Company's `auth.issuer`), `aud` (the Approval Service's issuer), `domain`
(`organization.domain`), `operation` (the Company's stored copy: `operation_id`, `revision`, `state`, `summary`,
`terms`, `expires_at`, `user_approval_required`), `terms_hash` (section 4, of that operation), optional `amount` and
`currency` (what the person is shown as the price, whole minor units, both or neither), optional `sub`, optional
`min_assurance` `{ person?, key? }` (the Company's minimum identity for this action, 13 Nov 2026), `iat`, `exp`
(at most 900 seconds after `iat` and never after the operation's `expires_at`) and `jti` (22 to 128 base64url
characters, unguessable).

The Approval Service MUST find the Company itself from `domain` (its `poppy.json`, `auth.issuer`, this extension's
entry, `jwks_uri` under the Company's domain), MUST refuse a Company whose `accepted_services` does not list it,
MUST verify the signature with that key set, MUST recompute `terms_hash` from `operation`, and MUST refuse a `jti` it
has seen from that Company. Refusal codes: `malformed`, `company_not_found`, `service_not_accepted`,
`key_not_found`, `bad_signature`, `wrong_company`, `wrong_audience`, `expired`, `lifetime_too_long`,
`outlives_operation`, `terms_mismatch`, `replayed`, `company_not_allowed`, `rate_limited`, `assurance_not_offered`.

**The Company's minimum (13 Nov 2026).** An approval made through the link is a key made in a browser:
`assurance_level: "self/software"`. A request whose `min_assurance` that level does not meet (for example `{ person:
"document" }` or `{ key: "hardware" }`) is refused with `assurance_not_offered`, by the kit before it sends anything
and by the Approval Service. The Company then offers no link and says what the action needs. A Company that sends no
`min_assurance` gets the link as before. Separately, `verifyAgentRequest(…, { minAssurance })` refuses any approval
below the minimum with `identity_too_weak` (`vectors-step-up.json` has the cases). The default stays the browser key:
ZADA ID on the approval page is not built yet; when it is, a link will be able to meet `{ person: "document" }`.

### 11.3 The person's answer

A JWS, ES256, header `typ` `zada-step-up-answer+jwt` with the browser key's public `jwk`; claims `request_id` (the
`id` in the link), `terms_hash` (what the page showed), `decision` (`approve` or `decline`) and `iat`. The service
accepts one answer per request, only while the request is open, only if `terms_hash` is the request's and `iat` is
within 5 minutes.

### 11.4 The approval

The approval of 5.2, signed when the Company first collects it, once per answer: `approved_by: user`,
`input_type: software_key`, `identity_source: none`, `assurance_level: self/software`, `approved_at` from the
answer, `amount` / `currency` with `amount_stated_by: company` when the request stated them, `approval_request` =
the request's `jti`, and a pairwise `principal` over the browser key's thumbprint when the service has a pairwise
key. **No `agent` claim**: no agent spoke to the Approval Service. A Company that also wants to know which agent sent
the request uses another signal for that (Web Bot Auth, for example).

### 11.5 The record

The service signs `zada-step-up-record+jwt` over the request's hash, the person's signed answer, the decision and
the operation's identifiers, and logs its digest. The page gives the person the statement and the log entry.

### 11.6 Why this design (choices made on 13 Nov 2026)

- **The Company signs the request with the key it already publishes.** It needs no account at ZADA, and ZADA can
  show the person which domain asked, checked against that domain's own keys. The alternative, an API key per Company,
  would mean onboarding before the first link.
- **The link carries only an id.** The Company cannot put a URL, a return address or any text of its own on the page
  other than its signed terms. The page is always on the Approval Service's own address.
- **The Company collects; the agent only retries.** An agent with no Approval Service needs no new code: it passes a
  link and sends the same confirm again. The collect token is kept only as a hash and never reaches the agent or the
  person, so a forwarded link shows the terms but cannot fetch the approval.
- **The approval is made at collect time**, so its 5-minute life starts when the Company can use it, as in section 5.
- **The person's key is made in the browser and not exportable.** It proves the same browser answered, nothing about
  who the person is. The approval says so (`software_key`, `self/software`). Sign-in with ZADA ID on the page is the
  next step and would raise `identity_source` to `zada_id`; it is not built yet.

### 11.7 Abuse

| Risk | What stops it |
|---|---|
| Replay of a request | `jti` unique per Company; requests last at most 15 minutes and never beyond the proposal |
| Replay of an answer | one answer per request; the answer names the request id and the terms fingerprint; `iat` within 5 minutes |
| Replay of the approval | as in 5.5: bound to one operation, revision and Company; `jti` remembered by the Company |
| A Company asking about terms it did not show the agent | the person approves only what the page shows, which is the Company's signed request; the approval matches those terms and no others; the signed request is in the record, so a Company that asks about something nobody wanted leaves signed evidence against itself |
| Phishing with the link | the page is always on the Approval Service's address; it names the domain whose key signed and says ZADA has not checked who runs it; it asks for nothing but a yes or no and says it never asks for a password, card or code; `noindex`, no referrer; the service can limit which domains may ask (`pap_step_up_domains`) |
| A look-alike domain | the domain is shown in full; it must publish `poppy.json` and keys, and list this service in `accepted_services`. During the sandbox only listed domains may ask |
| Flooding | per Company 30 requests per 10 minutes and 300 per day; 300 for all Companies per 10 minutes (`rate_limited`) |
| A forwarded link | it shows the terms; it cannot collect the approval (collect token) |

### 11.8 What it does not prove

Everything in section 8, and also: who the person is (a browser key is not an identity), and that the person is the
Company's customer. A Company that needs either should require ZADA ID (not built yet) or check the customer in its
own session.

## 12. Signals: one answer for evidence from several standards (13 Nov 2026)

A request to a Company may carry more than ZADA's approval: the agent's own HTTP message signature, an x401 proof, a
payment mandate. Each answers a different question. A Company should not have to wire up each standard by itself to
get one decision. So `verifyAgentRequest` takes the other evidence too and returns **one answer** with a list of
**signals**, one per piece of evidence plus one for the approval:

```js
{ kind, verified, issuer, subject, detail, code? }
```

| `kind` | Checked how (code in this repo) | `issuer` | `subject` |
|---|---|---|---|
| `approval` | this extension, section 5.4 | the Approval Service | the pairwise principal (`zp1:`), else `sub` |
| `agent_signature` | An RFC 9421 HTTP message signature by the agent, the one agent check shared by Web Bot Auth, Visa Trusted Agent Protocol and Mastercard Agent Pay. Tags `web-bot-auth`, `agent-browser-auth`, `agent-payer-auth`, `Agent-pay-auth`; Ed25519 or ecdsa-p256-sha256 (RSA-PSS too); created → expires at most 480 seconds (Visa's cap); always `@authority`; `signature-agent` too when Web Bot Auth names a directory; `@path` and a nonce for the Visa and Mastercard tags; a nonce is spent once. The key comes from the directory the `Signature-Agent` header names, if the Company accepts it, or from the Company's own `keyFor` (no network directory address is built in) (`src/core/httpsig.js`, `src/core/agent-signals.js`) | the directory URL, or "a key this company holds" | the key id |
| `x401` | the delegation evidence in an x401 Result Artifact, against terms the site recomputed from the request it issued; optionally the retry's signature by the approved agent key (`src/core/x401.js`) | the Approval Service | the principal, else `sub` |
| `mandate` | an AP2 mandate (`mandate.payment.1` / `mandate.checkout.1`, `src/core/ucp.js`) or a Mastercard Verifiable Intent chain (`src/core/vi.js`) | the platform / the card network | the mandate's `sub` / the user |
| `user_signature` | EXPERIMENTAL (18 Nov 2026), sent only to a Company whose entry says `user_signature: true`, and only when the Approval Service is set to. The person's own device signature: a key-binding presentation (OpenID4VP's `kb+jwt`) of a credential, carried as `user_authorization: { presentation, transaction_data, nonce }` beside `approval`. Checked against the Company's own operation and its own name; the approval names it in `user_authorization_hash` (`src/core/approval-presentation.js`) | the credential's issuer | the thumbprint of the signing key (the same at every Company) |

**The key in a `user_signature` is yours alone (19 Nov 2026).** The person's app makes one key per Company and the
credential is issued for that key. Another Company receives another key and another credential for the same person.
So: trust the credential's issuer, not the key. Do not treat the key as a permanent id (a new install of the app
makes a new one), and do not expect it to match a key seen anywhere else. It is a software key, and the credential's
`assurance_level` says so; the Approval Service's own approval states how the person's own key is protected.

`src/core/agent-signals.js` makes the checkers from what the Company trusts:
`agentSignalCheckers({ directories, ap2Keys, viRootKeys, viReferenceKeys })`. A directory the Company does not list
is never fetched (`directory_not_trusted`). A directory must be a public https name (no IP literal, no local name).

**What a Company requires, per action.** `require` may name signal kinds beside the claims of 5.7, for example
`require: ['approval', 'agent_signature']`. A required signal that is missing refuses the request with
`signal_missing`; one that does not verify, with `signal_invalid` and the signal's reason. A signal that is not
required is listed, verified or not, and changes nothing. The signed approval stays required unless `require` names a
signal kind and leaves `approval` out. That lets a Company accept an action on, say, the agent's own signature alone.
Callers that name no signal kind behave exactly as before.

**Replays.** The approval's `jti`, an x401 delegation's `jti` and a signature's `nonce` are spent only after every
check passed (`seenJti`, `seenNonce`).

**What signals do not say.** A verified agent signature proves that whoever holds a key published at that directory
signed this request. It does not say the agent is good, or who runs it, unless the Company knows the directory. A
mandate proves what a platform or card network signed, not that this Company's terms were shown. The approval is still
the only signal that says the person agreed to these exact terms.

**Demo.** Larkfield's number port-out requires `['approval', 'agent_signature']`, and its page lists the signals of
each operation (`docs/pap-demo-company.md`, D3).

