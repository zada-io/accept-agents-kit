// GENERATED from ZADA's source (encoding, jose, identity, pap, pap-stepup, x509, sdjwt, taxonomy-data, taxonomy, ucp, vi, httpsig, x401, principal, approval-presentation, agent-signals) by scripts/build-shop-kit.js — do not edit here.
// zada-signed-approval.js plus agentSignalCheckers: one answer from verifyAgentRequest for a request that also carries a
// Web Bot Auth signature, an x401 proof or an AP2 / Verifiable Intent mandate. WebCrypto only, zero dependencies.
// ---- encoding.js
// Encoding primitives shared by Node and the browser verifier. WebCrypto only, zero dependencies.

const enc = new TextEncoder()
const dec = new TextDecoder('utf-8', { fatal: true })

export const utf8 = (s) => enc.encode(s)
export const fromUtf8 = (bytes) => dec.decode(bytes)

export function b64uEncode(bytes) {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

// Strict: rejects any string that is not the canonical encoding of its bytes. Lenient decoders
// ignore the unused trailing bits of the last character, which would let an edited signature or
// digest string still "verify" — the offline verifier must go red on any one-character change.
export function b64uDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('invalid base64url')
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4))
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
  if (b64uEncode(bytes) !== s) throw new Error('non-canonical base64url')
  return bytes
}

export const b64Decode = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
export const b64Encode = (bytes) => { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s) }
// Strict standard base64 (same reason as b64uDecode: no two strings may decode to the same bytes).
export function b64DecodeStrict(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('invalid base64')
  const bytes = b64Decode(s)
  if (b64Encode(bytes) !== s) throw new Error('non-canonical base64')
  return bytes
}

export const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
}
export const sha256Hex = async (input) => hex(await sha256(typeof input === 'string' ? utf8(input) : input))
export const sha256B64u = async (input) => b64uEncode(await sha256(typeof input === 'string' ? utf8(input) : input))

export function concat(...arrays) {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0))
  let o = 0
  for (const a of arrays) { out.set(a, o); o += a.length }
  return out
}

export const bytesEqual = (a, b) => a.length === b.length && a.every((v, i) => v === b[i])

// Deterministic JSON (RFC 8785 subset): sorted keys, no whitespace. Numbers must be safe integers
// so that every implementation serialises them identically — amounts are minor units, not floats.
export function canonicalize(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v)
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('canonical JSON allows safe integers only')
    return String(v)
  }
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(',')}]`
  if (typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(v[k])}`).join(',')}}`
  }
  throw new Error(`cannot canonicalize ${typeof v}`)
}

// ---- jose.js
// ES256 JWS + key identifiers (did:jwk, did:key P-256). WebCrypto only.


const P256 = { name: 'ECDSA', namedCurve: 'P-256' }
const SIG = { name: 'ECDSA', hash: 'SHA-256' }

export async function generateKeyPair() {
  const k = await crypto.subtle.generateKey(P256, true, ['sign', 'verify'])
  const pub = await crypto.subtle.exportKey('jwk', k.publicKey)
  const publicJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }
  return { privateKey: k.privateKey, publicJwk, privateJwk: await crypto.subtle.exportKey('jwk', k.privateKey) }
}

export const importPrivateJwk = (jwk) => crypto.subtle.importKey('jwk', jwk, P256, false, ['sign'])
export const importPublicJwk = (jwk) =>
  crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, P256, true, ['verify'])
export const importSpki = (der) => crypto.subtle.importKey('spki', der, P256, true, ['verify'])

export const didJwk = (publicJwk) =>
  `did:jwk:${b64uEncode(utf8(JSON.stringify({ kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y })))}`

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
function b58Decode(s) {
  let n = 0n
  for (const c of s) {
    const i = B58.indexOf(c)
    if (i < 0) throw new Error('invalid base58')
    n = n * 58n + BigInt(i)
  }
  let h = n.toString(16)
  if (h.length % 2) h = '0' + h
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16))
}
// P-256 point decompression with plain BigInt maths. WebCrypto does not have to accept compressed points
// (Supabase's edge runtime and some browsers don't verify correctly with them), and a did:key IS a compressed
// point — so expand it ourselves and import an ordinary JWK. p ≡ 3 (mod 4), so sqrt(a) = a^((p+1)/4) mod p.
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn
function modPow(base, exp, mod) { let r = 1n; base %= mod; while (exp > 0n) { if (exp & 1n) r = (r * base) % mod; base = (base * base) % mod; exp >>= 1n } return r }
const bytesToBig = (b) => BigInt('0x' + [...b].map((x) => x.toString(16).padStart(2, '0')).join(''))
const bigTo32 = (n) => Uint8Array.from(n.toString(16).padStart(64, '0').match(/../g), (x) => parseInt(x, 16))
export function decompressP256(point33) {
  if (point33.length !== 33 || (point33[0] !== 2 && point33[0] !== 3)) throw new Error('not a compressed P-256 point')
  const x = bytesToBig(point33.subarray(1))
  if (x >= P256_P) throw new Error('invalid P-256 point')
  const rhs = (((x * x) % P256_P * x) % P256_P + P256_P * 3n - 3n * x % P256_P + P256_B) % P256_P
  let y = modPow(rhs, (P256_P + 1n) / 4n, P256_P)
  if ((y * y) % P256_P !== rhs) throw new Error('invalid P-256 point')
  if (Number(y & 1n) !== (point33[0] & 1)) y = P256_P - y
  return { kty: 'EC', crv: 'P-256', x: b64uEncode(bigTo32(x)), y: b64uEncode(bigTo32(y)) }
}

// Resolve a key identifier to a verification key with no network: did:jwk and did:key (P-256).
// Hovi cloud wallets bind credentials to a per-credential did:jwk; Hovi issuers sign with a did:key.
export async function resolveDidKey(did) {
  const id = did.split('#')[0]
  if (id.startsWith('did:jwk:')) return importPublicJwk(JSON.parse(fromUtf8(b64uDecode(id.slice(8)))))
  if (id.startsWith('did:key:z')) {
    const bytes = b58Decode(id.slice(9))
    if (bytes[0] !== 0x80 || bytes[1] !== 0x24 || bytes.length !== 35) throw new Error('did:key is not P-256')
    return importPublicJwk(decompressP256(bytes.subarray(2)))
  }
  throw new Error(`unsupported key identifier: ${id.slice(0, 16)}…`)
}

// `privateKey`: a WebCrypto key, or a NATIVE SIGNER { sign(bytes) → Promise<Uint8Array (r||s, 64 bytes)> } — the iPhone
// app's key lives in the Secure Enclave (20 Oct 2026) and signs in native code; the bytes signed are the same.
export const isNativeSigner = (k) => !!k && typeof k === 'object' && typeof k.sign === 'function' && !(globalThis.CryptoKey && k instanceof globalThis.CryptoKey)
export async function signJws(header, payload, privateKey) {
  const input = `${b64uEncode(utf8(JSON.stringify(header)))}.${b64uEncode(utf8(JSON.stringify(payload)))}`
  const sig = isNativeSigner(privateKey) ? new Uint8Array(await privateKey.sign(utf8(input))) : new Uint8Array(await crypto.subtle.sign(SIG, privateKey, utf8(input)))
  if (sig.length !== 64) throw new Error('the signer returned a signature that is not ES256 (r||s)')
  return `${input}.${b64uEncode(sig)}`
}

const parts3 = (jws) => {
  const parts = jws.split('.')
  if (parts.length !== 3) throw new Error('JWS must have three parts')
  return parts
}

// Header only — safe to read before the signature is checked (it says which key to check with).
export const decodeJwsHeader = (jws) => JSON.parse(fromUtf8(b64uDecode(parts3(jws)[0])))

// UNVERIFIED decode. Use verifyJws unless you are about to verify by other means.
export function decodeJws(jws) {
  const parts = parts3(jws)
  return { header: JSON.parse(fromUtf8(b64uDecode(parts[0]))), payload: JSON.parse(fromUtf8(b64uDecode(parts[1]))) }
}

// Signature first, payload second: a tampered token reports "signature invalid", never a parse error.
export async function verifyJws(jws, publicKey, what = 'signature') {
  const parts = parts3(jws)
  const header = decodeJwsHeader(jws)
  if (header.alg !== 'ES256') throw new Error(`unsupported alg ${header.alg}`)
  let signature
  try { signature = b64uDecode(parts[2]) } catch { throw new Error(`${what} invalid`) }
  if (signature.length !== 64) throw new Error(`${what} invalid`)
  if (!(await crypto.subtle.verify(SIG, publicKey, signature, utf8(`${parts[0]}.${parts[1]}`)))) throw new Error(`${what} invalid`)
  return { header, payload: JSON.parse(fromUtf8(b64uDecode(parts[1]))) }
}

// ECDSA signature, IEEE P1363 (r||s, what WebCrypto produces) → ASN.1 DER (what Rekor's hashedrekord expects).
export function ecdsaRawToDer(raw) {
  const int = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); return b[0] & 0x80 ? [2, b.length + 1, 0, ...b] : [2, b.length, ...b] }
  const body = [...int(raw.subarray(0, raw.length / 2)), ...int(raw.subarray(raw.length / 2))]
  return Uint8Array.from([0x30, body.length, ...body])
}

export async function signBytesDer(bytes, privateKey) {
  return ecdsaRawToDer(new Uint8Array(await crypto.subtle.sign(SIG, privateKey, bytes)))
}
export const spkiOf = async (publicJwk) => new Uint8Array(await crypto.subtle.exportKey('spki', await importPublicJwk(publicJwk)))

// ---- identity.js
// Identity claims on the mandate chain (20 Oct 2026, docs/identity-claims.md). Identity is an INPUT to a permission, not
// the product: the person behind a permission may be known through a government identity (Singpass, BankID, an EUDI
// wallet), a broker (Trinsic), a passport-derived ZADA ID, or not at all. One mandate format for every source, so the
// L1 principal credential (Agent_Principal) carries three claims, and every receipt and signed approval echoes them:
//   identity_source   where the person's identity came from
//   assurance_level   "<person>/<key>": how the person was verified, and how their signing key is protected
//   signature_type    how the approval or authorisation was signed
// Every value is a short ASCII token (the VI verifier checks signatures over re-serialised JSON; keep claims ASCII).
// Values are ADDED over time and never renamed: an old record keeps verifying with the words it was signed with.

// identity_source. `trinsic:<method>` is open-ended: the method name Trinsic reports (e.g. trinsic:nz-realme).
export const IDENTITY_SOURCES = ['none', 'zada_id', 'passport_zada_id', 'singpass', 'bankid', 'eudi']
const TRINSIC_SOURCE = /^trinsic:[a-z0-9][a-z0-9_-]{0,39}$/
export const identitySourceOk = (v) => typeof v === 'string' && (IDENTITY_SOURCES.includes(v) || TRINSIC_SOURCE.test(v))

// assurance_level, first half: how the person was verified.
//   self        nobody checked who they are (a card on file is a payment fact, not an identity)
//   contact     a phone number and an e-mail address were verified; the name is the person's own (a ZADA ID, 30 Nov 2026)
//   document    an identity document was read and checked by software (a scanned passport: the ZADA Passport)
//   government  a government identity scheme vouched for them (Singpass, BankID, EUDI PID)
// The order is the ranking (self < contact < document < government). `contact` was added 30 Nov 2026 (a ZADA ID
// holds only a verified phone and e-mail and a name the person typed; the passport is a separate credential). Before
// that a ZADA ID was labelled `document`; records signed with it keep that word.
export const PERSON_ASSURANCE = ['self', 'contact', 'document', 'government']
// assurance_level, second half: how the key that signs for the person is protected.
//   software            an exportable or copyable key: a browser key (non-extractable in that browser, but on a shared
//                       device it is the browser's), or an iPhone keychain key that has a passphrase backup copy
//   hardware            a key that never leaves a secure element (no copy exists)
//   hardware_biometric  a secure-element key that only unlocks with the device's biometrics or passcode (Secure Enclave
//                       with an access control of biometryCurrentSet / devicePasscode) — defined, not yet issued
export const KEY_PROTECTION = ['software', 'hardware', 'hardware_biometric']
export const assuranceLevel = (person, key) => `${person}/${key}`
// "document/software" → { person: 'document', key: 'software' }; null when either half is unknown.
export function parseAssurance(v) {
  if (typeof v !== 'string') return null
  const [person, key, more] = v.split('/')
  return more === undefined && PERSON_ASSURANCE.includes(person) && KEY_PROTECTION.includes(key) ? { person, key } : null
}

// signature_type: what produced the signature that stands for the person.
//   device_key  the holder's own key in the app (today: every approval and every grant)
//   singpass    Singpass Sign (Singapore)            bankid  BankID signature (Sweden, via a broker)
//   eudi        an EUDI wallet's signature / QES     qes     a qualified electronic signature by any QTSP
//   vlei        a vLEI role credential signed for an organisation
export const SIGNATURE_TYPES = ['device_key', 'singpass', 'bankid', 'eudi', 'qes', 'vlei']

export const IDENTITY_CLAIMS = ['identity_source', 'assurance_level', 'signature_type']

// A sentence saying what is wrong with a set of identity claims, or null when they are fine.
export function identityClaimsProblem(c) {
  if (!c || typeof c !== 'object') return 'identity claims are missing'
  if (!identitySourceOk(c.identity_source)) return `unknown identity_source "${c.identity_source}"`
  if (!parseAssurance(c.assurance_level)) return `unknown assurance_level "${c.assurance_level}"`
  if (!SIGNATURE_TYPES.includes(c.signature_type)) return `unknown signature_type "${c.signature_type}"`
  return null
}

// The three claims out of a larger claim set, or null when the set carries none of them (an L1 or a receipt from
// before 20 Oct 2026). Throws when some are there but wrong, or only some are there: a half-said identity is a bug.
export function pickIdentity(claims) {
  const present = IDENTITY_CLAIMS.filter((k) => claims?.[k] !== undefined)
  if (!present.length) return null
  if (present.length !== IDENTITY_CLAIMS.length) throw new Error(`identity claims are incomplete (${present.join(', ')})`)
  const out = { identity_source: claims.identity_source, assurance_level: claims.assurance_level, signature_type: claims.signature_type }
  const problem = identityClaimsProblem(out)
  if (problem) throw new Error(problem)
  return out
}

// What the ZADA service can say today, from the L1 tier. The key is `software` for both the browser key and the iPhone
// keychain key (the keychain key has a passphrase backup copy, src/core/keybackup.js). The Secure Enclave work will pass
// `keyProtection: 'hardware_biometric'` once the ZADA service can tell such a key apart; until then nothing may claim it.
export function identityForTier(tier, { keyProtection = 'software' } = {}) {
  if (!KEY_PROTECTION.includes(keyProtection)) throw new Error(`unknown key protection "${keyProtection}"`)
  const verified = tier === 'id_verified'
  return { identity_source: verified ? 'zada_id' : 'none', assurance_level: assuranceLevel(verified ? 'contact' : 'self', keyProtection), signature_type: 'device_key' }
}
// A permission with no L1 at all (before 17 Oct 2026, or the L1 feature off): nobody was verified, a software key signed.
export const DEFAULT_IDENTITY = Object.freeze(identityForTier(null))

// ---- pap.js
// Signed approvals and receipts for the Personal Agent Protocol's operations extension (docs/pap-signed-approval.md).
// An EXTENSION to that protocol, published under a domain ZADA controls; not part of it and not endorsed by it.
// Pure functions, WebCrypto only: the approval service (ZADA), a company's server and the offline verifier all run
// the same code. Nothing here signs in anywhere or fetches anything: callers hand in the keys.
//
//   LEVEL 1 · signed approval. The approval service signs "these exact terms of this operation were approved, and how".
//     The company recomputes the terms fingerprint from ITS OWN copy of the revision and compares. It signs nothing.
//   LEVEL 2 · countersigned receipt. The company signs what it did: the operation, the terms fingerprint, the final
//     state, a fingerprint of the result, and which approval it acted on.




export const PAP_EXTENSION = 'zada.io/signed-approval' // was orindus.app/signed-approval until 16 Oct; both are read
export const PAP_EXTENSION_LEGACY = 'orindus.app/signed-approval'
export const PAP_EXTENSION_VERSION = '1'
export const PAP_APPROVAL_TYP = 'zada-operation-approval+jwt' // distinct from 'zada-approval+jwt', the holder's own answer to a hold
export const PAP_RECEIPT_TYP = 'zada-operation-receipt+jwt'
// Approvals and receipts signed before the 16 Oct rename carry the old types; they still verify.
const PAP_APPROVAL_TYPS = [PAP_APPROVAL_TYP, 'orindus-approval+jwt'], PAP_RECEIPT_TYPS = [PAP_RECEIPT_TYP, 'orindus-operation-receipt+jwt']
export const PAP_APPROVAL_SECONDS = 300 // how long an approval lasts once issued
// How the person unlocked the answer (PAP draft 0.4 adds `input_type` and `approved_at` to approvals; 10 Nov 2026).
// 'biometric' Face ID / Touch ID · 'passcode' the device passcode · 'device_key' a secure-element key that signed
// without saying which unlock it used · 'software_key' a browser key, no unlock · 'none' nobody was asked (a
// standing permission). The exact value list is ZADA's until 0.4 is tagged [assumption].
export const PAP_INPUT_TYPES = ['biometric', 'passcode', 'device_key', 'software_key', 'none']
// WHO ANSWERED, when it was not the User themselves (claim `approver`; left out when the User answered):
//   'delegate'      someone the User agreed may answer for them
//   'organisation'  the organisation the agent acts for: its organiser or a named approver answered, in person, on
//                   their own device, under the organisation's approval rules (12 Nov 2026). For a business agent the
//                   organisation IS the principal, so this counts as the principal's own approval.
export const PAP_APPROVERS = ['delegate', 'organisation']
// THE ORGANISATION THE AGENT ACTS FOR (claim `organisation`, optional; 12 Nov 2026): what a company that invoices on
// credit needs to match the order to an account. Everything in it is what the organisation wrote about itself in ZADA
// (`source: 'self_declared'`): NOT checked against any registry. A company compares it with its own customer record.
const PAP_TAX_ID = /^[A-Za-z0-9][A-Za-z0-9 .\/-]{1,30}$/
export function papOrganisationProblem(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return 'organisation must be an object'
  if (!papPlain(o.name, 120)) return 'organisation.name is missing'
  if (o.tax_id !== undefined && !(typeof o.tax_id === 'string' && PAP_TAX_ID.test(o.tax_id))) return 'organisation.tax_id is not a registration or tax number'
  if (o.country !== undefined && !/^[A-Z]{2}$/.test(String(o.country))) return 'organisation.country must be a two-letter country code'
  if (o.source !== 'self_declared') return 'organisation.source must be self_declared'
  for (const k of Object.keys(o)) if (!['name', 'tax_id', 'country', 'source'].includes(k)) return `organisation.${k} is not a field of this extension`
  return null
}
// WHAT THE APPROVER IS TOLD ABOUT IT (12 Nov 2026). Since then the organisation's details are fixed into the request
// itself when the assistant asks (intent.parameters.operation.organisation), so the person's signature over the intent
// covers exactly what goes to the company, and the request is always held for a person (hold reason
// `organisation_shared`): a standing permission never sends them. This is the sentence every approval screen shows for
// such a request; null when the request shares nothing. Screen text, not signed lines: what is signed is the intent.
export function papOrganisationShareLine(parameters) {
  const op = parameters && typeof parameters === 'object' ? parameters.operation : null
  const o = op && typeof op === 'object' ? op.organisation : null
  if (!o || papOrganisationProblem(o)) return null
  const company = papPlain(op.company_name, 120) ? op.company_name : String(op.company ?? 'the company')
  const details = [o.name, o.tax_id ? `tax number ${o.tax_id}` : 'no tax number', o.country].filter(Boolean).join(', ')
  return `Approving also tells ${company} which organisation this is for: ${details} (as written in your company profile).`
}
// WHICH AGENT, FOR WHOM, FOR HOW MUCH (13 Nov 2026). Optional claims; an approval signed before has none of them and
// still verifies, and a company that does not know them ignores them.
//   agent             which agent this is, as an id that is the same every time at THIS company and different at
//                     every other: za1:<base64url HMAC-SHA256> of ZADA's real agent id (papPairwiseAgent). A company
//                     recognises the same agent again; two companies cannot tell they saw the same one. ZADA's own
//                     record keeps the real id and states which pairwise id it sent (papCheckRecord).
//   agent_attestation what ZADA observed about the client that called, BLINDED the same way per company
//                     (papBlindAttestation): type and name as they are, each value replaced by zb1:<HMAC>; entries the
//                     agent only declared are left out (they can carry anything). 1 to 8 entries {type, value, source, name?}.
//   principal         who the agent acts for, as an id that is the same every time at THIS company (the approval's aud)
//                     and different at every other company: zp1:<base64url HMAC-SHA256>. Not a name, not ZADA's internal
//                     account id, and it cannot be linked across companies without ZADA's key. papPrincipal() makes it.
//   amount, currency  the amount the person was shown when they decided, in whole minor units (cents) with a 3-letter
//                     currency; amount_stated_by says whose figure it is: 'agent' (the assistant stated it; ZADA did not
//                     read it from the terms) or 'company' (read from the company's own terms). A company compares it
//                     with its own copy of the terms (verifyAgentRequest's expectAmount).
// NOT HERE: who carries the loss if something goes wrong. There is no rulebook to point to yet.
export const PAP_PRINCIPAL_PREFIX = 'zp1:'
export const PAP_PRINCIPAL_CONTEXT = 'zada-pap-principal/1'
export const PAP_AMOUNT_STATED_BY = ['agent', 'company']
const PAP_ATTESTATION_TYPE = /^[a-z][a-z0-9_]{0,31}$/, PAP_ATTESTATION_SOURCES = ['observed', 'declared']
const PAP_PRINCIPAL_RE = /^zp1:[A-Za-z0-9_-]{43}$/
export function papAgentAttestationProblem(list) {
  if (!Array.isArray(list) || !list.length || list.length > 8) return 'agent_attestation must be a list of 1 to 8 entries'
  for (const e of list) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return 'agent_attestation entry must be an object'
    for (const k of Object.keys(e)) if (!['type', 'value', 'source', 'name'].includes(k)) return `agent_attestation has an unknown field "${k}"`
    if (typeof e.type !== 'string' || !PAP_ATTESTATION_TYPE.test(e.type)) return 'agent_attestation type must be a short lower-case name'
    if (!papPlain(e.value, 512)) return 'agent_attestation value must be 1 to 512 printable characters'
    if (!PAP_ATTESTATION_SOURCES.includes(e.source)) return 'agent_attestation source must be observed or declared'
    if ('name' in e && !papPlain(e.name, 80)) return 'agent_attestation name must be 1 to 80 printable characters'
  }
  return null
}
// The new claims, where present → a sentence saying what is wrong, or null.
export function papAgentClaimsProblem(c) {
  if (c.agent !== undefined && !papPlain(c.agent, 200)) return 'agent must be the agent id, 1 to 200 printable characters'
  if (c.agent_attestation !== undefined && papAgentAttestationProblem(c.agent_attestation)) return papAgentAttestationProblem(c.agent_attestation)
  if (c.principal !== undefined && !(typeof c.principal === 'string' && PAP_PRINCIPAL_RE.test(c.principal))) return 'principal must be zp1: and 43 base64url characters'
  if (c.user_authorization_hash !== undefined && !(typeof c.user_authorization_hash === 'string' && /^[A-Za-z0-9_-]{43}$/.test(c.user_authorization_hash))) return 'user_authorization_hash must be a SHA-256 in base64url' // 18 Nov 2026
  const money = ['amount', 'currency', 'amount_stated_by'].filter((k) => c[k] !== undefined)
  if (c.approval_request !== undefined && !(typeof c.approval_request === 'string' && /^[A-Za-z0-9_-]{22,128}$/.test(c.approval_request))) return 'approval_request must be the id of the company\'s approval request' // step-up (13 Nov 2026)
  if (money.length && money.length !== 3) return 'amount, currency and amount_stated_by come together'
  if (money.length) {
    if (!Number.isSafeInteger(c.amount) || c.amount < 0) return 'amount must be whole minor units (cents), not negative'
    if (!/^[A-Z]{3}$/.test(String(c.currency))) return 'currency must be a 3-letter code'
    if (!PAP_AMOUNT_STATED_BY.includes(c.amount_stated_by)) return 'amount_stated_by must be agent or company'
  }
  return null
}
// THE PAIRWISE PRINCIPAL. HMAC-SHA256 under a key only the approval service holds, over a context string, the
// service's own id for the person or organisation (`binding`) and the company (`audience`, its auth issuer).
// `key`: raw key bytes (at least 32). Deterministic: the same person at the same company always gets the same id.
async function papPairwiseId(key, context, parts, prefix) { // prefix + base64url(HMAC-SHA256(key, context LF part LF … ))
  if (!(key instanceof Uint8Array) || key.length < 32) throw papFail('malformed', 'the pairwise key must be at least 32 bytes')
  if (!parts.every((x) => papPlain(x, 600))) throw papFail('malformed', 'every part of a pairwise id is required')
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return prefix + b64uEncode(new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode([context, ...parts].join('\n')))))
}
export const papPrincipal = ({ key, binding, audience }) => papPairwiseId(key, PAP_PRINCIPAL_CONTEXT, [binding, audience], PAP_PRINCIPAL_PREFIX)
// THE PAIRWISE AGENT ID (13 Nov 2026): the same key, its own context, over ZADA's real agent id and the company.
export const PAP_AGENT_PREFIX = 'za1:'
export const PAP_AGENT_CONTEXT = 'zada-pap-agent/1'
export const papPairwiseAgent = ({ key, agent, audience }) => papPairwiseId(key, PAP_AGENT_CONTEXT, [agent, audience], PAP_AGENT_PREFIX)
// THE ATTESTATION A COMPANY SEES: what ZADA observed, with every value blinded per company (an OAuth client id or a
// key fingerprint is the same at every company, so it would link the person). `partner` entries name a partner, not
// a person, and stay as they are. Declared entries are dropped: the agent wrote them and they can hold anything.
// → the blinded list, or undefined when nothing is left.
export const PAP_ATTESTATION_PREFIX = 'zb1:'
export const PAP_ATTESTATION_CONTEXT = 'zada-pap-attestation/1'
export async function papBlindAttestation({ key, list, audience }) {
  if (papAgentAttestationProblem(list)) return undefined
  const out = []
  for (const e of list) {
    if (e.source !== 'observed') continue
    if (e.type === 'partner') { out.push({ ...e }); continue }
    out.push({ type: e.type, value: await papPairwiseId(key, PAP_ATTESTATION_CONTEXT, [e.type, e.value, audience], PAP_ATTESTATION_PREFIX), source: e.source, ...(e.name !== undefined ? { name: e.name } : {}) })
  }
  return out.length ? out : undefined
}
export const papSummaryHash = (summary) => sha256B64u(canonicalize(summary ?? null)) // the company's wording alone (it is also inside terms_hash)
export const PAP_APPROVAL_MAX_SECONDS = 900 // a company refuses one that claims to last longer
export const PAP_FINAL_STATES = ['succeeded', 'failed', 'cancelled', 'expired']
const PAP_SKEW = 60

// Errors carry a short code a company can return and a test can assert on.
export function papFail(code, message) { const e = new Error(message ?? code); e.code = code; return e }
const papPlain = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v)

// THE TERMS FINGERPRINT. Exactly four members of ONE revision, canonical JSON, SHA-256, base64url. `terms` is null when
// the company sent none. Both sides can compute it, so it needs no signature of its own.
// Canonical JSON here is the subset in encoding.js: numbers must be whole (the protocol's own example writes money as
// strings); an operation whose terms hold a fraction cannot be fingerprinted by this implementation and is refused.
export const papTermsOf = (op) => ({ operation_id: op.operation_id, revision: op.revision, summary: op.summary ?? null, terms: op.terms ?? null }) // summary is optional since Operations 3 (PAP 0.4): null when the company wrote none

// OPERATIONS 3 (PAP 0.4, the 1.0 release candidate): `revision` is an opaque string, `terms` is a required object,
// `summary` is optional, and an operation has no `state`. Earlier versions (integer revision, state "proposed") are still read.
const PAP_ID = /^[A-Za-z0-9._~-]{1,200}$/
export const papIsOps3 = (op) => typeof op?.revision === 'string'
// RFC 3339 → UTC, whole seconds, ending in Z. A zero fraction is dropped; a non-zero one is refused (two expiry times
// must never share a hash).
export function papExpiryUtc(v) {
  const m = /^(\d{4}-\d\d-\d\d)[Tt](\d\d:\d\d:\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$/.exec(typeof v === 'string' ? v : '')
  if (!m || (m[3] && /[1-9]/.test(m[3]))) throw papFail('malformed', 'expires_at must be an RFC 3339 time in whole seconds')
  const ms = Date.parse(`${m[1]}T${m[2]}${m[4].toUpperCase()}`)
  if (!Number.isFinite(ms)) throw papFail('malformed', 'expires_at is not a time')
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
}
// THE OPERATION HASH — A CANDIDATE, NOT AN ADOPTED RULE (11 Nov 2026). The rule proposed in personal-agent-protocol
// issues 71, 74 and 78 so that signed approvals, approval-assurance evidence and payment extensions name the same
// operation: JCS (RFC 8785) of operation_id, revision, terms and expires_at (as papExpiryUtc gives it), SHA-256,
// base64url. `summary` is not hashed: Operations 3 lets a company reword it without a new revision. Checked against
// the thread's vectors-v2.json (test/fixtures/pap-operation-hash-v2.json). It rides beside terms_hash, never instead.
export function papOperationHashInput(op) {
  if (!op?.terms || typeof op.terms !== 'object' || Array.isArray(op.terms)) throw papFail('malformed', 'terms must be an object')
  return canonicalize({ operation_id: op.operation_id, revision: op.revision, terms: op.terms, expires_at: papExpiryUtc(op.expires_at) })
}
export const papOperationHash = async (op) => sha256B64u(papOperationHashInput(op))
export const papTermsHash = (op) => sha256B64u(canonicalize(papTermsOf(op)))
export const papResultHash = (op) => sha256B64u(canonicalize({ state: op.state, result: op.result ?? null }))

// Is this a proposed operation an approval can be asked for? → a sentence saying what is wrong, or null.
export function papOperationProblem(op, nowMs = Date.now()) {
  if (!op || typeof op !== 'object' || Array.isArray(op)) return 'operation must be the object the company returned'
  if (!papPlain(op.operation_id, 200)) return 'operation_id is missing'
  const ops3 = papIsOps3(op)
  if (ops3 ? !PAP_ID.test(op.revision) : (!Number.isSafeInteger(op.revision) || op.revision < 1)) return 'revision must be the id the company returned (a whole number from 1 before Operations 3)'
  if (ops3 && op.summary === undefined) { if (!op.terms || typeof op.terms !== 'object' || Array.isArray(op.terms)) return 'terms must be an object' }
  else if (typeof op.summary !== 'string' || !op.summary.trim() || op.summary.length > 2000) return 'summary is missing, or longer than 2000 characters'
  if (ops3 ? (!op.terms || typeof op.terms !== 'object' || Array.isArray(op.terms)) : (op.terms != null && (typeof op.terms !== 'object' || Array.isArray(op.terms)))) return 'terms must be an object'
  let size
  try { size = canonicalize(papTermsOf(op)).length } catch { return 'terms hold a value that cannot be fingerprinted (numbers must be whole; write money as a string or in minor units)' }
  if (size > 12000) return 'summary and terms together are too large'
  if (ops3) { try { papExpiryUtc(op.expires_at) } catch { return 'expires_at must be an RFC 3339 time in whole seconds' } }
  else if (op.state !== 'proposed') return `the operation is "${op.state}", not proposed`
  if (!(Date.parse(op.expires_at) > nowMs)) return 'the proposal has expired (or has no expires_at)'
  if (op.user_approval_required !== undefined && typeof op.user_approval_required !== 'boolean') return 'user_approval_required must be true or false'
  return null
}

// LEVEL 1, the approval service's side. `approvedBy`: 'user' (a person answered on their own device) or
// 'standing_permission' (a permission given earlier covered these terms) — the base extension's two values.
// `approver: 'delegate'`: the person who answered is someone the user appointed, not the user (omitted otherwise).
// `sub`: the User ID the personal agent uses at this company, if it passed one. `jkt`: the thumbprint of the agent's
// DPoP key, if it passed one. Never lasts beyond the proposal's own expires_at.
// `identity`: { identity_source, assurance_level, signature_type } (docs/identity-claims.md) — who the person behind
// the approval is and how they signed, echoed from the permission's decision; a company may require a level.
// `agent`, `agentAttestation`, `principal`, `amount` / `currency` / `amountStatedBy`: the claims of 13 Nov 2026 (see
// above), each left out when not given.
export async function papSignApproval({ issuer, kid, privateKey, audience, operation, approvedBy, approver, organisation, sub, jkt, jti, identity, inputType, approvedAt, agent, agentAttestation, principal, amount, currency, amountStatedBy, approvalRequest, userAuthorizationHash, now = Math.floor(Date.now() / 1000), seconds = PAP_APPROVAL_SECONDS }) {
  const extra = { ...(agent !== undefined ? { agent } : {}), ...(agentAttestation !== undefined ? { agent_attestation: agentAttestation } : {}), ...(principal !== undefined ? { principal } : {}),
    ...(amount !== undefined || currency !== undefined || amountStatedBy !== undefined ? { amount, currency, amount_stated_by: amountStatedBy } : {}), ...(approvalRequest !== undefined ? { approval_request: approvalRequest } : {}),
    ...(userAuthorizationHash !== undefined ? { user_authorization_hash: userAuthorizationHash } : {}) } // SHA-256 of the person's own signed presentation, when it travels beside this approval
  if (papAgentClaimsProblem(extra)) throw papFail('malformed', papAgentClaimsProblem(extra))
  if (!['user', 'standing_permission'].includes(approvedBy)) throw papFail('malformed', 'approved_by must be user or standing_permission')
  if (inputType !== undefined && !PAP_INPUT_TYPES.includes(inputType)) throw papFail('malformed', 'input_type is not one this extension knows')
  if (approver !== undefined && !PAP_APPROVERS.includes(approver)) throw papFail('malformed', 'approver must be delegate or organisation')
  if (approver !== undefined && approvedBy !== 'user') throw papFail('malformed', 'approver says who answered; under a standing permission nobody did')
  if (organisation !== undefined && papOrganisationProblem(organisation)) throw papFail('malformed', papOrganisationProblem(organisation))
  if (approvedAt !== undefined && !Number.isFinite(Date.parse(approvedAt))) throw papFail('malformed', 'approved_at must be a time')
  const input_type = inputType ?? (approvedBy === 'user' ? 'device_key' : 'none'), approved_at = approvedAt ?? new Date(now * 1000).toISOString()
  if (identity !== undefined && identityClaimsProblem(identity)) throw papFail('malformed', identityClaimsProblem(identity))
  if (operation.user_approval_required === true && approvedBy !== 'user') throw papFail('user_approval_required', 'the company accepts this operation only with the user\'s own approval')
  const exp = Math.min(now + seconds, Math.floor(Date.parse(operation.expires_at) / 1000))
  if (!(exp > now)) throw papFail('expired', 'the proposal has expired')
  return signJws({ alg: 'ES256', typ: PAP_APPROVAL_TYP, kid }, { iss: issuer, aud: audience, ...(sub ? { sub } : {}), operation_id: operation.operation_id, revision: operation.revision,
    terms_hash: await papTermsHash(operation), ...(papIsOps3(operation) ? { operation_hash: await papOperationHash(operation) } : {}), approved_by: approvedBy, ...(approver ? { approver } : {}), ...(organisation ? { organisation } : {}), ...(jkt ? { cnf: { jkt } } : {}),
    ...(identity ? { identity_source: identity.identity_source, assurance_level: identity.assurance_level, signature_type: identity.signature_type } : {}), ...extra, input_type, approved_at, iat: now, exp, jti }, privateKey)
}

// LEVEL 1, the company's side. `operation` is the company's OWN current copy of the operation, never the agent's.
//   audience          what the company calls itself: its auth.issuer
//   acceptedServices  the approval services it has decided to trust, by issuer URL
//   keyFor(iss, kid)  → that service's public JWK (the company fetches and caches the service's key set), or null
//   approvedBy        the approved_by in the confirm body · sub / jkt: the Session's User ID and DPoP key, where known
//   approvers         optional: which answers the company takes as "the user's own approval" where the operation
//                     requires one — any of 'user' (the User themselves), 'organisation', 'delegate'. Left out: 'user'
//                     and 'organisation' (a company MAY refuse a delegate, spec 5.4; it does so by default here).
//   seenJti(jti, exp) → true if this approval was used before; it must remember the jti until exp. Called last, so a
//                       confirm that fails another check does not use the approval up.
// Throws papFail(code); returns the verified claims.
export async function papVerifyApproval(jws, { operation, audience, acceptedServices, keyFor, approvedBy, sub, jkt, seenJti, approvers = ['user', 'organisation'], now = Math.floor(Date.now() / 1000) }) {
  let header, claims
  try { ({ header, payload: claims } = decodeJws(String(jws))) } catch { throw papFail('malformed', 'the approval is not a signed token') }
  if (!PAP_APPROVAL_TYPS.includes(header.typ) || header.alg !== 'ES256') throw papFail('malformed', 'not a signed approval of this extension')
  if (!acceptedServices.includes(claims.iss)) throw papFail('service_not_accepted', 'this company does not accept that approval service')
  const jwk = await keyFor(claims.iss, header.kid)
  if (!jwk) throw papFail('key_not_found', 'the approval service publishes no such key')
  try { await verifyJws(jws, await importPublicJwk(jwk), 'approval signature') } catch { throw papFail('bad_signature', 'the approval\'s signature does not verify') }
  if (claims.aud !== audience) throw papFail('wrong_audience', 'the approval is for another company')
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) || claims.iat > now + PAP_SKEW) throw papFail('malformed', 'the approval has no usable times')
  if (claims.exp <= now) throw papFail('expired', 'the approval has expired')
  if (claims.exp - claims.iat > PAP_APPROVAL_MAX_SECONDS) throw papFail('lifetime_too_long', 'the approval lasts longer than this extension allows')
  if (claims.exp > Math.floor(Date.parse(operation.expires_at) / 1000) + PAP_SKEW) throw papFail('outlives_operation', 'the approval lasts beyond the proposal')
  if (claims.operation_id !== operation.operation_id) throw papFail('operation_mismatch', 'the approval is for another operation')
  if (claims.revision !== operation.revision) throw papFail('revision_mismatch', 'the approval is for another revision of the terms')
  if (claims.terms_hash !== (await papTermsHash(operation))) throw papFail('terms_mismatch', 'the approved terms are not this revision\'s terms')
  if (claims.operation_hash !== undefined && claims.operation_hash !== (await papOperationHash(operation).catch(() => null))) throw papFail('terms_mismatch', 'the approval names another operation hash')
  if (!['user', 'standing_permission'].includes(claims.approved_by)) throw papFail('malformed', 'approved_by is missing')
  if (claims.input_type !== undefined && !PAP_INPUT_TYPES.includes(claims.input_type)) throw papFail('malformed', 'input_type is not one this extension knows')
  if (claims.approved_at !== undefined && !Number.isFinite(Date.parse(claims.approved_at))) throw papFail('malformed', 'approved_at is not a time')
  if (approvedBy !== undefined && claims.approved_by !== approvedBy) throw papFail('approved_by_mismatch', 'the confirm says one kind of approval and the signed approval another')
  if (operation.user_approval_required === true && claims.approved_by !== 'user') throw papFail('user_approval_required', 'this operation needs the user\'s own approval')
  if (claims.approver !== undefined && (!PAP_APPROVERS.includes(claims.approver) || claims.approved_by !== 'user')) throw papFail('malformed', 'approver is not one this extension knows')
  if (operation.user_approval_required === true && !approvers.includes(claims.approver ?? 'user')) throw papFail('user_approval_required', `this operation needs the user's own approval, and ${claims.approver === 'organisation' ? 'their organisation' : 'someone else'} answered`)
  if (claims.organisation !== undefined && papOrganisationProblem(claims.organisation)) throw papFail('malformed', `the approval's organisation is wrong: ${papOrganisationProblem(claims.organisation)}`)
  if (claims.sub !== undefined && sub !== undefined && claims.sub !== sub) throw papFail('wrong_user', 'the approval names another user')
  if (claims.cnf?.jkt !== undefined && jkt !== undefined && claims.cnf.jkt !== jkt) throw papFail('wrong_key', 'the approval is bound to another agent key')
  if (!papPlain(claims.jti, 200)) throw papFail('malformed', 'the approval has no id')
  try { pickIdentity(claims) } catch (e) { throw papFail('malformed', `the approval's identity claims are wrong: ${e.message}`) }
  if (papAgentClaimsProblem(claims)) throw papFail('malformed', `the approval's agent claims are wrong: ${papAgentClaimsProblem(claims)}`) // absent = an approval from before 13 Nov 2026: fine
  if (seenJti && (await seenJti(claims.jti, claims.exp))) throw papFail('replayed', 'this approval was already used')
  return claims
}

// LEVEL 2, the company's side: its signed statement of a FINAL operation. `approval`: the verified claims of the
// approval it acted on (null when it acted without one, e.g. an operation it does not require the extension for).
// Since 13 Nov 2026 the receipt also says, in the company's own words: `amount` / `currency` (what the company itself
// charged or will charge for this operation, whole minor units; pass both or neither), `summary_hash` (papSummaryHash of
// the wording it proposed; left out when it wrote none) and `agent` (the agent named in the approval it acted on,
// copied from that approval). A dispute can then compare the company's figure with the one the person was shown.
export async function papSignReceipt({ issuer, kid, privateKey, operation, approval = null, amount, currency, now = Math.floor(Date.now() / 1000) }) {
  if (!PAP_FINAL_STATES.includes(operation.state)) throw papFail('not_final', 'a receipt is signed only for a final operation')
  if ((amount === undefined) !== (currency === undefined)) throw papFail('malformed', 'amount and currency come together')
  if (amount !== undefined && (!Number.isSafeInteger(amount) || amount < 0 || !/^[A-Z]{3}$/.test(String(currency)))) throw papFail('malformed', 'amount must be whole minor units with a 3-letter currency')
  return signJws({ alg: 'ES256', typ: PAP_RECEIPT_TYP, kid }, { iss: issuer, iat: now, operation_id: operation.operation_id, revision: operation.revision, terms_hash: await papTermsHash(operation),
    ...(typeof operation.summary === 'string' ? { summary_hash: await papSummaryHash(operation.summary) } : {}), ...(amount !== undefined ? { amount, currency } : {}), ...(papPlain(approval?.agent, 200) ? { agent: approval.agent } : {}),
    state: operation.state, result_hash: await papResultHash(operation), confirmation: operation.confirmation ?? null, approval: approval ? { iss: approval.iss, jti: approval.jti } : null }, privateKey)
}

// LEVEL 2, the other side (the approval service when it files the record, and the offline verifier).
//   keys      the company's public JWKs · issuer: the company's auth.issuer
//   operation { operation_id, revision, state, result } as reported · termsHash: the fingerprint that was approved
//   approvalJti / approvalIss: the approval that was issued, when one was
//   agent     optional: the agent the approval named; a receipt that names another agent is refused (agent_mismatch)
// The echoed amount / currency / summary_hash are checked for shape only and returned: they are the company's word.
export async function papVerifyReceipt(jws, { keys, issuer, operation, termsHash, approvalJti, approvalIss, agent }) {
  let header
  try { ({ header } = decodeJws(String(jws))) } catch { throw papFail('malformed', 'the company\'s receipt is not a signed token') }
  if (!PAP_RECEIPT_TYPS.includes(header.typ) || header.alg !== 'ES256') throw papFail('malformed', 'not a receipt of this extension')
  const jwk = (keys ?? []).find((k) => k && (k.kid === header.kid || (keys.length === 1 && k.kid === undefined)))
  if (!jwk) throw papFail('key_not_found', 'the company publishes no such key')
  let claims
  try { ({ payload: claims } = await verifyJws(jws, await importPublicJwk({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }), 'company receipt signature')) } catch { throw papFail('bad_signature', 'the company\'s receipt signature does not verify') }
  if (claims.iss !== issuer) throw papFail('wrong_issuer', 'the receipt is signed in another company\'s name')
  if (!Number.isSafeInteger(claims.iat)) throw papFail('malformed', 'the receipt has no time')
  if (claims.operation_id !== operation.operation_id || claims.revision !== operation.revision) throw papFail('operation_mismatch', 'the receipt is about another operation or revision')
  if (claims.terms_hash !== termsHash) throw papFail('terms_mismatch', 'the company performed terms other than the approved ones')
  if (!PAP_FINAL_STATES.includes(claims.state) || claims.state !== operation.state) throw papFail('result_mismatch', 'the receipt states another outcome than the one reported')
  if (claims.result_hash !== (await papResultHash(operation))) throw papFail('result_mismatch', 'the receipt covers another result than the one reported')
  if (approvalJti !== undefined && (claims.approval?.jti !== approvalJti || (approvalIss !== undefined && claims.approval?.iss !== approvalIss))) throw papFail('approval_mismatch', 'the receipt names another approval')
  if ((claims.amount === undefined) !== (claims.currency === undefined) || (claims.amount !== undefined && (!Number.isSafeInteger(claims.amount) || claims.amount < 0 || !/^[A-Z]{3}$/.test(String(claims.currency))))) throw papFail('malformed', 'the receipt\'s amount is not whole minor units with a currency')
  if (claims.summary_hash !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(String(claims.summary_hash))) throw papFail('malformed', 'the receipt\'s summary_hash is not a fingerprint')
  if (claims.agent !== undefined && !papPlain(claims.agent, 200)) throw papFail('malformed', 'the receipt\'s agent is not an agent id')
  if (claims.agent !== undefined && agent !== undefined && claims.agent !== agent) throw papFail('agent_mismatch', 'the receipt names another agent than the approval')
  return claims
}

// THE RECORD, re-checked offline (called by verifyEvidencePack when the action is a protocol operation).
// `intent`: the pack's intent · `receipt`: the ZADA service's verified receipt claims · `trust.notary.keys`: pinned keys.
// The company's key is NOT pinned anywhere: it is the key the company published when the ZADA service fetched it, kept in
// the ZADA service's signed receipt. So "signed by the company" rests on the company's signature AND the ZADA service's word about
// whose key that was. Returns { detail, operation } or throws.
// `agent` (optional): the record's own agent id, from its mandate. Since 13 Nov 2026 the approval names the agent to
// the company only by its pairwise id; the record states the pair ({ agent, pairwise } in result.pap_agent, inside the
// ZADA service's signature), and both halves must match: the pairwise id is the approval's, the real id is the mandate's.
export async function papCheckRecord({ intent, receipt, trust, agent }) {
  const p = intent.parameters ?? {}, op = p.operation ?? {}
  if (op.extension !== PAP_EXTENSION && op.extension !== PAP_EXTENSION_LEGACY) throw new Error('the operation names another extension')
  const approved = { operation_id: op.operation_id, revision: op.revision, summary: op.no_summary ? null : p.description, terms: op.terms ?? null } // no_summary: the company wrote none (Operations 3) and the description is ZADA's own reading of the terms
  let hash
  try { hash = await papTermsHash(approved) } catch { throw new Error('the recorded terms cannot be fingerprinted') }
  if (hash !== op.terms_hash) throw new Error('the terms fingerprint does not match the summary and terms in this record')
  const byPerson = typeof receipt.approval === 'string'
  if (receipt.reason === 'user_approval_required' && op.user_approval_required !== true) throw new Error('held as "the company requires the user\'s approval", but the operation did not say so')
  if (op.user_approval_required === true && ['done', 'failed'].includes(receipt.outcome) && !byPerson && receipt.result?.approval) throw new Error('an approval was issued without a person\'s answer although the company required one')
  if (receipt.reason === 'organisation_shared' && !op.organisation) throw new Error('held as "the organisation is named to the company", but the request names no organisation')
  const out = { company: op.company, operation_id: op.operation_id, revision: op.revision, terms_hash: hash, approved_by: null, company_signed: false }
  const said = [`terms fingerprint matches (${op.company}, operation ${op.operation_id}, revision ${op.revision})`]
  const result = receipt.result ?? null
  let approval = null
  if (typeof result?.approval === 'string') {
    const header = (() => { try { return decodeJws(result.approval).header } catch { throw new Error('the signed approval is not a token') } })()
    const pinned = (trust.notary?.keys ?? []).find((k) => k.kid === header.kid)
    if (!pinned || !PAP_APPROVAL_TYPS.includes(header.typ)) throw new Error('the signed approval is not signed by a pinned ZADA key')
    try { ({ payload: approval } = await verifyJws(result.approval, await importPublicJwk(pinned.jwk), 'approval signature')) } catch { throw new Error('the signed approval\'s signature does not verify') }
    if (approval.operation_id !== op.operation_id || approval.revision !== op.revision || approval.terms_hash !== hash || approval.aud !== op.audience) throw new Error('the signed approval is for other terms, another operation or another company')
    if (approval.approved_by !== (byPerson ? 'user' : 'standing_permission')) throw new Error('the signed approval says another kind of approval than the receipt shows')
    if (approval.approver !== undefined && !PAP_APPROVERS.includes(approval.approver)) throw new Error('the signed approval names an approver this extension does not know')
    if (approval.organisation !== undefined && papOrganisationProblem(approval.organisation)) throw new Error('the signed approval names an organisation in a form this extension does not know')
    // Since 12 Nov 2026 the request carries the organisation's details as the approver saw them (op.organisation): the
    // approval must name exactly those, and only after a person's answer. Approvals made before then name one the
    // request does not carry; they keep verifying, and the summary says the details were not part of the request.
    if (op.organisation !== undefined && (canonicalize(approval.organisation ?? null) !== canonicalize(op.organisation) || !byPerson)) throw new Error('the signed approval names the organisation otherwise than the request the person approved')
    if (papAgentClaimsProblem(approval)) throw new Error(`the signed approval's agent claims are wrong: ${papAgentClaimsProblem(approval)}`)
    // Since 13 Nov 2026 the approval states the amount the person was shown: it must be the record's own amount.
    if (approval.amount !== undefined && (approval.amount !== p.amount || approval.currency !== p.currency || approval.amount_stated_by !== (p.amount_stated_by ?? 'agent'))) throw new Error('the signed approval states another amount than the request the person approved')
    out.approved_by = approval.approved_by; if (approval.approver) out.approver = approval.approver; if (approval.organisation) out.organisation = approval.organisation
    if (approval.agent !== undefined) {
      const pair = result.pap_agent
      if (!pair || typeof pair !== 'object' || pair.pairwise !== approval.agent || !papPlain(pair.agent, 200)) throw new Error('the signed approval names an agent id that this record does not tie to its agent')
      if (agent !== undefined && pair.agent !== agent) throw new Error('the record ties the approval\'s agent id to another agent than its mandate names')
      out.agent = pair.agent; out.agent_at_company = approval.agent
    }
    if (approval.principal) out.principal = approval.principal
    if (approval.amount !== undefined) { out.amount = approval.amount; out.currency = approval.currency }
    said.push(approval.approved_by !== 'user' ? 'approval signed by ZADA under a standing permission' : approval.approver === 'organisation' ? 'approval signed by ZADA after the organisation\'s approver answered (their own signature is in this receipt)' : approval.approver === 'delegate' ? 'approval signed by ZADA after someone the person appointed answered (their own signature is in this receipt)' : 'approval signed by ZADA after a person answered (their own signature is in this receipt)')
    if (approval.organisation) said.push(`for ${approval.organisation.name}${approval.organisation.tax_id ? ` (${approval.organisation.tax_id})` : ''}, as the organisation describes itself`)
    if (op.organisation === undefined && approval.organisation !== undefined) said.push('the organisation named in the approval was not part of the request the person saw (made before 12 Nov 2026)')
    if (approval.agent !== undefined) said.push(`names the agent to ${op.company} as ${approval.agent}, which this record ties to ${result.pap_agent.agent}${approval.principal ? '; and a principal id for this company' : ''}`)
    if (approval.amount !== undefined) said.push(`states the amount shown, ${approval.currency} ${approval.amount} (minor units, stated by the ${approval.amount_stated_by})`)
  } else if (result) said.push('no signed approval was issued')
  if (typeof result?.company_receipt === 'string') {
    const reported = { operation_id: op.operation_id, revision: op.revision, state: result.operation?.state, result: result.operation?.result ?? null }
    let rc
    try { rc = await papVerifyReceipt(result.company_receipt, { keys: [result.company_key?.jwk].filter(Boolean), issuer: op.audience, operation: reported, termsHash: hash, ...(approval ? { approvalJti: approval.jti, approvalIss: approval.iss, agent: approval.agent } : {}) }) }
    catch (e) { throw new Error(`the company's receipt does not hold: ${e.message}`) }
    out.company_signed = true; out.state = reported.state
    said.push(`${op.company} signed the result (${reported.state}) with the key it published at ${result.company_key?.jwks_uri ?? '?'} — whose key that was is ZADA's statement`)
    if (rc.amount !== undefined) { // the company's own figure (since 13 Nov 2026), set beside what the person was shown
      out.company_amount = rc.amount; out.company_currency = rc.currency
      const shown = approval?.amount !== undefined ? { amount: approval.amount, currency: approval.currency } : p.amount !== undefined ? { amount: p.amount, currency: p.currency } : null
      said.push(`${op.company} states ${rc.currency} ${rc.amount} (minor units)${shown ? (shown.amount === rc.amount && shown.currency === rc.currency ? ', the amount shown' : `, NOT the amount shown (${shown.currency} ${shown.amount})`) : ''}`)
    }
  } else if (result) said.push(`no receipt signed by ${op.company}: the result is as the agent reported it`)
  return { detail: said.join('; '), operation: out }
}

// A COMPANY'S OWN DISCOVERY ENTRY, checked the way an approval service reads it (spec 3.1). `doc`: its poppy.json ·
// `servedHost`: the host that served it · `issuer`: its auth.issuer (or https://{domain} when it has none) · `service`:
// the approval service it means to accept. → a list of plain sentences, empty when the entry is usable.
export function papCompanyEntryProblems(doc, { servedHost, issuer, service } = {}) {
  const out = [], org = doc?.organization
  if (!org || String(org.domain ?? '').toLowerCase() !== String(servedHost ?? '').toLowerCase()) out.push('organization.domain must be the host that serves poppy.json')
  const listed = doc?.extensions?.[PAP_EXTENSION], e = (Array.isArray(listed) ? listed : [listed]).find((x) => x && typeof x === 'object' && String(x.version) === PAP_EXTENSION_VERSION)
  if (!e) { out.push(`extensions["${PAP_EXTENSION}"] with version "${PAP_EXTENSION_VERSION}" is missing`); return out }
  if (![1, 2].includes(e.level)) out.push('level must be 1 or 2')
  if (!Array.isArray(e.accepted_services) || !e.accepted_services.every((x) => typeof x === 'string' && /^https:\/\/[^?#]+$/.test(x))) out.push('accepted_services must be a list of https issuer addresses')
  else if (service && !e.accepted_services.includes(service)) out.push(`accepted_services does not list ${service}`)
  if (!['always', 'user_approval_required', 'never'].includes(e.required_when)) out.push('required_when must be always, user_approval_required or never')
  if (e.user_signature !== undefined && typeof e.user_signature !== 'boolean') out.push('user_signature must be true or false') // 18 Nov 2026: true = this company asks for the person\'s own device signature beside the approval
  if (e.level === 2) {
    let u = null; try { u = new URL(e.jwks_uri) } catch { /* reported below */ }
    const d = String(org?.domain ?? '').toLowerCase().replace(/^www\./, ''), ih = (() => { try { return new URL(issuer).hostname } catch { return null } })()
    if (!u || u.protocol !== 'https:') out.push('level 2 needs jwks_uri, an https address of the key set receipts are signed with')
    else if (!(u.hostname === d || u.hostname.endsWith(`.${d}`) || u.hostname === ih)) out.push('jwks_uri must be under organization.domain or the issuer\'s host')
  }
  return out
}

// THE MERCHANT HANDSHAKE (13 Nov 2026). One call, offline, for a company that receives an agent's confirm: is there a
// valid approval for THIS operation, which agent sent it, for whom, how sure is that, and for how much.
//   confirmBody   the request as received: the operations-extension confirm
//                 { revision, approved_by, extensions: { "zada.io/signed-approval": { approval } } }, or PAP 0.4's
//                 operation_approval { operation_id, revision, approver, "zada.io/signed-approval": { approval } }
//   ownOperation  the company's OWN stored copy of the operation, never the agent's
//   opts          what papVerifyApproval takes (audience, acceptedServices, keyFor, seenJti, sub, jkt, approvers, now), plus
//                 require       claims that must be present: any of 'agent', 'principal', 'amount', 'identity' (claim_missing)
//                 expectAmount  { amount, currency } from the company's own terms, in minor units (amount_mismatch when
//                               the approval states another; an approval that states none passes unless 'amount' is required)
//                 minAssurance  { person?, key? }: the lowest identity this action takes (13 Nov 2026). person is one of
//                               self < contact < document < government, key one of software < hardware < hardware_biometric
//                               (docs/identity-claims.md). An approval below it, or with no assurance_level, is refused
//                               with identity_too_weak: e.g. { person: 'document' } refuses a browser key nobody verified.
// The approval is used up (seenJti) only after every check here has passed.
// → { ok: true, agent, agent_attestation, principal: {…}, intent: {…}, approval_jti, approval_iss, claims }
//   or { ok: false, error: <reason code>, error_description }
// Signals (13 Nov 2026, the aggregator): evidence about the same request from other standards, checked by
// `checkers` (src/core/agent-signals.js makes the default ones: Web Bot Auth / HTTP message signatures against the
// agent's key directory, an x401 proof, an AP2 or Verifiable Intent mandate). The answer lists one signal per piece
// of evidence and one for the approval: { kind, verified, issuer, subject, detail }.
//   evidence   { agent_signature?: <the request as received: { method, url, headers, body? }>, x401?: {...}, mandate?: {...} }
//   checkers   { [kind]: async (evidence, ctx) → signal } — evidence of a kind with no checker is listed unverified
//   require    may also name signal kinds: 'approval', 'agent_signature', 'x401', 'mandate'. A required one that is
//              missing or does not verify refuses the request (signal_missing / signal_invalid). The signed approval is
//              required unless `require` names a signal kind and leaves 'approval' out (an action that a company lets
//              through on, say, the agent's own signature alone). Old callers (no signal kinds) are unchanged.
//   seenNonce  (nonce, expires) → true if a signature nonce was used before; called only once everything passed
// A company's minimum identity for an action, { person?, key? } (13 Nov 2026): null if usable, else what is wrong.
export function papMinAssuranceProblem(min) {
  if (!min || typeof min !== 'object' || Array.isArray(min) || Object.keys(min).some((k) => !['person', 'key'].includes(k))) return 'minAssurance must be { person?, key? }'
  if (min.person !== undefined && !PERSON_ASSURANCE.includes(min.person)) return `person must be one of ${PERSON_ASSURANCE.join(', ')}`
  if (min.key !== undefined && !KEY_PROTECTION.includes(min.key)) return `key must be one of ${KEY_PROTECTION.join(', ')}`
  return null
}
// Does an assurance_level ('person/key', e.g. 'document/software') meet the minimum? No level never meets a minimum.
export function papAssuranceMeets(level, min) {
  if (!min || (min.person === undefined && min.key === undefined)) return true
  const got = parseAssurance(level)
  if (!got) return false
  return !(min.person && PERSON_ASSURANCE.indexOf(got.person) < PERSON_ASSURANCE.indexOf(min.person)) && !(min.key && KEY_PROTECTION.indexOf(got.key) < KEY_PROTECTION.indexOf(min.key))
}
// What an approval through the approval LINK says (section 11): a key made in a browser, nobody verified the person.
export const PAP_STEPUP_ASSURANCE = 'self/software'
// user_signature (18 Nov 2026): the person's own device signature, a key-binding presentation carried beside the
// approval as `user_authorization` (docs/device-signed-approval.md). Checked by agent-signals.js like the others.
export const PAP_SIGNAL_KINDS = ['approval', 'agent_signature', 'x401', 'mandate', 'user_signature']
export const PAP_REQUIRABLE = ['agent', 'principal', 'amount', 'identity', ...PAP_SIGNAL_KINDS]
const PAP_EVIDENCE_KINDS = PAP_SIGNAL_KINDS.filter((k) => k !== 'approval')
const papSignalOut = (s) => ({ kind: s.kind, verified: s.verified === true, issuer: s.issuer ?? null, subject: s.subject ?? null, detail: String(s.detail ?? '').slice(0, 300), ...(s.code ? { code: s.code } : {}) })
export async function verifyAgentRequest(confirmBody, ownOperation, opts = {}) {
  const signals = []
  const refuse = (error, error_description) => ({ ok: false, error, error_description, signals: signals.map(papSignalOut) })
  const { require = [], expectAmount, minAssurance, seenJti, seenNonce, evidence: given = {}, checkers = {}, ...check } = opts
  let evidence = given
  if (!Array.isArray(require) || require.some((r) => !PAP_REQUIRABLE.includes(r))) return refuse('invalid_request', `require may list only ${PAP_REQUIRABLE.join(', ')}`)
  if (minAssurance !== undefined && papMinAssuranceProblem(minAssurance)) {
    return refuse('invalid_request', `minAssurance must be { person?: ${PERSON_ASSURANCE.join(' | ')}, key?: ${KEY_PROTECTION.join(' | ')} }`)
  }
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence) || Object.keys(evidence).some((k) => !PAP_EVIDENCE_KINDS.includes(k))) return refuse('invalid_request', `evidence may hold only ${PAP_EVIDENCE_KINDS.join(', ')}`)
  const b = confirmBody && typeof confirmBody === 'object' && !Array.isArray(confirmBody) ? confirmBody : {}
  const ext = b.extensions?.[PAP_EXTENSION] ?? b.extensions?.[PAP_EXTENSION_LEGACY] ?? b[PAP_EXTENSION] ?? b[PAP_EXTENSION_LEGACY]
  // the person's own signature rides in the extension member itself; evidence the company passed for it wins
  if (ext?.user_authorization !== undefined && evidence.user_signature === undefined) evidence = { ...evidence, user_signature: ext.user_authorization }
  const hasApproval = typeof ext?.approval === 'string', needApproval = !require.some((r) => PAP_SIGNAL_KINDS.includes(r)) || require.includes('approval')
  if (!hasApproval && needApproval) return refuse('extension_required', 'the request carries no signed approval')
  if (b.operation_id !== undefined && b.operation_id !== ownOperation?.operation_id) return refuse('operation_mismatch', 'the request confirms another operation')
  if (b.revision !== undefined && b.revision !== ownOperation?.revision) return refuse('revision_mismatch', 'the request confirms another revision than the one you hold')
  let c = null
  if (hasApproval) {
    const approvedBy = ['user', 'standing_permission'].includes(b.approved_by) ? b.approved_by : undefined
    try { c = await papVerifyApproval(ext.approval, { ...check, operation: ownOperation, approvedBy }) } catch (e) { return refuse(e.code ?? 'malformed', e.message) }
    // PAP 0.4: approver "user" is only the User on their own device; anything else (a standing permission, a delegate,
    // the organisation's approver) is "agent" there, and the signed approval says which.
    if (b.approver !== undefined && (b.approver === 'user') !== (c.approved_by === 'user' && !c.approver)) return refuse('approved_by_mismatch', 'the request says one kind of approval and the signed approval another')
    const has = { agent: c.agent !== undefined, principal: c.principal !== undefined, amount: c.amount !== undefined, identity: c.identity_source !== undefined }
    const missing = require.filter((r) => r in has && !has[r])
    if (missing.length) return refuse('claim_missing', `the approval does not state ${missing.join(', ')}`)
    if (minAssurance) {
      const got = parseAssurance(c.assurance_level), want = [minAssurance.person ? `a ${minAssurance.person}-verified person` : null, minAssurance.key ? `a ${minAssurance.key} key` : null].filter(Boolean).join(' with ')
      if (!papAssuranceMeets(c.assurance_level, minAssurance)) return refuse('identity_too_weak', `this needs ${want || 'a stated identity'}; the approval says ${c.assurance_level ? `${c.assurance_level} (${c.identity_source ?? 'no identity source'})` : 'nothing about who approved'}`)
    }
    if (expectAmount !== undefined) {
      if (!Number.isSafeInteger(expectAmount?.amount) || !/^[A-Z]{3}$/.test(String(expectAmount?.currency))) return refuse('invalid_request', 'expectAmount must be { amount: whole minor units, currency: 3 letters }')
      if (has.amount && (c.amount !== expectAmount.amount || c.currency !== expectAmount.currency)) return refuse('amount_mismatch', `the person was shown ${c.currency} ${c.amount}, your terms say ${expectAmount.currency} ${expectAmount.amount}`)
    }
    signals.push({ kind: 'approval', verified: true, issuer: c.iss, subject: c.principal ?? c.sub ?? null,
      detail: [c.approved_by === 'user' ? `the person's own yes${c.approver ? ` (${c.approver})` : ''}` : 'a standing permission', c.assurance_level ? `identity ${c.assurance_level}` : null,
        c.agent ? 'names the agent' : null, c.amount !== undefined ? `amount ${c.currency} ${(c.amount / 100).toFixed(2)}` : null].filter(Boolean).join(', ') })
  } else {
    const missing = require.filter((r) => ['agent', 'principal', 'amount', 'identity'].includes(r))
    if (missing.length) return refuse('claim_missing', `there is no approval to state ${missing.join(', ')}`)
  }
  // The other signals: each checked by its own checker, against the same operation and the approval's claims.
  const uses = []
  for (const kind of PAP_EVIDENCE_KINDS) {
    if (evidence[kind] === undefined) continue
    let sg
    if (typeof checkers[kind] !== 'function') sg = { kind, verified: false, detail: 'no checker for this kind of evidence', code: 'no_checker' }
    else {
      try { sg = await checkers[kind](evidence[kind], { operation: ownOperation, approval: c, now: check.now ?? Math.floor(Date.now() / 1000), audience: check.audience, acceptedServices: check.acceptedServices, keyFor: check.keyFor }) }
      catch (e) { sg = { kind, verified: false, detail: e.message, code: e.code ?? 'invalid' } }
    }
    if (sg?.use) uses.push(sg.use)
    signals.push({ ...sg, kind })
  }
  for (const kind of require.filter((r) => PAP_EVIDENCE_KINDS.includes(r))) {
    const sg = signals.find((x) => x.kind === kind)
    if (!sg) return refuse('signal_missing', `this needs ${kind.replace('_', ' ')} evidence, and the request carries none`)
    if (!sg.verified) return refuse('signal_invalid', `the ${kind.replace('_', ' ')} evidence does not verify: ${sg.detail}`)
  }
  // Used up only now, when every check has passed: the approval, then any jti or nonce the other evidence carries.
  if (c && seenJti && (await seenJti(c.jti, c.exp))) return refuse('replayed', 'this approval was already used')
  for (const u of uses) {
    if (u.jti && seenJti && (await seenJti(u.jti, u.exp))) return refuse('replayed', `this ${u.kind ?? 'evidence'} was already used`)
    if (u.nonce && seenNonce && (await seenNonce(u.nonce, u.exp))) return refuse('replayed', 'this signature was already used')
  }
  if (!c) return { ok: true, agent: null, agent_attestation: null, principal: null, intent: null, approval_jti: null, approval_iss: null, claims: null, signals: signals.map(papSignalOut) }
  return { ok: true, agent: c.agent ?? null, agent_attestation: c.agent_attestation ?? null,
    principal: { id: c.principal ?? null, sub: c.sub ?? null, approved_by: c.approved_by, approver: c.approver ?? (c.approved_by === 'user' ? 'user' : null), organisation: c.organisation ?? null,
      identity_source: c.identity_source ?? null, assurance_level: c.assurance_level ?? null, signature_type: c.signature_type ?? null, input_type: c.input_type ?? null, approved_at: c.approved_at ?? null, key_thumbprint: c.cnf?.jkt ?? null },
    intent: { operation_id: c.operation_id, revision: c.revision, terms_hash: c.terms_hash, operation_hash: c.operation_hash ?? null, summary_hash: typeof ownOperation.summary === 'string' ? await papSummaryHash(ownOperation.summary) : null,
      amount: c.amount ?? null, currency: c.currency ?? null, amount_stated_by: c.amount_stated_by ?? null, approval_expires_at: new Date(c.exp * 1000).toISOString(), approval_request: c.approval_request ?? null },
    approval_jti: c.jti, approval_iss: c.iss, claims: c, signals: signals.map(papSignalOut) }
}

// ---- pap-stepup.js
// STEP-UP APPROVAL (13 Nov 2026; docs/pap-signed-approval.md section 11). A company can require a signed approval from
// an agent that has no approval service: it signs an APPROVAL REQUEST with the key it already publishes for receipts,
// hands it to ZADA, and gives the agent a link for the person. The person opens the link in any browser, reads the
// company's own terms on ZADA's page and answers with a key made in that browser. ZADA then signs the same approval as
// for any other operation (bound to the same terms fingerprint, no `agent` claim: no agent ever spoke to ZADA), and the
// company collects it when the agent retries the confirm.
//
// Three signed things, all ES256 compact JWS:
//   1. the request   company → ZADA    typ zada-approval-request+jwt  signed by a key in the company's own jwks_uri
//   2. the answer    person  → ZADA    typ zada-step-up-answer+jwt    signed by a key made in the person's browser (jwk in the header)
//   3. the approval  ZADA    → company typ zada-operation-approval+jwt the approval of section 5, plus `approval_request`
// Plain ESM + WebCrypto, no dependencies: it runs in the service, in the shop kit and in the page's browser script.




export const PAP_STEPUP_REQUEST_TYP = 'zada-approval-request+jwt'
export const PAP_STEPUP_ANSWER_TYP = 'zada-step-up-answer+jwt'
export const PAP_STEPUP_RECORD_TYP = 'zada-step-up-record+jwt'
export const PAP_STEPUP_DECISIONS = ['approve', 'decline']
export const PAP_STEPUP_MAX_SECONDS = PAP_APPROVAL_MAX_SECONDS // a request lasts at most 15 minutes, and never beyond the proposal
export const PAP_STEPUP_ANSWER_SKEW = 300 // an answer must be signed within 5 minutes of when ZADA receives it
const STEPUP_SKEW = 60
const STEPUP_JTI = /^[A-Za-z0-9_-]{22,128}$/ // at least 128 bits when random base64url
const stepUpPlain = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v)
const OP_FIELDS = ['operation_id', 'revision', 'state', 'summary', 'terms', 'expires_at', 'user_approval_required']
const pickOperation = (op) => Object.fromEntries(OP_FIELDS.filter((k) => op?.[k] !== undefined).map((k) => [k, op[k]]))

// RFC 7638 thumbprint of a P-256 public key: what the answer key is known by (the person's browser key).
export async function papJwkThumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw papFail('malformed', 'the key must be a P-256 public key')
  return sha256B64u(canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
}
export const papStepUpRequestId = () => b64uEncode(crypto.getRandomValues(new Uint8Array(18))) // 144 bits

// 1. THE REQUEST, the company's side. `issuer`: the company's auth.issuer · `domain`: its organization.domain (where
// poppy.json is) · `service`: the approval service's issuer, the audience · `kid` / `privateKey`: a key the company
// publishes at its jwks_uri (the receipt key is fine) · `operation`: its OWN stored copy · `amount` / `currency`: what
// the person should be shown as the price, in whole minor units, from the company's terms (both or neither) · `sub`:
// the User ID at the company, if known.
// `minAssurance` { person?, key? } (13 Nov 2026): the company's minimum for this action, stated in the request. A link
// approval is a browser key (self/software); a minimum above that is refused here with assurance_not_offered, before
// anything is sent, and the service refuses it too. Then do not offer the link: say what the action needs.
export async function papSignApprovalRequest({ issuer, domain, service, kid, privateKey, operation, amount, currency, sub, minAssurance, jti = papStepUpRequestId(), now = Math.floor(Date.now() / 1000), seconds = 600 }) {
  const problem = papOperationProblem(operation, now * 1000)
  if (problem) throw papFail('malformed', problem)
  if (minAssurance !== undefined && papMinAssuranceProblem(minAssurance)) throw papFail('malformed', papMinAssuranceProblem(minAssurance))
  if (!papAssuranceMeets(PAP_STEPUP_ASSURANCE, minAssurance)) throw papFail('assurance_not_offered', `this action needs more than an approval link gives (${PAP_STEPUP_ASSURANCE}: a browser key, nobody verified the person)`)
  if ((amount === undefined) !== (currency === undefined) || (amount !== undefined && (!Number.isSafeInteger(amount) || amount < 0 || !/^[A-Z]{3}$/.test(currency)))) throw papFail('malformed', 'amount and currency go together: whole minor units and 3 letters')
  if (!STEPUP_JTI.test(jti)) throw papFail('malformed', 'jti must be 22 to 128 base64url characters')
  const exp = Math.min(now + Math.min(seconds, PAP_STEPUP_MAX_SECONDS), Math.floor(Date.parse(operation.expires_at) / 1000))
  if (!(exp > now)) throw papFail('expired', 'the proposal has expired')
  const op = pickOperation(operation)
  return signJws({ alg: 'ES256', typ: PAP_STEPUP_REQUEST_TYP, kid }, { iss: issuer, aud: service, domain, operation: op, terms_hash: await papTermsHash(op),
    ...(amount !== undefined ? { amount, currency } : {}), ...(sub ? { sub } : {}), ...(minAssurance && (minAssurance.person || minAssurance.key) ? { min_assurance: minAssurance } : {}), iat: now, exp, jti }, privateKey)
}

// Read a request without trusting it: which company it says it comes from, so the service knows where to find its keys.
export function papPeekApprovalRequest(jws) {
  let header, claims
  try { ({ header, payload: claims } = decodeJws(String(jws))) } catch { throw papFail('malformed', 'the request is not a signed token') }
  if (header.typ !== PAP_STEPUP_REQUEST_TYP || header.alg !== 'ES256' || !stepUpPlain(header.kid, 200)) throw papFail('malformed', 'not an approval request of this extension')
  if (!stepUpPlain(claims.domain, 253) || !/^[a-z0-9.-]+$/.test(claims.domain) || !stepUpPlain(claims.iss, 500)) throw papFail('malformed', 'the request names no company')
  return { header, claims }
}

// 1. THE REQUEST, the service's side. `company` is what the service found itself from the request's domain: { domain,
// issuer, keys } (the keys from the company's own jwks_uri, checked to be under its domain). Throws papFail(code).
export async function papVerifyApprovalRequest(jws, { service, company, now = Math.floor(Date.now() / 1000) }) {
  const { header, claims } = papPeekApprovalRequest(jws)
  if (claims.domain !== company.domain) throw papFail('wrong_company', 'the request names another company')
  if (claims.iss !== company.issuer) throw papFail('wrong_company', 'the request is not signed as the company\'s issuer')
  const jwk = (company.keys ?? []).find((k) => k.kid === header.kid)
  if (!jwk) throw papFail('key_not_found', 'the company publishes no such key')
  try { await verifyJws(jws, await importPublicJwk(jwk), 'request signature') } catch { throw papFail('bad_signature', 'the request\'s signature does not verify') }
  if (claims.aud !== service) throw papFail('wrong_audience', 'the request is for another approval service')
  if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) || claims.iat > now + STEPUP_SKEW) throw papFail('malformed', 'the request has no usable times')
  if (claims.exp <= now) throw papFail('expired', 'the request has expired')
  if (claims.exp - claims.iat > PAP_STEPUP_MAX_SECONDS) throw papFail('lifetime_too_long', 'the request lasts longer than 15 minutes')
  if (!STEPUP_JTI.test(String(claims.jti ?? ''))) throw papFail('malformed', 'the request has no usable id')
  const op = claims.operation, problem = papOperationProblem(op, now * 1000)
  if (problem) throw papFail('malformed', problem)
  if (claims.exp > Math.floor(Date.parse(op.expires_at) / 1000) + STEPUP_SKEW) throw papFail('outlives_operation', 'the request lasts beyond the proposal')
  if (claims.terms_hash !== (await papTermsHash(op))) throw papFail('terms_mismatch', 'the request\'s terms fingerprint is not that of its operation')
  if ((claims.amount === undefined) !== (claims.currency === undefined) || (claims.amount !== undefined && (!Number.isSafeInteger(claims.amount) || claims.amount < 0 || !/^[A-Z]{3}$/.test(String(claims.currency))))) throw papFail('malformed', 'amount and currency go together: whole minor units and 3 letters')
  if (claims.sub !== undefined && !stepUpPlain(claims.sub, 200)) throw papFail('malformed', 'sub must be a short string')
  if (claims.min_assurance !== undefined && papMinAssuranceProblem(claims.min_assurance)) throw papFail('malformed', `min_assurance: ${papMinAssuranceProblem(claims.min_assurance)}`)
  // the page offers a browser key only: a company that needs more must not be given a link it cannot use (13 Nov 2026)
  if (!papAssuranceMeets(PAP_STEPUP_ASSURANCE, claims.min_assurance)) throw papFail('assurance_not_offered', 'the company needs a higher identity than an approval link gives (a browser key)')
  return claims
}

// 2. THE ANSWER, the person's side (the page's script): a key made in the browser signs the decision over the request
// id and the terms fingerprint the page showed. The public key travels in the header; ZADA learns nothing else.
export async function papSignStepUpAnswer({ privateKey, publicJwk, requestId, termsHash, decision, now = Math.floor(Date.now() / 1000) }) {
  if (!PAP_STEPUP_DECISIONS.includes(decision)) throw papFail('malformed', 'decision must be approve or decline')
  return signJws({ alg: 'ES256', typ: PAP_STEPUP_ANSWER_TYP, jwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y } }, { request_id: requestId, terms_hash: termsHash, decision, iat: now }, privateKey)
}
// 2. THE ANSWER, the service's side → { decision, iat, jkt, jwk }. Throws papFail(code).
export async function papVerifyStepUpAnswer(jws, { requestId, termsHash, now = Math.floor(Date.now() / 1000) }) {
  let header, claims
  try { ({ header, payload: claims } = decodeJws(String(jws))) } catch { throw papFail('malformed', 'the answer is not a signed token') }
  if (header.typ !== PAP_STEPUP_ANSWER_TYP || header.alg !== 'ES256' || !header.jwk || header.jwk.d !== undefined) throw papFail('malformed', 'not a step-up answer')
  const jkt = await papJwkThumbprint(header.jwk)
  try { await verifyJws(jws, await importPublicJwk(header.jwk), 'answer signature') } catch { throw papFail('bad_signature', 'the answer\'s signature does not verify') }
  if (claims.request_id !== requestId) throw papFail('operation_mismatch', 'the answer is for another request')
  if (claims.terms_hash !== termsHash) throw papFail('terms_mismatch', 'the answer was given to other terms')
  if (!PAP_STEPUP_DECISIONS.includes(claims.decision)) throw papFail('malformed', 'decision must be approve or decline')
  if (!Number.isSafeInteger(claims.iat) || Math.abs(claims.iat - now) > PAP_STEPUP_ANSWER_SKEW) throw papFail('expired', 'the answer was not signed just now')
  return { decision: claims.decision, iat: claims.iat, jkt, jwk: header.jwk }
}

// THE KIT, the company's two calls. `fetch` is injectable for tests and workers.
// requestApproval → { id, approval_url, collect_url, collect_token, expires_at }: give `approval_url` to the agent (it is
// for the person) and keep the rest with the operation. Never give the agent or the person `collect_token`.
export async function requestApproval({ service = 'https://mcp.zada.io', fetch: f = globalThis.fetch, ...sign }) {
  const request = await papSignApprovalRequest({ service, ...sign })
  const r = await f(`${service}/pap/step-up`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ request }), redirect: 'error' })
  const body = await r.json().catch(() => null)
  if (!r.ok || typeof body?.approval_url !== 'string') throw papFail(body?.code ?? 'service_error', body?.error ?? `the approval service answered ${r.status}`)
  if (!body.approval_url.startsWith(`${service}/`) || !body.collect_url?.startsWith(`${service}/`)) throw papFail('service_error', 'the approval service answered with a link that is not its own')
  return { id: body.id, approval_url: body.approval_url, collect_url: body.collect_url, collect_token: body.collect_token, expires_at: body.expires_at }
}
// collectApproval → { status: 'pending' | 'approved' | 'declined' | 'expired', approval? }: call it when the agent
// retries the confirm. An approved request gives the signed approval once it exists; check it like any other.
export async function collectApproval({ collect_url, collect_token, fetch: f = globalThis.fetch }) {
  const r = await f(collect_url, { headers: { Authorization: `Bearer ${collect_token}` }, redirect: 'error' })
  const body = await r.json().catch(() => null)
  if (!r.ok || typeof body?.status !== 'string') throw papFail(body?.code ?? 'service_error', body?.error ?? `the approval service answered ${r.status}`)
  return { status: body.status, ...(typeof body.approval === 'string' ? { approval: body.approval } : {}) }
}
// What ZADA signs and logs once the person has answered: the request and the answer, by hash, and the decision.
export const papStepUpRecordClaims = async ({ request, answer, requestClaims, decision, approvalJti }) => ({
  kind: 'pap_step_up', company: requestClaims.domain, audience: requestClaims.iss, operation_id: requestClaims.operation.operation_id, revision: requestClaims.operation.revision,
  terms_hash: requestClaims.terms_hash, request_jti: requestClaims.jti, request_sha256: await sha256B64u(utf8(request)), answer, decision, ...(approvalJti ? { approval_jti: approvalJti } : {}) })

// ---- x509.js
// Minimal X.509 chain verification for the offline verifier — no libraries, no network.
// Supports ECDSA P-256/SHA-256 and P-384/SHA-384 certificates, which is all the ZADA CA issues
// [assumption — confirm against the live ZADA root before demo day].
// Every certificate that issues another one in the chain must be a CA (basicConstraints cA, keyUsage keyCertSign
// when present, pathLenConstraint) — without that, any member's own certificate could issue one for any name.
// NOT checked (PoC): name constraints / revocation / other critical extensions.


function tlv(buf, off) {
  const tag = buf[off]
  let len = buf[off + 1]
  let hdr = 2
  if (len & 0x80) {
    const n = len & 0x7f
    if (n === 0 || n > 4) throw new Error('unsupported DER length')
    len = 0
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i]
    hdr = 2 + n
  }
  const start = off + hdr
  const end = start + len
  if (end > buf.length) throw new Error('DER overrun')
  return { tag, start, end, raw: buf.subarray(off, end), value: buf.subarray(start, end) }
}

function children(buf, node) {
  const out = []
  for (let o = node.start; o < node.end;) { const c = tlv(buf, o); out.push(c); o = c.end }
  return out
}

const oidHex = (node) => [...node.value].map((b) => b.toString(16).padStart(2, '0')).join('')

function parseTime(node) {
  const s = String.fromCharCode(...node.value)
  const m = node.tag === 0x17
    ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s)
    : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s)
  if (!m) throw new Error('unsupported certificate time format')
  const year = node.tag === 0x17 ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(m[1])
  return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) / 1000
}

const ALGS = {
  '2a8648ce3d040302': { hash: 'SHA-256' }, // ecdsa-with-SHA256
  '2a8648ce3d040303': { hash: 'SHA-384' }, // ecdsa-with-SHA384
}
const CURVES = {
  '2a8648ce3d030107': { namedCurve: 'P-256', size: 32 },
  '2b81040022': { namedCurve: 'P-384', size: 48 },
}

// basicConstraints (2.5.29.19) and keyUsage (2.5.29.15) of a certificate: may it issue other certificates?
// ca: basicConstraints says cA. pathLen: its pathLenConstraint, or null. certSign: keyUsage has keyCertSign, or null
// when the certificate carries no keyUsage (RFC 5280 §4.2.1.3: then the key is not restricted).
function issuingRights(der, tbsChildren) {
  const out = { ca: false, pathLen: null, certSign: null }
  const ext = tbsChildren.find((n) => n.tag === 0xa3)
  if (!ext) return out
  const [list] = children(der, ext)
  for (const e of children(der, list)) {
    const [oid, ...rest] = children(der, e)
    const id = oidHex(oid)
    if (id !== '551d13' && id !== '551d0f') continue
    const inner = tlv(der, rest[rest.length - 1].start) // the OCTET STRING's content
    if (id === '551d13') {
      for (const f of children(der, inner)) {
        if (f.tag === 0x01) out.ca = f.value.length === 1 && f.value[0] !== 0
        if (f.tag === 0x02) { if (f.value.length !== 1 || f.value[0] > 0x7f) throw new Error('unsupported pathLenConstraint'); out.pathLen = f.value[0] }
      }
    } else out.certSign = inner.tag === 0x03 && inner.value.length >= 2 && (inner.value[1] & 0x04) !== 0 // bit 5
  }
  return out
}

export function parseCertificate(der) {
  const cert = tlv(der, 0)
  const [tbs, sigAlg, sigBits] = children(der, cert)
  const t = children(der, tbs)
  const o = t[0].tag === 0xa0 ? 1 : 0 // optional [0] version
  const [, , issuer, validity, subject, spki] = t.slice(o) // serial, sigAlg, issuer, validity, subject, spki
  if (!spki) throw new Error('malformed certificate')
  const [notBefore, notAfter] = children(der, validity)
  const [spkiAlg] = children(der, spki)
  const [, curveOid] = children(der, spkiAlg)
  const alg = ALGS[oidHex(children(der, sigAlg)[0])]
  const curve = CURVES[oidHex(curveOid)]
  if (!alg) throw new Error('unsupported certificate signature algorithm')
  if (!curve) throw new Error('unsupported certificate key curve')
  return {
    der, tbs: tbs.raw, issuer: issuer.raw, subject: subject.raw, spki: spki.raw, curve, hash: alg.hash,
    notBefore: parseTime(notBefore), notAfter: parseTime(notAfter),
    signatureDer: sigBits.value.subarray(1), // skip the BIT STRING unused-bits octet
    issuing: issuingRights(der, t),
  }
}

export function ecdsaDerToRaw(sigDer, size) {
  const seq = tlv(sigDer, 0)
  const ints = children(sigDer, seq)
  if (ints.length !== 2) throw new Error('bad ECDSA signature')
  const out = new Uint8Array(size * 2)
  ints.forEach((n, i) => {
    let v = n.value
    while (v.length > size && v[0] === 0) v = v.subarray(1)
    if (v.length > size) throw new Error('bad ECDSA integer')
    out.set(v, size * (i + 1) - v.length)
  })
  return out
}

async function signedBy(cert, issuerCert) {
  if (!bytesEqual(cert.issuer, issuerCert.subject)) return false
  const key = await crypto.subtle.importKey('spki', issuerCert.spki, { name: 'ECDSA', namedCurve: issuerCert.curve.namedCurve }, false, ['verify'])
  return crypto.subtle.verify({ name: 'ECDSA', hash: cert.hash }, key, ecdsaDerToRaw(cert.signatureDer, issuerCert.curve.size), cert.tbs)
}

// x5c: base64 DER, leaf first. roots: base64 DER of pinned trust anchors. atTime: unix seconds.
// Returns the leaf's verification key. Throws on any failure.
export async function verifyChain(x5c, roots, atTime) {
  if (!Array.isArray(x5c) || x5c.length === 0 || x5c.length > 4) throw new Error('x5c missing or too long')
  const chain = x5c.map((c) => parseCertificate(b64Decode(c)))
  const anchors = roots.map((c) => parseCertificate(b64Decode(c)))
  for (const c of chain) {
    if (atTime < c.notBefore || atTime > c.notAfter) throw new Error('certificate not valid at the time of the action')
  }
  for (let i = 0; i < chain.length - 1; i++) {
    if (!(await signedBy(chain[i], chain[i + 1]))) throw new Error(`certificate ${i} is not signed by certificate ${i + 1}`)
  }
  // Only a CA may issue. chain[i] (i ≥ 1) issued chain[i - 1] and has i - 1 CA certificates below it. The pinned roots
  // are trusted as issuers by being pinned; a certificate handed to us is not.
  for (let i = 1; i < chain.length; i++) {
    const { ca, pathLen, certSign } = chain[i].issuing
    if (!ca || certSign === false) throw new Error(`certificate ${i} is not a CA and cannot issue certificate ${i - 1}`)
    if (pathLen !== null && pathLen < i - 1) throw new Error(`certificate ${i} may not have ${i - 1} CA certificate(s) below it`)
  }
  const top = chain[chain.length - 1]
  let anchored = false
  for (const a of anchors) {
    if (bytesEqual(top.der, a.der) || (await signedBy(top, a))) { anchored = true; break }
  }
  if (!anchored) throw new Error('certificate chain does not end at a pinned ZADA root')
  const leaf = chain[0]
  if (leaf.curve.namedCurve !== 'P-256') throw new Error('leaf key must be P-256 for ES256')
  return crypto.subtle.importKey('spki', leaf.spki, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
}

// The dNSName entries of a certificate's subjectAltName (2.5.29.17). Used to check that an `x509_san_dns:` client id
// names a host the request's own certificate covers (OpenID4VP 1.0 §5.9.3). Says nothing about who issued the cert.
export function certDnsNames(der) {
  const cert = tlv(der, 0)
  const [tbs] = children(der, cert)
  const ext = children(der, tbs).find((n) => n.tag === 0xa3)
  if (!ext) return []
  const [list] = children(der, ext)
  for (const e of children(der, list)) {
    const [oid, ...rest] = children(der, e)
    if (oidHex(oid) !== '551d11') continue
    const value = rest[rest.length - 1] // OCTET STRING holding GeneralNames
    const names = tlv(der, value.start)
    return children(der, names).filter((n) => n.tag === 0x82).map((n) => String.fromCharCode(...n.value).toLowerCase())
  }
  return []
}

// ---- sdjwt.js
// Minimal SD-JWT (flat, top-level disclosures only — which is what Hovi issues and what we need).
// Compact form:  <issuer-jwt>~<disclosure>~…~<kb-jwt or empty>
// NESTED DISCLOSURES (1 Dec 2026, docs/selective-rule-disclosure.md step 2). A plain claim may itself hold digests: an
// object's own `_sd` list (opened by [salt, name, value]) and array elements written {"...": digest} (opened by
// [salt, value]). This file only COMMITS and CHECKS them; what they mean is the caller's business (terms-v2.js opens a
// permission's rules). A disclosed value is never searched for further digests: it is data, often an agent's own.



const salt = () => b64uEncode(crypto.getRandomValues(new Uint8Array(16)))

// `nested`: ready-made disclosures whose digests already sit inside plainClaims (see above). Each must be committed
// there, or nothing is issued: an issuer never hands out a disclosure it did not sign for.
export async function issueSdJwt({ header, plainClaims, sdClaims = {}, privateKey, nested = [] }) {
  const disclosures = Object.entries(sdClaims).map(([k, v]) => b64uEncode(utf8(JSON.stringify([salt(), k, v]))))
  const digests = await Promise.all(disclosures.map((d) => sha256B64u(d)))
  if (nested.length) {
    const committed = nestedDigests(plainClaims), seen = new Set()
    for (const d of nested) {
      const digest = await disclosureDigest(d)
      if (!committed.has(digest)) throw new Error('a nested disclosure is not committed in the claims')
      if (seen.has(digest)) throw new Error('duplicate nested disclosure')
      seen.add(digest)
    }
  }
  const payload = { ...plainClaims, ...(digests.length || nested.length ? { _sd: digests.sort(), _sd_alg: 'sha-256' } : {}) }
  const jwt = await signJws(header, payload, privateKey)
  return `${jwt}~${[...disclosures, ...nested].map((d) => `${d}~`).join('')}`
}

// ── Nested disclosures: making, hashing, finding.
export const newSalt = salt
export const disclosureDigest = (disclosure) => sha256B64u(disclosure)
const SD_SALT_RE = /^[A-Za-z0-9_-]{22,86}$/ // 16 to 64 random bytes, base64url
const sdCheckSalt = (s) => { if (typeof s !== 'string' || !SD_SALT_RE.test(s)) throw new Error('a disclosure salt must be 16 to 64 random bytes, base64url'); return s }
export const arrayDisclosure = (value, s = salt()) => b64uEncode(utf8(JSON.stringify([sdCheckSalt(s), value])))
export const propertyDisclosure = (name, value, s = salt()) => b64uEncode(utf8(JSON.stringify([sdCheckSalt(s), name, value])))
// A disclosure as data: { salt, name?, value, element } (element = an array element, no name). Throws when malformed.
export function readDisclosure(disclosure) {
  let a
  try { a = JSON.parse(fromUtf8(b64uDecode(disclosure))) } catch { throw new Error('malformed disclosure') }
  if (!Array.isArray(a) || (a.length !== 2 && a.length !== 3) || typeof a[0] !== 'string' || (a.length === 3 && typeof a[1] !== 'string')) throw new Error('malformed disclosure')
  return a.length === 2 ? { salt: a[0], value: a[1], element: true } : { salt: a[0], name: a[1], value: a[2], element: false }
}
export const isPlaceholder = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 1 && typeof v['...'] === 'string'
// Every digest committed BELOW the top level of a payload: nested `_sd` lists and array placeholders. Read from the
// issuer-signed claims only, so a digest found here is one the issuer signed.
export function nestedDigests(payload) {
  const out = new Set()
  const walk = (v, top) => {
    if (Array.isArray(v)) { for (const e of v) { if (isPlaceholder(e)) out.add(e['...']); else walk(e, false) } return }
    if (v === null || typeof v !== 'object') return
    for (const [k, x] of Object.entries(v)) {
      if (k === '_sd') { if (!top && Array.isArray(x)) for (const d of x) if (typeof d === 'string') out.add(d) } else walk(x, false)
    }
  }
  walk(payload, true)
  return out
}
// Keep the disclosures whose digest is listed (any level); drop the rest and the key binding.
export async function selectDisclosuresByDigest(compact, digests) {
  const { issuerJwt, disclosures } = splitSdJwt(compact)
  const keep = new Set(digests), kept = []
  for (const d of disclosures) if (keep.has(await disclosureDigest(d))) kept.push(d)
  return `${issuerJwt}~${kept.map((d) => `${d}~`).join('')}`
}

export function splitSdJwt(compact) {
  const parts = compact.split('~')
  if (parts.length < 2) throw new Error('not an SD-JWT')
  const kbJwt = parts[parts.length - 1]
  return { issuerJwt: parts[0], disclosures: parts.slice(1, -1), kbJwt: kbJwt === '' ? null : kbJwt }
}

// Keep only the named disclosures (selective disclosure by the holder / pack builder).
export function selectDisclosures(compact, keep) {
  const { issuerJwt, disclosures } = splitSdJwt(compact)
  const kept = disclosures.filter((d) => { const a = JSON.parse(fromUtf8(b64uDecode(d))); return Array.isArray(a) && a.length === 3 && keep.includes(a[1]) }) // by claim name: never an array element
  return `${issuerJwt}~${kept.map((d) => `${d}~`).join('')}`
}

// Returns the issuer payload with disclosed claims merged in. Throws if any disclosure is not
// committed to by the issuer-signed _sd list — an injected or edited disclosure must fail.
// Nested disclosures (see the top of this file) are checked against the digests inside the plain claims and left
// unopened: the claim they belong to is returned exactly as the issuer signed it.
export async function resolveClaims(compact) {
  const { issuerJwt, disclosures } = splitSdJwt(compact)
  const { payload } = decodeJws(issuerJwt)
  const committed = new Set(payload._sd ?? [])
  const nested = nestedDigests(payload) // digests inside plain claims: checked here, opened by whoever reads that claim
  const claims = { ...payload }
  delete claims._sd; delete claims._sd_alg
  const seen = new Set()
  for (const d of disclosures) {
    const digest = await sha256B64u(d)
    if (!committed.has(digest) && !nested.has(digest)) throw new Error('disclosure not committed by issuer')
    if (seen.has(digest)) throw new Error('duplicate disclosure')
    seen.add(digest)
    if (!committed.has(digest)) { readDisclosure(d); continue } // nested: well-formed and committed; the claim stays in its signed form
    const arr = JSON.parse(fromUtf8(b64uDecode(d)))
    if (!Array.isArray(arr) || arr.length !== 3 || typeof arr[1] !== 'string') throw new Error('malformed disclosure')
    if (arr[1] in claims) throw new Error(`disclosure collides with claim ${arr[1]}`)
    claims[arr[1]] = arr[2]
  }
  return claims
}

// Key-binding JWT: the holder's signature over (nonce, aud, hash of the presented SD-JWT).
// For ZADA the nonce is a hash we choose (mandate hash or intent hash) — that is the whole trick.
export async function addKeyBinding(compactWithoutKb, { nonce, aud, iat, privateKey }) {
  if (!compactWithoutKb.endsWith('~')) throw new Error('SD-JWT must end with ~ before key binding')
  const sd_hash = await sha256B64u(compactWithoutKb)
  const kb = await signJws({ alg: 'ES256', typ: 'kb+jwt' }, { iat, nonce, aud, sd_hash }, privateKey)
  return compactWithoutKb + kb
}

export const presentedPart = (compact) => compact.slice(0, compact.lastIndexOf('~') + 1)

// ---- taxonomy-data.js
// GENERATED by scripts/taxonomy/build-taxonomy.js — do not edit. Policy groups → nodes of the public product taxonomies.
// shopify: id prefixes (hierarchical ids) · google_product_category: every numeric id in the subtree · paths: the rules.
// goods: the groups added in rules version 2 (read as 'other' under version 1).
export const TAXONOMY_DATA = {"versions":{"shopify":"2026-11-unstable","google_product_category":"2021-09-21","zada":2},"goods":["footwear","clothing","jewelry","apparel","pet_supplies","arts_hobbies","baby_toddler","business_industrial","cameras_optics","food_beverages","furniture","hardware","health_beauty","home_garden","luggage_bags","media","office_supplies","religious_ceremonial","software","sporting_goods","toys_games","vehicles_parts"],"paths":{"weapons":["Mature > Weapons","Mature > Weapons & Weapon Accessories"],"adult":["Mature > Erotic"],"alcohol":["Food, Beverages & Tobacco > Beverages > Alcoholic Beverages"],"tobacco":["Food, Beverages & Tobacco > Tobacco Products","Food, Beverages & Tobacco > Cannabis Products"],"pharmaceuticals":["Health & Beauty > Health Care > Medicine & Drugs"],"gift_cards":["Gift Cards","Arts & Entertainment > Party & Celebration > Gift Giving > Gift Cards & Certificates"],"subscriptions":["Product Add-Ons > Subscription Services"],"entertainment":["Arts & Entertainment > Event Tickets"],"travel":["Services > Entertainment & Recreation Services > Travel & Leisure"],"electronics":["Electronics"],"footwear":["Apparel & Accessories > Shoes"],"clothing":["Apparel & Accessories > Clothing"],"jewelry":["Apparel & Accessories > Jewelry"],"apparel":["Apparel & Accessories"],"pet_supplies":["Animals & Pet Supplies"],"arts_hobbies":["Arts & Entertainment"],"baby_toddler":["Baby & Toddler"],"business_industrial":["Business & Industrial"],"cameras_optics":["Cameras & Optics"],"food_beverages":["Food, Beverages & Tobacco"],"furniture":["Furniture"],"hardware":["Hardware"],"health_beauty":["Health & Beauty"],"home_garden":["Home & Garden"],"luggage_bags":["Luggage & Bags"],"media":["Media"],"office_supplies":["Office Supplies"],"religious_ceremonial":["Religious & Ceremonial"],"software":["Software"],"sporting_goods":["Sporting Goods"],"toys_games":["Toys & Games"],"vehicles_parts":["Vehicles & Parts"]},"shopify":{"weapons":["ma-2"],"adult":["ma-1"],"alcohol":["fb-1-1"],"tobacco":["fb-4","fb-3"],"pharmaceuticals":["hb-1-16"],"gift_cards":["gc"],"subscriptions":["pa-7"],"entertainment":["ae-1"],"travel":["se-4-4"],"electronics":["el"],"footwear":["aa-8"],"clothing":["aa-1"],"jewelry":["aa-6"],"apparel":["aa"],"pet_supplies":["ap"],"arts_hobbies":["ae"],"baby_toddler":["bt"],"business_industrial":["bi"],"cameras_optics":["co"],"food_beverages":["fb"],"furniture":["fr"],"hardware":["ha"],"health_beauty":["hb"],"home_garden":["hg"],"luggage_bags":["lb"],"media":["me"],"office_supplies":["os"],"religious_ceremonial":["rc"],"software":["so"],"sporting_goods":["sg"],"toys_games":["tg"],"vehicles_parts":["vp"]},"google_product_category":{"weapons":[726,727,780,781,782,1783,1806,1822,2214,3092,3437,3666,3694,3833,3924,5067,6109,7175,7567,499853,499854,499855,499856,499857,500048,503021,503026,505762],"adult":[773,774,776,778,779,4060,5055,6040,6536],"alcohol":[414,417,421,1671,1926,2107,2220,2364,2605,2933,5725,5887,6761,7486,499676,502976,505761,543536,543537,543642,543643],"tobacco":[435,3151,3682,3741,3916,4091,499963,543634,543635],"pharmaceuticals":[518],"gift_cards":[53],"subscriptions":[],"entertainment":[499969],"travel":[],"electronics":[139,146,222,223,224,225,226,230,232,233,234,235,236,239,241,242,243,244,246,247,248,249,251,252,256,258,259,262,263,264,265,266,267,268,269,270,271,272,273,274,275,276,278,279,280,283,284,285,286,287,288,289,290,291,292,293,294,295,296,297,298,300,301,302,303,304,305,306,308,311,325,328,331,339,340,341,342,343,345,356,360,367,376,377,380,381,384,385,386,387,388,389,390,391,393,394,395,396,397,398,399,401,403,404,912,1270,1294,1301,1337,1348,1350,1368,1375,1420,1480,1487,1505,1544,1550,1552,1562,1564,1623,1634,1665,1683,1718,1722,1733,1745,1763,1767,1801,1867,1880,1924,1928,1977,1993,2027,2070,2082,2106,2121,2130,2145,2154,2165,2178,2182,2205,2222,2353,2358,2372,2414,2455,2471,2479,2978,3055,3094,3117,3121,3130,3140,3160,3213,3220,3242,3306,3328,3356,3387,3416,3422,3424,3425,3461,3539,3541,3580,3632,3635,3672,3676,3681,3702,3712,3727,3742,3764,3769,3781,3889,3895,3912,3945,3946,3949,3991,4010,4016,4035,4102,4224,4270,4301,4415,4417,4450,4458,4463,4488,4493,4512,4550,4570,4617,4652,4666,4736,4737,4738,4739,4745,4760,4921,4922,4923,4928,5112,5129,5130,5133,5254,5255,5256,5257,5258,5259,5260,5261,5262,5265,5266,5268,5269,5271,5272,5273,5274,5275,5276,5278,5308,5309,5366,5369,5380,5381,5395,5396,5404,5434,5435,5450,5459,5466,5467,5468,5469,5471,5473,5476,5477,5478,5489,5496,5497,5503,5516,5523,5561,5562,5566,5576,5589,5596,5597,5599,5612,5659,5669,5695,5696,6016,6030,6289,6291,6402,6416,6475,6476,6508,6544,6545,6546,6780,6790,6817,6865,6886,6932,6933,6979,7135,7163,7166,7167,7182,7257,7258,7259,7260,7264,7347,7349,7362,7395,7438,7501,7530,7551,7566,8008,8047,8049,8085,8111,8134,8156,8158,8159,8160,8162,8163,8164,8243,8271,8473,8516,8539,8544,8545,8546,8549,43616,43617,45262,298419,499675,499682,499686,499810,499878,499889,499898,499899,499916,499928,499944,499945,499950,499956,500002,500013,500027,500035,500036,500040,500052,500091,500106,500112,500117,500119,500120,502990,502991,502995,503001,503002,503003,503004,503008,503755,505295,505298,505299,505767,505771,505797,505801,543512,543513,543514,543515,543516,543588,543589,543590,543591,543593,543626,543627,543668,543669],"footwear":[187],"clothing":[182,203,204,206,207,208,209,211,212,213,214,215,1516,1578,1580,1581,1594,1604,1675,1772,1807,1831,2160,2271,2292,2302,2306,2331,2396,2562,2563,2580,2745,2963,3066,3128,3188,3191,3253,3379,3414,3439,3455,3598,3683,3724,3729,3852,3888,3951,3958,4003,5182,5183,5250,5322,5327,5329,5330,5343,5344,5378,5379,5388,5408,5409,5410,5411,5412,5423,5424,5425,5441,5460,5461,5462,5463,5483,5484,5490,5506,5513,5514,5517,5549,5552,5555,5564,5598,5621,5622,5673,5674,5676,5677,5678,5679,5680,5681,5682,5683,5684,5697,5713,5834,5878,5909,5949,6006,6031,6087,6227,6228,6229,7003,7132,7207,7208,7209,7210,7211,7235,7236,7237,7281,7313,8149,8248,499979],"jewelry":[188,189,190,191,192,194,196,197,200,201,5122,5123,6463,6870,7471],"apparel":[166,167,168,169,170,171,173,175,176,177,178,179,180,181,182,184,187,188,189,190,191,192,193,194,196,197,200,201,203,204,206,207,208,209,211,212,213,214,215,1483,1516,1578,1580,1581,1594,1604,1662,1675,1772,1786,1807,1831,1856,1893,1922,1933,1948,2020,2160,2271,2292,2302,2306,2331,2396,2427,2477,2562,2563,2580,2668,2745,2963,3032,3066,3128,3188,3191,3253,3379,3414,3439,3455,3598,3683,3724,3729,3852,3888,3913,3951,3958,4003,4057,4179,5114,5122,5123,5182,5183,5192,5193,5194,5207,5250,5322,5327,5329,5330,5343,5344,5378,5379,5385,5387,5388,5390,5408,5409,5410,5411,5412,5422,5423,5424,5425,5426,5441,5443,5446,5460,5461,5462,5463,5483,5484,5490,5506,5513,5514,5517,5549,5552,5555,5564,5567,5598,5621,5622,5623,5624,5625,5626,5673,5674,5676,5677,5678,5679,5680,5681,5682,5683,5684,5685,5686,5687,5688,5697,5713,5834,5841,5878,5907,5909,5914,5915,5939,5941,5942,5949,6006,6031,6087,6169,6170,6183,6227,6228,6229,6238,6268,6277,6460,6463,6551,6552,6870,6984,6985,7003,7054,7078,7132,7133,7207,7208,7209,7210,7211,7230,7235,7236,7237,7281,7304,7305,7306,7307,7313,7471,8017,8018,8149,8200,8248,8451,499972,499979,500008,500118,502987,502988,543586,543587,543644,543645,543646,543673,543674],"pet_supplies":[1,2,3,4,5,6,7,3237,3238,3367,3530,4433,4434,4497,4989,4990,4991,4992,4993,4997,4999,5000,5001,5002,5004,5010,5011,5013,5014,5015,5016,5017,5019,5020,5021,5023,5024,5026,5027,5028,5029,5030,5079,5081,5082,5086,5087,5092,5093,5094,5144,5145,5161,5162,5163,6085,6248,6249,6250,6251,6252,6253,6276,6321,6383,6384,6385,6403,6406,6811,6846,6861,6951,6973,6978,6980,6981,6982,6983,7142,7143,7144,7274,7318,7319,7372,7385,7386,7396,7398,7428,7517,8050,8068,8069,8070,8123,8167,8474,8513,499743,499900,499917,499954,500026,500038,500059,500062,500084,500110,502982,503733,505297,505303,505304,505306,505307,505311,505313,505314,505811,543681,543682,543683,543684],"arts_hobbies":[8,16,18,19,24,32,33,35,36,37,44,47,49,53,54,55,56,57,59,60,61,62,63,65,67,70,72,74,75,76,77,78,79,80,84,85,86,87,88,89,90,91,94,95,96,198,216,217,218,219,220,221,245,408,409,410,615,1051,1074,1084,1095,1312,1340,1371,1484,1653,1719,1887,1927,2104,2515,2518,2531,2532,2559,2579,2587,2669,2671,2741,2781,2783,2797,2816,2856,2899,2917,2967,3005,3014,3015,3043,3083,3176,3178,3270,3324,3361,3374,3392,3412,3440,3465,3502,3515,3576,3577,3588,3599,3646,3692,3697,3735,3775,3865,3882,3885,3893,3994,4006,4032,4054,4073,4093,4111,4124,4142,4144,4149,4174,4175,4180,4226,4279,4333,4351,4540,4541,4579,4580,4631,4730,4743,4744,4778,4790,4791,4792,4793,4794,4797,4798,4806,4809,4810,4811,4812,4813,4814,4815,4816,4817,4818,4819,4820,4822,4823,4824,4825,4826,4827,4828,4829,4830,4831,4832,4833,4834,4836,4837,4838,4839,4840,4841,4842,4843,4844,4845,4846,4847,4848,4849,4850,4851,4852,4853,4854,4856,4857,4858,4859,4860,4861,4862,4863,4864,4865,4866,4867,4890,4891,4892,4893,4894,4895,4911,4912,4914,4915,4939,4955,4956,4957,4983,4984,4986,5043,5046,5062,5091,5120,5136,5137,5150,5151,5311,5367,5368,5452,5453,5472,5481,5709,5710,5711,5838,5868,5883,5916,5921,5967,5982,5992,5996,5999,6000,6001,6002,6003,6098,6100,6101,6102,6110,6117,6119,6121,6122,6125,6126,6127,6133,6134,6135,6136,6137,6138,6139,6140,6142,6144,6145,6146,6150,6151,6152,6153,6154,6155,6156,6157,6158,6159,6160,6161,6163,6164,6166,6167,6168,6186,6187,6311,6382,6418,6447,6540,6558,6712,6721,6728,6829,6906,6955,6970,6989,6997,6999,7007,7076,7096,7097,7099,7100,7101,7102,7103,7150,7151,7152,7153,7160,7188,7192,7231,7232,7249,7250,7277,7278,7279,7280,7282,7283,7284,7285,7286,7287,7288,7289,7290,7291,7293,7294,7295,7296,7297,7298,7299,7300,7301,7302,7308,7340,7357,7364,7402,7403,7431,7455,7555,8007,8038,8072,8073,8110,8168,8209,8210,8213,8216,8461,8462,8480,232168,328061,499688,499879,499891,499918,499953,499969,499971,500001,500056,500094,502972,502979,502980,502981,503028,503032,503033,503034,503035,503036,503037,503038,503039,503040,503348,503721,503745,503747,503748,503749,503750,503758,504419,504639,504640,504641,504642,504643,505286,505288,505308,505309,505310,505328,505365,505369,505370,505371,505372,505373,505374,505375,505376,505377,505378,505379,505380,505381,505382,505383,505384,505386,505387,505388,505391,505392,505393,505394,505395,505396,505397,505398,505399,505400,505401,505402,505403,505404,505405,505406,505407,505408,505409,505410,505411,505412,505413,505414,505415,505416,505417,505418,505419,505420,505421,505422,505763,505768,505769,505770,505804,543510,543511,543606,543607,543628,543629,543638,543639,543653,543654,543655,543656,543657],"baby_toddler":[537,538,539,540,541,542,543,544,547,548,550,551,552,553,555,560,561,562,563,564,565,566,568,1241,1242,1243,1244,2125,2764,2847,2949,3459,3661,3860,4386,4387,4486,4678,4679,4768,4916,5049,5252,5253,5296,5298,5628,5629,5630,5718,5719,5720,5721,5843,5845,5859,6290,6869,6883,6899,6949,6950,6952,6953,6971,7001,7014,7016,7082,7191,7198,7200,7234,7309,7360,8075,8436,8537,502999,503762,505366,543612,543613,543636,543637,543664,543665],"business_industrial":[111,112,114,131,134,135,137,138,158,361,511,513,976,1470,1475,1556,1624,1645,1795,1813,1827,1837,1898,1906,2047,2072,2155,2187,2227,2349,2389,2473,2496,2723,2808,2907,2928,3002,3230,3273,3477,3803,4036,4055,4061,4070,4072,4075,4096,4116,4122,4127,4131,4133,4140,4151,4155,4160,4181,4215,4217,4231,4244,4245,4255,4276,4283,4285,4290,4297,4306,4310,4326,4329,4335,4336,4350,4364,4379,4435,4474,4555,4556,4557,4558,4632,4664,4665,4742,5097,5098,5099,5100,5101,5102,5104,5167,5168,5169,5170,5171,5172,5173,5174,5310,5591,5602,5830,5831,5832,5833,5853,5863,5864,5865,5884,5892,5893,5894,5895,5896,5897,5898,5899,5900,6275,6280,6281,6303,6490,6491,6517,6714,6764,6786,6972,6975,6987,6988,6990,6991,7063,7085,7088,7089,7128,7218,7240,7241,7242,7261,7262,7263,7303,7322,7323,7324,7325,7353,7393,7407,7437,7468,7497,7498,7499,7500,7522,7531,7553,7565,8025,8026,8059,8119,8120,8121,8130,8155,8269,8274,8278,8490,8532,8533,230913,232166,499696,499708,499858,499897,499927,499935,499946,499961,499997,500057,500086,500114,503006,503011,503722,503724,503767,503768,503769,503771,503772,505670,505808,505821,505824,505825,505828,543544,543545,543546,543547,543548,543647,543648,543670,543671,543672],"cameras_optics":[39,41,42,141,142,143,147,148,149,150,152,153,154,155,156,157,160,161,165,312,362,1548,1611,1622,1695,2007,2096,2234,2394,2475,2490,2516,2520,2543,2600,2625,2627,2650,2698,2728,2804,2815,2829,2911,2926,2969,2987,2999,3029,3035,3056,4024,4040,4136,4164,4274,4368,4416,4432,4441,4638,4639,4640,5280,5282,5283,5284,5346,5402,5429,5431,5432,5479,5499,5532,5542,5543,5545,5588,5937,6307,6308,8174,8535,296246,296247,296248,296249,298420,461567,461568,463625,499976,499998,500037,500104,500107,503016,503017,503018,503019,503020,503726,503735],"food_beverages":[136,412,413,414,415,417,418,420,421,422,423,424,427,428,429,430,431,432,433,434,435,1387,1445,1529,1534,1568,1573,1671,1702,1755,1855,1868,1876,1895,1926,1954,1969,2018,2073,2107,2126,2140,2188,2194,2220,2229,2364,2392,2423,2432,2572,2605,2628,2660,2775,2803,2887,2905,2933,3151,3284,3446,3682,3741,3916,3965,4091,4418,4608,4610,4611,4613,4614,4615,4616,4627,4628,4629,4682,4683,4684,4686,4687,4688,4689,4690,4692,4748,4943,4947,5054,5105,5723,5724,5725,5740,5741,5742,5743,5744,5745,5746,5747,5748,5749,5750,5751,5752,5753,5755,5756,5759,5760,5762,5763,5765,5766,5767,5768,5769,5770,5771,5773,5774,5775,5776,5777,5778,5785,5786,5787,5788,5789,5790,5792,5793,5794,5795,5796,5797,5798,5799,5800,5804,5805,5807,5808,5809,5810,5811,5812,5813,5814,5827,5887,5904,6192,6194,6195,6196,6199,6203,6204,6219,6246,6259,6566,6567,6568,6569,6570,6571,6572,6573,6574,6577,6580,6581,6582,6584,6585,6586,6587,6589,6590,6591,6592,6593,6594,6595,6596,6597,6598,6599,6600,6601,6602,6608,6609,6610,6613,6614,6615,6616,6617,6618,6619,6620,6621,6622,6624,6625,6626,6627,6628,6629,6630,6631,6632,6633,6636,6637,6638,6639,6640,6641,6642,6643,6644,6645,6646,6647,6649,6653,6655,6656,6657,6658,6661,6663,6664,6665,6667,6668,6669,6670,6671,6672,6673,6674,6675,6676,6678,6679,6681,6682,6687,6688,6691,6692,6693,6694,6695,6697,6698,6700,6701,6703,6704,6705,6706,6716,6717,6754,6761,6772,6774,6775,6782,6783,6784,6785,6797,6808,6809,6810,6812,6813,6814,6816,6818,6821,6830,6831,6839,6843,6844,6845,6847,6848,6854,6873,6891,6905,6922,7127,7159,7193,7196,7327,7354,7374,7387,7427,7486,7506,7528,8030,8036,8076,8515,499676,499707,499905,499906,499963,499986,499988,499989,499991,500074,500075,500076,500089,500093,500105,502976,503734,503759,503760,503761,505301,505329,505354,505761,543530,543531,543532,543533,543534,543535,543536,543537,543549,543554,543555,543556,543557,543634,543635,543642,543643,543651,543652],"furniture":[436,438,441,442,443,447,448,450,451,453,456,457,458,460,462,463,464,465,554,558,559,1395,1463,1549,1602,2002,2045,2081,2242,2684,2693,2696,2720,2786,2919,3358,4063,4080,4105,4148,4163,4191,4195,4205,4241,4268,4299,4317,4355,4437,4484,4513,5044,5121,5578,5886,5938,6345,6346,6347,6348,6349,6351,6356,6357,6358,6360,6362,6363,6367,6368,6369,6372,6374,6392,6393,6394,6433,6499,6539,6800,6822,6828,6850,6851,6859,6860,6892,6908,6909,6910,6911,6913,6915,6934,6947,6963,6964,6969,7068,7070,7071,7072,7197,7212,7213,7248,7310,7559,8023,8024,8206,465846,500000,500051,500061,500064,500111,503765,503766,505764],"hardware":[115,119,120,121,122,123,124,125,126,127,128,130,133,338,581,632,635,1167,1169,1171,1174,1179,1180,1181,1182,1184,1185,1186,1187,1188,1191,1193,1194,1195,1196,1198,1201,1202,1203,1205,1206,1207,1215,1216,1217,1218,1219,1220,1221,1225,1235,1236,1238,1300,1305,1318,1319,1352,1354,1356,1361,1367,1374,1390,1391,1407,1413,1425,1439,1450,1454,1458,1459,1465,1469,1479,1489,1492,1508,1514,1519,1533,1539,1540,1555,1563,1584,1603,1632,1636,1640,1644,1648,1663,1667,1668,1673,1687,1694,1698,1699,1723,1732,1735,1739,1746,1749,1753,1771,1774,1779,1785,1787,1788,1799,1809,1810,1816,1819,1821,1824,1832,1841,1850,1862,1865,1866,1869,1870,1897,1910,1919,1921,1923,1932,1935,1952,1958,1963,1974,1979,1991,1994,1995,2006,2008,2015,2021,2028,2030,2032,2053,2055,2058,2062,2063,2068,2077,2080,2088,2093,2170,2171,2174,2181,2192,2195,2198,2202,2203,2206,2208,2212,2216,2230,2238,2243,2251,2257,2273,2274,2277,2282,2305,2330,2337,2343,2345,2359,2376,2377,2380,2406,2408,2410,2411,2413,2416,2447,2454,2456,2463,2465,2466,2474,2478,2481,2485,2486,2570,2611,2629,2634,2665,2691,2710,2726,2729,2757,2766,2792,2795,2817,2826,2835,2851,2878,2886,2909,2972,2996,3031,3053,3210,3224,3240,3280,3281,3300,3470,3494,3501,3516,3517,3582,3594,3602,3609,3629,3650,3673,3706,3725,3744,3745,3797,3919,3932,3944,3974,3980,4022,4031,4074,4081,4132,4199,4294,4325,4340,4419,4468,4469,4487,4506,4544,4633,4634,4658,4659,4672,4696,4697,4698,4699,4700,4709,4714,4715,4716,4728,4754,4755,4756,4757,4758,4759,4789,4919,4931,4988,5048,5077,5119,5142,5371,5487,5508,5515,5526,5533,5556,5557,5571,5587,5592,5627,5646,5665,5666,5828,5873,5927,6191,6292,6295,6297,6298,6343,6375,6378,6446,6458,6459,6461,6471,6488,6501,6503,6549,6556,6557,6732,6769,6770,6795,6799,6806,6807,6832,6833,6841,6868,6876,6887,6904,6907,6928,6938,6939,6940,6943,6965,7004,7019,7020,7030,7053,7055,7056,7057,7062,7064,7065,7066,7077,7086,7087,7092,7112,7130,7136,7140,7183,7244,7270,7271,7275,7326,7345,7346,7358,7369,7370,7394,7415,7416,7439,7446,7470,7472,7484,7503,7504,7515,7556,7557,7562,8067,8112,8113,8115,8116,8117,8118,8258,8270,8275,8276,8277,8320,8470,99338,232167,328062,499697,499768,499770,499772,499773,499859,499860,499873,499874,499876,499886,499887,499888,499893,499932,499933,499947,499949,499958,499966,499970,499981,499982,499985,499999,500030,500043,500049,500054,500055,500058,500088,500090,500096,500097,500098,500099,500100,500101,500102,500103,502973,502975,502977,502978,502983,502984,502986,502992,503007,503727,503728,503729,503730,503731,503737,503738,503739,503740,503741,503742,503743,503744,503764,503770,503773,503774,503775,503776,503777,504634,504635,504636,504637,504638,505300,505305,505315,505318,505319,505320,505323,505324,505325,505364,505368,505802,505810,505812,505831,543575,543576,543577,543578,543579,543689,543703],"health_beauty":[469,471,472,473,474,475,476,477,478,479,481,482,484,485,486,487,488,489,490,491,493,494,495,496,497,500,501,506,508,509,510,515,516,517,518,519,520,521,523,524,525,526,527,528,529,531,532,533,534,567,775,777,1360,1380,1442,1680,1901,2074,2246,2387,2441,2503,2508,2511,2521,2522,2526,2527,2548,2552,2564,2571,2589,2592,2596,2619,2620,2633,2645,2656,2681,2683,2686,2733,2734,2739,2740,2747,2761,2765,2769,2779,2780,2801,2807,2814,2828,2834,2844,2858,2875,2876,2890,2904,2915,2922,2923,2934,2946,2954,2958,2971,2975,2980,2984,2992,3009,3011,3013,3019,3021,3022,3025,3037,3040,3049,3111,3208,3364,3407,3509,3512,3688,3691,3777,3905,4049,4056,4076,4106,4121,4211,4218,4248,4313,4316,4475,4507,4508,4509,4510,4511,4527,4551,4552,4569,4753,4766,4767,4775,4776,4779,4929,4942,5071,5072,5111,5124,5154,5155,5164,5165,5166,5295,5317,5338,5339,5488,5507,5551,5573,5663,5664,5690,5702,5706,5820,5821,5823,5824,5848,5849,5850,5851,5870,5880,5923,5965,5966,5974,5975,5976,5977,5978,5979,5980,5981,6017,6018,6019,6034,6052,6053,6069,6072,6099,6104,6189,6205,6206,6242,6260,6261,6262,6282,6284,6285,6300,6304,6305,6306,6323,6331,6340,6341,6429,6441,6455,6509,6510,6555,6559,6560,6561,6562,6715,6753,6760,6791,6842,6862,6863,6871,6893,6920,6921,6929,6977,7002,7018,7134,7138,7186,7190,7199,7220,7243,7256,7316,7317,7336,7337,7356,7363,7404,7413,7417,7429,7445,7467,7490,7493,7494,7495,7542,8029,8082,8105,8122,8132,8135,8136,8204,8214,8217,8218,8219,8220,8452,8530,8531,8541,8543,233419,233420,352853,499692,499698,499822,499913,499919,499926,499934,499992,500009,500024,500060,500082,500083,500087,502969,502996,502997,505293,505294,505352,505367,505669,505819,505820,505822,543538,543573,543574,543595,543596,543597,543598,543599,543615,543616,543617,543658,543659,543679,543680],"home_garden":[9,11,40,113,359,363,364,365,512,536,569,572,573,574,575,576,577,578,579,580,582,583,584,585,586,587,588,592,594,595,596,597,598,599,600,601,602,603,604,605,606,607,608,609,610,611,613,616,618,619,621,623,624,625,627,628,629,630,631,633,634,636,637,638,639,640,641,642,643,644,645,646,647,648,649,650,651,652,653,654,655,656,657,658,659,660,661,662,663,664,665,666,667,668,669,670,671,672,673,674,675,676,677,679,680,681,683,684,685,686,687,688,689,690,691,693,694,695,696,697,698,699,700,701,702,703,704,706,708,709,710,711,712,714,716,717,718,719,720,721,728,729,730,732,733,734,736,737,738,739,741,743,744,747,748,749,750,751,752,753,755,756,757,759,760,761,762,763,764,765,766,984,985,1015,1017,1223,1226,1302,1306,1334,1388,1434,1436,1444,1471,1496,1530,1541,1546,1557,1599,1626,1639,1647,1659,1679,1684,1700,1709,1744,1794,1817,1835,1871,1874,1934,1962,1967,1985,2034,2044,2060,2147,2161,2164,2169,2175,2204,2218,2221,2247,2249,2250,2301,2310,2313,2314,2334,2344,2363,2365,2367,2370,2371,2374,2418,2422,2425,2431,2446,2507,2524,2530,2535,2540,2541,2547,2549,2608,2610,2612,2613,2621,2626,2631,2639,2644,2649,2672,2675,2677,2690,2694,2700,2706,2712,2713,2742,2751,2754,2755,2763,2784,2794,2796,2802,2809,2810,2832,2839,2843,2849,2857,2860,2862,2865,2869,2882,2885,2901,2918,2920,2921,2927,2939,2944,2947,2948,2951,2956,2962,2974,2976,2981,2982,2985,2988,2991,2994,2997,3006,3017,3061,3071,3072,3080,3082,3086,3091,3103,3110,3120,3124,3144,3156,3173,3175,3177,3181,3185,3196,3202,3206,3221,3239,3248,3256,3258,3262,3268,3293,3294,3307,3311,3319,3329,3330,3337,3340,3347,3348,3355,3373,3381,3382,3385,3388,3402,3410,3419,3421,3427,3430,3435,3443,3450,3456,3467,3473,3475,3479,3489,3491,3498,3521,3522,3523,3526,3553,3561,3568,3573,3586,3591,3597,3610,3616,3620,3633,3644,3667,3684,3685,3686,3696,3699,3703,3708,3713,3722,3723,3730,3750,3768,3780,3798,3800,3802,3809,3819,3828,3831,3835,3838,3840,3841,3844,3845,3846,3848,3850,3855,3862,3873,3890,3898,3914,3939,3941,3954,3956,3988,3992,3999,4000,4005,4009,4015,4026,4077,4082,4085,4126,4143,4161,4171,4201,4203,4214,4220,4222,4233,4237,4247,4257,4292,4295,4322,4332,4334,4343,4358,4360,4366,4372,4375,4420,4421,4423,4424,4427,4452,4453,4454,4456,4459,4482,4483,4485,4490,4491,4495,4500,4501,4502,4503,4515,4516,4517,4519,4520,4521,4522,4528,4529,4530,4532,4539,4546,4548,4559,4560,4562,4563,4564,4565,4566,4567,4630,4636,4641,4642,4643,4644,4645,4646,4647,4650,4651,4653,4654,4655,4656,4657,4660,4661,4662,4663,4667,4670,4671,4674,4675,4677,4705,4706,4707,4708,4717,4718,4720,4721,4722,4726,4735,4740,4741,4746,4762,4763,4764,4765,4770,4771,4777,4786,4788,4918,4932,4971,4972,4973,4974,4975,4976,4977,4978,4979,4980,4981,4982,5042,5056,5057,5059,5060,5065,5066,5075,5076,5078,5080,5084,5085,5089,5090,5103,5109,5110,5113,5128,5134,5135,5138,5139,5140,5141,5143,5156,5157,5158,5159,5160,5251,5286,5287,5289,5291,5292,5294,5318,5340,5349,5359,5362,5363,5364,5370,5491,5493,5494,5504,5521,5537,5546,5558,5559,5570,5577,5590,5600,5601,5604,5609,5631,5632,5633,5642,5647,5654,5670,5671,5672,5694,5704,5705,5707,5708,5714,5716,5825,5826,5835,5836,5837,5847,5866,5867,5875,5876,5885,5910,5911,5912,5913,5922,5928,5930,5989,5990,5991,6049,6051,6070,6071,6073,6086,6094,6095,6105,6106,6107,6108,6173,6240,6254,6255,6256,6257,6258,6263,6264,6265,6266,6267,6272,6273,6274,6278,6279,6317,6318,6322,6324,6325,6328,6333,6334,6336,6342,6381,6387,6388,6408,6411,6412,6413,6415,6419,6421,6422,6424,6425,6426,6427,6428,6434,6436,6437,6439,6449,6456,6457,6474,6478,6479,6480,6481,6487,6492,6497,6516,6518,6522,6523,6524,6526,6530,6531,6532,6534,6535,6541,6542,6543,6547,6548,6554,6563,6603,6709,6723,6726,6727,6737,6740,6741,6746,6747,6749,6751,6756,6757,6758,6762,6763,6765,6766,6767,6771,6773,6787,6788,6789,6792,6819,6834,6838,6840,6858,6878,6879,6880,6881,6882,6888,6897,6912,6927,6935,6936,6944,6945,6946,6956,6957,6958,6967,6974,6986,6993,6994,6995,6996,7006,7008,7029,7052,7058,7075,7091,7093,7107,7108,7109,7110,7111,7113,7118,7119,7121,7131,7137,7139,7149,7165,7168,7169,7170,7171,7172,7173,7176,7177,7184,7187,7206,7214,7226,7227,7238,7245,7247,7255,7265,7320,7328,7329,7330,7331,7332,7333,7334,7335,7338,7339,7351,7355,7365,7380,7382,7399,7400,7401,7406,7419,7420,7421,7422,7423,7424,7426,7436,7444,7447,7457,7462,7485,7496,7502,7509,7510,7514,7523,7527,7537,7540,7550,7552,7561,7563,7564,7568,7569,7570,8006,8012,8016,8020,8031,8032,8033,8034,8039,8042,8043,8046,8051,8052,8053,8058,8071,8087,8090,8106,8114,8161,8485,8487,8488,8489,8493,8522,230911,230912,235920,499673,499674,499693,499767,499804,499805,499865,499872,499880,499881,499885,499892,499894,499907,499908,499921,499922,499923,499924,499930,499931,499937,499948,499955,499960,499962,499990,499996,500003,500004,500007,500016,500025,500033,500034,500039,500042,500044,500045,500050,500063,500065,500066,500078,500079,500080,500081,500085,500115,500121,500122,502966,502989,503000,503005,503010,503725,503736,503751,503756,503757,504633,505285,505287,505292,505312,505316,505321,505322,505326,505327,505666,505667,505765,505803,505806,505809,505814,505815,505826,505827,505832,543558,543559,543560,543561,543562,543600,543601,543602,543603,543631,543632,543633,543649,543650,543677,543678,543687],"luggage_bags":[100,101,103,104,105,106,107,108,110,549,5181,5608,5620,5650,5651,5652,6553,6919,7521,499691,502974,503014],"media":[783,784,839,855,886,887,5037,5038,5039,5040,5041,5860,5861,7516,499821,499866,499995,543522,543523,543524,543525,543526,543527,543528,543529,543539,543540,543541,543542,543543],"office_supplies":[93,333,337,922,923,925,926,927,928,930,932,934,935,936,938,939,941,943,944,947,948,949,950,952,953,954,955,956,957,958,959,960,961,962,963,964,965,966,967,968,969,970,971,973,974,975,977,978,979,980,981,982,1513,1625,1627,1708,1803,1836,1996,2014,2139,2207,2263,2401,2435,2591,2623,2636,2658,2674,2689,2883,2986,3026,3062,3457,3871,4086,4117,4137,4154,4182,4183,4200,4212,4303,4312,4341,4377,4465,4470,4471,4472,4492,4499,4752,4941,5070,5264,5502,5531,5829,5918,5919,5997,6065,6066,6067,6068,6171,6174,6175,6176,6177,6178,6179,6180,6181,6182,6190,6319,6373,6404,6462,6467,6486,6519,6520,6521,6779,6884,6885,6930,6962,7080,7117,7525,7526,8015,8078,8499,499864,503746,505805,505830,543517,543518,543519,543520,543521,543608,543609,543618,543619,543620,543640,543641,543660,543661,543662,543663,543666,543667,543675,543676,543688],"religious_ceremonial":[97,1949,3923,5455,5456,5457,5605,5606,5607,7120,328060,499711,503723],"software":[313,315,317,318,319,321,1279,2065,2092,3283,4949,4950,4951,4952,4953,4954,5032,5034,5035,5036,5096,5127,5299,5300,5301,5302,5303,5304,5935,6027,6028,6029,7225,8022,500046],"sporting_goods":[988,989,990,992,993,994,995,996,997,999,1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1011,1013,1014,1016,1019,1020,1021,1022,1023,1025,1026,1027,1028,1029,1030,1031,1033,1034,1037,1041,1043,1044,1045,1046,1047,1049,1057,1058,1059,1060,1062,1065,1068,1070,1076,1077,1078,1081,1082,1083,1087,1089,1092,1093,1094,1097,1098,1105,1110,1111,1112,1113,1114,1115,1116,1117,1120,1124,1127,1128,1129,1135,1136,1137,1138,1139,1140,1141,1142,1143,1144,1145,1146,1147,1148,1157,1158,1161,1162,1163,1164,1166,1491,1754,2210,2443,2512,2614,2756,2837,2966,3001,3057,3059,3060,3063,3064,3067,3070,3073,3077,3084,3089,3090,3093,3096,3101,3105,3106,3107,3109,3113,3116,3118,3119,3123,3125,3126,3127,3132,3135,3136,3139,3141,3148,3149,3152,3164,3170,3182,3183,3187,3190,3192,3195,3201,3204,3211,3214,3216,3217,3218,3219,3222,3227,3234,3235,3241,3243,3244,3245,3246,3247,3250,3257,3260,3261,3265,3266,3269,3271,3272,3276,3282,3285,3289,3291,3292,3295,3297,3304,3305,3314,3320,3322,3327,3331,3332,3334,3336,3339,3341,3343,3345,3350,3352,3353,3354,3359,3360,3363,3366,3368,3369,3370,3375,3376,3389,3390,3403,3405,3406,3408,3411,3413,3418,3423,3426,3428,3438,3442,3445,3454,3469,3476,3478,3484,3487,3488,3492,3495,3497,3505,3508,3510,3518,3524,3525,3528,3531,3533,3535,3536,3538,3542,3543,3544,3546,3547,3548,3550,3558,3559,3565,3574,3575,3578,3579,3583,3595,3596,3603,3614,3615,3618,3621,3622,3623,3624,3626,3631,3634,3636,3637,3638,3639,3640,3641,3642,3649,3651,3652,3654,3656,3658,3668,3669,3670,3671,3674,3678,3679,3689,3690,3695,3698,3707,3714,3715,3717,3719,3720,3738,3740,3746,3747,3748,3754,3755,3756,3757,3761,3762,3766,3770,3772,3773,3774,3778,3779,3783,3785,3787,3788,3789,3790,3791,3794,3801,3807,3808,3810,3811,3815,3817,3821,3825,3827,3829,3839,3847,3849,3858,3859,3864,3868,3869,3870,3877,3878,3879,3880,3881,3883,3894,3900,3906,3907,3908,3910,3922,3925,3937,3938,3950,3953,3957,3961,3964,3970,3971,3973,3982,3983,3985,3987,3993,3996,3997,3998,4002,4008,4018,4019,4020,4021,4023,4043,4050,4089,4095,4145,4192,4194,4254,4282,4327,4451,4466,4467,4525,4537,4571,4572,4574,4575,4576,4577,4582,4583,4585,4586,4587,4588,4589,4590,4591,4592,4593,4594,4595,4596,4597,4598,4599,4600,4601,4602,4603,4605,4669,4676,4785,4926,4927,5025,5050,5088,5107,5312,5319,5394,5399,5400,5401,5406,5540,5569,5579,5580,5581,5582,5583,5584,5593,5594,5635,5636,5655,5656,5657,5658,5693,5842,5869,5877,5879,5881,5917,5998,6048,6055,6062,6063,6064,6074,6076,6077,6078,6080,6097,6103,6286,6287,6288,6296,6301,6302,6312,6314,6330,6337,6338,6344,6386,6440,6442,6445,6452,6473,6495,6496,6506,6511,6512,6513,6514,6515,6550,6708,6729,6730,6731,6734,6739,6743,6748,6750,6781,6852,6857,6864,6867,6898,6914,6942,6960,6992,7000,7010,7011,7012,7059,7060,7061,7104,7116,7125,7129,7154,7156,7157,7158,7174,7178,7215,7216,7217,7221,7222,7223,7224,7251,7314,7342,7343,7344,7373,7375,7376,7377,7397,7430,7433,7434,7435,7448,7449,7451,7452,7453,7459,7460,7461,7474,7475,7476,7477,7478,7479,7480,7481,7482,7518,7538,7539,7558,7789,8005,8011,8044,8061,8062,8064,8065,8066,8074,8077,8079,8080,8081,8083,8092,8093,8094,8107,8108,8109,8172,8173,8203,8208,8215,8222,8239,8272,8273,8319,8471,8505,8514,8528,234670,234671,237166,326122,355576,499680,499681,499684,499685,499687,499694,499699,499700,499701,499702,499703,499709,499710,499713,499715,499716,499717,499718,499719,499720,499721,499722,499723,499724,499725,499726,499727,499729,499730,499731,499732,499733,499734,499735,499736,499737,499738,499739,499740,499741,499742,499744,499745,499746,499747,499751,499755,499756,499757,499759,499760,499761,499769,499771,499775,499776,499778,499779,499780,499781,499782,499783,499784,499785,499786,499787,499788,499789,499790,499791,499792,499793,499794,499795,499796,499797,499798,499799,499800,499801,499802,499803,499811,499813,499814,499815,499816,499817,499818,499819,499820,499823,499824,499825,499826,499830,499831,499832,499833,499834,499835,499836,499837,499838,499839,499840,499841,499842,499844,499845,499846,499847,499848,499849,499850,499861,499867,499868,499869,499870,499871,499875,499877,499882,499883,499884,499890,499903,499904,499912,499915,499942,499951,499952,499959,499964,499975,499978,499993,499994,500028,500029,500053,500067,500092,500109,502970,502993,502994,503009,503752,503753,503763,505291,505296,505302,505317,505330,505668,505772,505813,505817,543610,543611],"toys_games":[1239,1246,1247,1249,1251,1253,1254,1255,1257,1258,1259,1261,1262,1264,1266,1268,1738,1863,2497,2499,2505,2546,2618,2724,2743,2753,2778,2799,2867,2953,3074,3079,3088,3129,3163,3166,3172,3199,3207,3212,3215,3226,3229,3252,3263,3287,3288,3296,3298,3301,3371,3378,3441,3444,3460,3466,3474,3500,3506,3532,3534,3551,3552,3554,3556,3562,3584,3589,3590,3601,3617,3625,3627,3659,3665,3675,3677,3680,3731,3733,3749,3751,3776,3782,3792,3793,3805,3867,3874,3909,3911,3928,3929,3943,3948,3966,4004,4011,4167,4177,4216,4352,4554,4648,5152,5153,5403,5524,5529,5872,5968,5969,5970,5971,6037,6038,6054,6056,6057,6058,6059,6269,6270,6271,6329,6379,6396,6397,6407,6450,6464,6465,6466,6725,6794,6853,7081,7090,7114,7148,7202,7219,7311,7312,7366,7368,7371,7383,7384,7411,7412,7425,7473,7519,8021,8127,8128,8129,8295,8472,8529,499712,499938,499965,500005,500015,500095,500113,505284,505818,543622,543623,543624,543690],"vehicles_parts":[888,891,894,895,899,908,911,913,916,919,920,1122,1125,1130,1132,1133,1267,1802,2110,2248,2290,2494,2495,2513,2517,2528,2534,2550,2556,2582,2588,2590,2635,2641,2642,2643,2647,2652,2667,2688,2699,2704,2719,2722,2727,2735,2750,2768,2770,2788,2789,2805,2820,2833,2836,2846,2879,2881,2894,2895,2916,2932,2935,2943,2977,2989,3018,3020,3024,3044,3051,3087,3095,3097,3143,3189,3232,3277,3308,3309,3315,3318,3321,3326,3362,3391,3395,3400,3415,3436,3452,3463,3472,3480,3507,3540,3549,3566,3572,3606,3619,3648,3655,3663,3718,3743,3806,3812,3866,3892,3899,3931,3955,3968,3977,3995,4027,4037,4044,4240,4243,5068,5106,5438,5512,5525,5547,5572,5613,5614,5644,5908,5959,5960,5961,5962,5963,5994,5995,6041,6042,6043,6044,6046,6047,6083,6084,6088,6090,6091,6093,6293,6454,6482,6493,6744,6966,6968,7022,7031,7115,7122,7252,7253,7414,7532,8086,8137,8142,8144,8145,8147,8202,8227,8228,8231,8232,8233,8234,8235,8236,8237,8238,8259,8260,8261,8298,8301,8302,8303,8304,8305,8306,8308,8309,8310,8311,8312,8313,8314,8316,8378,8445,8446,8447,8448,8449,8450,8463,8464,8469,8475,8476,8477,8478,8483,8506,8507,8526,8534,235921,326120,362737,362738,499766,499774,499929,500077,503031,505766]}}

// ---- taxonomy.js
// Product categories, shop-neutral. A person's permission speaks ZADA's small policy vocabulary (alcohol, tobacco,
// weapons, …); shops speak whatever taxonomy their platform uses. UCP's catalog carries each product's categories as
// { value, taxonomy } with well-known taxonomies `google_product_category`, `shopify` and `merchant`
// (ucp.dev …/schemas/shopping/types/category.json). This maps those onto the policy vocabulary:
//
//   a policy group  — the category sits under one of that group's branches (taxonomy-data.js, generated)
//   'other'         — a recognised taxonomy category that is in no policy group
//   'undeclared'    — nothing usable: no categories, free text we cannot place, or the taxonomy's "Uncategorized"
//
// 'undeclared' is an ordinary category for the scope check: a person who wants unknown goods refused blocks it.
// Policy groups come in two kinds (taxonomy-data.js): restricted goods (alcohol, weapons, …; "never buy") and, since
// rules version 2 (19 Oct 2026), ordinary goods (footwear, clothing, home & garden, …; "only buy"). Restricted always wins.
// Version 1 knew only the restricted groups; its answer is version 2's with every goods group read as 'other'.
// The declaration is the SHOP's; this only translates it. A shop that mislabels its goods is not caught here.


export const CATEGORY_OTHER = 'other'
export const CATEGORY_UNDECLARED = 'undeclared'
const TX_GROUPS = Object.keys(TAXONOMY_DATA.paths) // precedence order
export const TAXONOMY_RULES_VERSION = TAXONOMY_DATA.versions.zada
const TX_GOODS = TAXONOMY_DATA.goods
const txUnder = (path, root) => path === root || path.startsWith(`${root} > `)
const txTidyPath = (s) => s.split('>').map((x) => x.trim()).filter(Boolean).join(' > ')

// One declared category → a policy group, 'other', or null (cannot be placed).
function txPlace(value, taxonomy) {
  const v = String(value ?? '').trim()
  if (!v) return null
  const shopifyId = v.match(/^(?:gid:\/\/shopify\/TaxonomyCategory\/)?([a-z]{2}(?:-\d+)*)$/)?.[1]
  if (shopifyId && taxonomy !== 'google_product_category') {
    if (shopifyId === 'na') return null // Shopify's "Uncategorized"
    return TX_GROUPS.find((g) => TAXONOMY_DATA.shopify[g].some((r) => shopifyId === r || shopifyId.startsWith(`${r}-`))) ?? CATEGORY_OTHER
  }
  if (/^\d+$/.test(v) && taxonomy !== 'shopify') {
    if (taxonomy !== 'google_product_category') return null // a bare number from an unnamed taxonomy means nothing to us
    return TX_GROUPS.find((g) => TAXONOMY_DATA.google_product_category[g].includes(Number(v))) ?? CATEGORY_OTHER
  }
  // A path ("Food, Beverages & Tobacco > Tobacco Products"): both public taxonomies share these branch names. A path
  // outside the policy branches counts as recognised only when the shop says which public taxonomy it is from.
  const path = txTidyPath(v)
  const group = TX_GROUPS.find((g) => TAXONOMY_DATA.paths[g].some((r) => txUnder(path, r)))
  if (group) return group
  return taxonomy === 'shopify' || taxonomy === 'google_product_category' ? CATEGORY_OTHER : null
}

// A product's declared categories → { category, declared }. A policy group wins over 'other', by precedence.
// `rules`: the ZADA rules version to place them under (default: the current one); 1 reproduces checkouts placed before
// the goods groups existed.
export function policyCategory(categories, { rules = TAXONOMY_RULES_VERSION } = {}) {
  const declared = (Array.isArray(categories) ? categories : []).filter((c) => c && typeof c.value === 'string' && c.value)
    .slice(0, 8).map((c) => ({ value: c.value.slice(0, 200), ...(typeof c.taxonomy === 'string' ? { taxonomy: c.taxonomy.slice(0, 40) } : {}) }))
  const placed = declared.map((c) => txPlace(c.value, c.taxonomy)).filter(Boolean)
  const category = TX_GROUPS.find((g) => placed.includes(g)) ?? (placed.length ? CATEGORY_OTHER : CATEGORY_UNDECLARED)
  if (rules !== 1 && rules !== TAXONOMY_RULES_VERSION) throw new Error(`unknown taxonomy rules version ${rules}`)
  return { category: rules === 1 && TX_GOODS.includes(category) ? CATEGORY_OTHER : category, declared }
}
export const TAXONOMY_VERSIONS = TAXONOMY_DATA.versions

// ---- ucp.js
// UCP (Universal Commerce Protocol, release 2026-08-25) checkout signing + AP2 (v0.2) mandates — the parts ZADA
// and its demo merchant need. Shared by the merchant (signs checkouts, verifies mandates), the ZADA service / platform
// (verifies the merchant, issues mandates) and the offline verifier (treats a signed checkout as the merchant's cart).
//
//   Merchant authorization (UCP AP2 extension): a DETACHED JWS `<header>..<signature>` over the JCS-canonical checkout
//     WITHOUT its `ap2` member; header { alg: ES256, kid }. The ATTACHED form of the same signature (the payload put back)
//     is AP2's `checkout_jwt`: "the merchant-signed JWT of the Checkout payload".
//   Checkout mandate (AP2 `mandate.checkout.1`): SD-JWT; `checkout_jwt` a disclosure, `checkout_hash` =
//     base64url(sha-256(checkout_jwt)). Signed here by the platform provider's key (UCP "Trusted Platform Provider"),
//     published in the platform's UCP profile `keys[]`.
//   Payment mandate (AP2 `mandate.payment.1`): `transaction_id` = the same checkout hash, `payee`, `payment_amount`,
//     `payment_instrument`. Placed in `payment.instruments[].credential.token`.
// canonicalize() in encoding.js is JCS (RFC 8785) for integer-only JSON; UCP amounts are integer minor units.






export const UCP_VERSION = '2026-08-25'
export const UCP_CHECKOUT_CAP = 'dev.ucp.shopping.checkout'
export const UCP_AP2_CAP = 'dev.ucp.common.payment.ap2_mandate'
export const AP2_CHECKOUT_VCT = 'mandate.checkout.1'
export const AP2_PAYMENT_VCT = 'mandate.payment.1'

const ucpWithoutAp2 = (checkout) => { const { ap2, ...rest } = checkout; return rest }
const ucpHeader = (kid) => b64uEncode(utf8(JSON.stringify({ alg: 'ES256', kid })))

// The business signs the checkout it returns. Returns the checkout with ap2.merchant_authorization set.
export async function signCheckout(checkout, privateKey, kid) {
  const h = ucpHeader(kid), p = b64uEncode(utf8(canonicalize(ucpWithoutAp2(checkout))))
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, utf8(`${h}.${p}`)))
  return { ...checkout, ap2: { ...(checkout.ap2 ?? {}), merchant_authorization: `${h}..${b64uEncode(sig)}` } }
}
// AP2's checkout_jwt: the merchant's detached signature with the canonical payload put back in.
export function checkoutJwtOf(checkout) {
  const ma = checkout?.ap2?.merchant_authorization
  if (typeof ma !== 'string' || !/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/.test(ma)) throw new Error('merchant_authorization_missing')
  const [h, , s] = ma.split('.')
  return `${h}.${b64uEncode(utf8(canonicalize(ucpWithoutAp2(checkout))))}.${s}`
}
// Verify a checkout_jwt with the business's public key → { header, checkout } (checkout without ap2).
export async function verifyCheckoutJwt(checkoutJwt, jwk) {
  const { header, payload } = await verifyJws(checkoutJwt, await importPublicJwk(jwk), 'merchant authorization')
  return { header, checkout: payload }
}
export const checkoutHash = (checkoutJwt) => sha256B64u(checkoutJwt)

// ON ACCOUNT (27 Nov 2026). A shop that books a checkout on a company account it holds says so in what it signs: its
// payment handler for ZADA offers one instrument, { type: 'organisation_account', account }, instead of a card. The
// platform then sends the checkout mandate and no payment (payment.mode 'buyer_pays'), and the shop puts the order on
// that account's monthly invoice. Returns { account } for such a checkout, else null (a card, or nothing said).
export const UCP_ON_ACCOUNT = 'organisation_account'
export function ucpOnAccount(checkout, handler = 'io.zada.agent') {
  const hs = checkout?.ucp?.payment_handlers?.[handler]
  const inst = (Array.isArray(hs) ? hs : []).flatMap((h) => (Array.isArray(h?.available_instruments) ? h.available_instruments : []))
  if (!inst.length || !inst.every((i) => i?.type === UCP_ON_ACCOUNT)) return null
  return { account: typeof inst[0].account === 'string' ? inst[0].account.slice(0, 80) : null }
}

// A UCP checkout, read as ZADA's internal cart (what the mandate check and the offline verifier reason about).
// Kestrel signs `brand` and `category` inside each item: extension fields (the UCP item schema is open), not UCP core.
// A shop that signs its items' DECLARED categories (UCP `categories`: { value, taxonomy }, as its catalog publishes
// them) is read through the same policy mapper as a witnessed checkout: the policy group (or 'other' / 'undeclared')
// becomes the item's category and the declaration travels with it, so "no alcohol" means the same at every shop.
// `rules`: the taxonomy rules version to place declared categories under (taxonomy.js); undefined = the current one.
// FEES (10 Nov 2026). A checkout's totals[] carries more than items: fulfillment (shipping), tax, fees, discounts. Read
// as ZADA's fee lines { type, amount } (discounts negative), so total = Σ items + Σ fees holds and a record names what
// the person paid beyond the goods. Whatever the shop's total holds beyond the lines it names is an `adjustment`, never
// silently dropped. UCP total types: items_base_amount, items_discount, subtotal, discount, fulfillment, tax, fee, total.
const UCP_FEE_TYPES = { fulfillment: 'shipping', shipping: 'shipping', tax: 'tax', fee: 'fee', duty: 'duty', discount: 'discount', items_discount: 'discount' }
export function ucpFees(checkout, itemsSum) {
  const totals = Array.isArray(checkout?.totals) ? checkout.totals : []
  const fees = []
  for (const t of totals) {
    const type = UCP_FEE_TYPES[String(t?.type ?? '')]
    if (!type || !Number.isSafeInteger(t.amount) || t.amount === 0) continue
    fees.push({ type, amount: type === 'discount' ? -Math.abs(t.amount) : t.amount, ...(typeof t.display_text === 'string' && t.display_text.trim() ? { label: t.display_text.trim().slice(0, 80) } : {}) })
  }
  const total = totals.find((t) => t?.type === 'total')?.amount
  if (Number.isSafeInteger(total) && Number.isSafeInteger(itemsSum)) {
    const rest = total - itemsSum - fees.reduce((n, f) => n + f.amount, 0)
    if (rest !== 0) fees.push({ type: 'adjustment', amount: rest })
  }
  return fees
}
// The seller of one line, where a checkout names one (multi-seller carts: UCP proposals name the seller per item).
const ucpLineSeller = (li) => { const s = li?.seller ?? li?.item?.seller; const id = s && typeof s === 'object' ? (s.id ?? s.name) : s; return typeof id === 'string' && id.trim() ? id.trim().slice(0, 120) : null }
export function ucpCheckoutAsCart(checkout, kid, rules) {
  if (checkout?.status !== 'ready_for_complete') throw new Error(`checkout is "${checkout?.status}", not ready_for_complete`)
  if (!Array.isArray(checkout.line_items) || !checkout.line_items.length) throw new Error('checkout has no line items')
  const total = (checkout.totals ?? []).find((t) => t.type === 'total')?.amount
  const exp = Math.floor(Date.parse(checkout.expires_at) / 1000)
  if (!Number.isFinite(exp)) throw new Error('checkout has no expires_at')
  const items = checkout.line_items.map((li) => {
    const pc = Array.isArray(li.item?.categories) ? policyCategory(li.item.categories, rules === undefined ? undefined : { rules }) : null
    const seller = ucpLineSeller(li)
    return { sku: li.item?.id, name: li.item?.title, brand: li.item?.brand ?? null, category: pc ? pc.category : li.item?.category, ...(pc ? { declared: pc.declared } : {}), qty: li.quantity, unit_price: li.item?.price, ...(seller ? { seller } : {}) }
  })
  const fees = ucpFees(checkout, items.reduce((n, i) => n + (Number.isSafeInteger(i.qty) && Number.isSafeInteger(i.unit_price) ? i.qty * i.unit_price : 0), 0))
  return { cart_id: checkout.id, merchant: kid, currency: checkout.currency, total, exp, items, ...(fees.length ? { fees } : {}), ...(checkout.refund_policy !== undefined ? { refund_policy: checkout.refund_policy } : {}) }
}

// The SPECIFICS of a checkout (6 Nov 2026): what a dispute turns on — each line's SKU, item, variant, quantity and unit
// price, the seller, the total, the return terms. The same shape is cut from the checkout the holder approved (through
// the signed cart, cart.js purchaseSpecifics) and from the order the shop completed, so the two can be compared field by
// field. Works on any checkout status (a completed order has status 'completed'). `variant` is the item's own
// `variant` (Kestrel), else `variant_title` / `option` as other shops name it; `return_terms` is the checkout's
// `return_terms` text, else the URL of its return/refund policy link; null when the shop states none.
const ucpText = (v, max = 400) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null)
export function ucpReturnTerms(checkout) {
  const t = ucpText(checkout?.return_terms)
  if (t) return t
  const link = (Array.isArray(checkout?.links) ? checkout.links : []).find((l) => /^(return|returns|refund)_policy$/.test(String(l?.type ?? '')))
  return ucpText(link?.url) ?? null
}
export function ucpCheckoutSpecifics(checkout, seller) {
  if (!Array.isArray(checkout?.line_items) || !checkout.line_items.length) throw new Error('checkout has no line items')
  const total = (checkout.totals ?? []).find((t) => t.type === 'total')?.amount
  const lines = checkout.line_items.map((li) => { const seller = ucpLineSeller(li); return { sku: String(li.item?.id ?? ''), item: ucpText(li.item?.title, 200) ?? '', variant: ucpText(li.item?.variant ?? li.item?.variant_title ?? li.item?.option, 120),
      qty: Number.isSafeInteger(li.quantity) ? li.quantity : null, unit_price: Number.isSafeInteger(li.item?.price) ? li.item.price : null, ...(seller ? { seller } : {}) } })
  const refund = statedRefund(checkout.refund_policy) // 22 Nov 2026: an extension field, like return_terms; named only when stated
  // v2 (10 Nov 2026): the fees beyond the goods (shipping, tax, discounts), and the seller per line where the shop names one
  return { v: 2, seller: String(seller), checkout_id: String(checkout.id ?? ''), currency: String(checkout.currency ?? ''), total: Number.isSafeInteger(total) ? total : null, return_terms: ucpReturnTerms(checkout), ...(refund ? { refund } : {}),
    fees: ucpFees(checkout, lines.reduce((n, l) => n + (Number.isSafeInteger(l.qty) && Number.isSafeInteger(l.unit_price) ? l.qty * l.unit_price : 0), 0)), lines }
}

// ── AP2 mandates, issued by the platform provider (ZADA) after its own policy decision.
// offer_id / terms_hash / display_hash (6 Nov 2026): the slots the Personal Agent Protocol payments thread (#61 rev. 2,
// #65) binds a FINANCING offer with — which offer, the hash of its terms, the hash of what was displayed. ZADA signs them
// into both mandates so a verifier can see they were bound; null means there was no financing offer in this purchase.
export const OFFER_CLAIMS = Object.freeze({ offer_id: null, terms_hash: null, display_hash: null })
// KEY BINDING + REPLAY (10 Nov 2026). Every mandate carries a `jti` (a merchant keeps the ones it has honoured) and,
// when a binding key is given, `cnf.jwk`: the agent's key, the same key the holder's L2 delegation names and that signed
// the intent. The platform then binds the mandate to one presentation (bindMandate → SD-JWT+kb): a kb+jwt by that key
// over the presented bytes, with `aud` = the payee and `nonce` = the checkout hash. A merchant verifies the binding
// (verifyMandate with aud + nonce) and refuses a jti it has already honoured. This is the shape UCP #916 verifies at
// the credential provider and what AP2 #346 (a closed mandate redeemed twice) asks for.
const newJti = () => b64uEncode(crypto.getRandomValues(new Uint8Array(16)))
const ucpPubJwk = (j) => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y })
export const bindMandate = (compact, { privateKey, aud, nonce, now }) => addKeyBinding(compact, { nonce, aud, iat: now, privateKey })
export async function issueCheckoutMandate({ checkoutJwt, privateKey, kid, iss, now, ttl = 600, claims = {}, bindingJwk = null }) {
  return issueSdJwt({ header: { alg: 'ES256', typ: 'dc+sd-jwt', kid }, privateKey,
    plainClaims: { iss, vct: AP2_CHECKOUT_VCT, checkout_hash: await checkoutHash(checkoutJwt), iat: now, exp: now + ttl, jti: newJti(), ...(bindingJwk ? { cnf: { jwk: ucpPubJwk(bindingJwk) } } : {}), ...OFFER_CLAIMS, ...claims },
    sdClaims: { checkout_jwt: checkoutJwt } })
}
export async function issuePaymentMandate({ checkoutJwt, payee, amount, currency, instrument, privateKey, kid, iss, now, ttl = 600, claims = {}, bindingJwk = null }) {
  return issueSdJwt({ header: { alg: 'ES256', typ: 'dc+sd-jwt', kid }, privateKey,
    plainClaims: { iss, vct: AP2_PAYMENT_VCT, transaction_id: await checkoutHash(checkoutJwt), payee, payment_amount: { amount, currency }, payment_instrument: instrument, iat: now, exp: now + ttl, jti: newJti(), ...(bindingJwk ? { cnf: { jwk: ucpPubJwk(bindingJwk) } } : {}), ...OFFER_CLAIMS, ...claims } })
}
// Verify an AP2 mandate against a platform's published keys (a JWK Set, as in a UCP profile's keys[]).
// Throws Error whose message is the UCP AP2 error code. `iss`: the platform the merchant resolved the keys for; `aud` /
// `nonce`: what a key-bound mandate must be presented to and for (the merchant's id, the current checkout's hash). A
// mandate that names a binding key (cnf) must come key-bound; one without (older platforms) is checked as before.
export async function verifyMandate(compact, keys, { vct, now, iss = null, aud = null, nonce = null }) {
  let split
  try { split = splitSdJwt(String(compact)) } catch { throw new Error('mandate_invalid_signature') }
  let header
  try { header = JSON.parse(fromUtf8(b64uDecode(split.issuerJwt.split('.')[0]))) } catch { throw new Error('mandate_invalid_signature') }
  const jwk = (keys ?? []).find((k) => k.kid === header.kid)
  if (!jwk) throw new Error('agent_missing_key')
  try { await verifyJws(split.issuerJwt, await importPublicJwk(jwk), 'mandate') } catch { throw new Error('mandate_invalid_signature') }
  let claims
  try { claims = await resolveClaims(compact) } catch { throw new Error('mandate_invalid_signature') }
  if (claims.vct !== vct) throw new Error('mandate_scope_mismatch')
  if (!Number.isSafeInteger(claims.exp) || claims.exp < now) throw new Error('mandate_expired')
  if (iss !== null && claims.iss !== iss) throw new Error('mandate_invalid_signature') // signed by a listed key, but not as the platform that was resolved
  if (claims.cnf?.jwk) {
    if (!split.kbJwt) throw new Error('mandate_invalid_signature') // names a binding key but was presented without the key's signature
    let kb
    try { kb = await verifyJws(split.kbJwt, await importPublicJwk(ucpPubJwk(claims.cnf.jwk)), 'mandate key binding') } catch { throw new Error('mandate_invalid_signature') }
    if (kb.header.typ !== 'kb+jwt' || kb.payload.sd_hash !== (await sha256B64u(presentedPart(String(compact))))) throw new Error('mandate_invalid_signature')
    if (!Number.isSafeInteger(kb.payload.iat) || Math.abs(now - kb.payload.iat) > 600) throw new Error('mandate_expired')
    if (aud !== null && kb.payload.aud !== aud) throw new Error('mandate_scope_mismatch') // presented to someone else
    if (nonce !== null && kb.payload.nonce !== nonce) throw new Error('mandate_scope_mismatch') // presented for another checkout
  }
  return claims
}

// ---- vi.js
// Mastercard Verifiable Intent chains (github.com/agent-intent/verifiable-intent v0.1.0 @356c296, read 1 Oct 2026:
// src/verifiable_intent/verification/chain.py, integrity.py, constraint_checker.py). Ported rule for rule; where we
// differ it says so. Every check has an id so the ledger can show what was proven.
//   L1   sd+jwt, signed by the card network/issuer; vct https://credentials.mastercard.com/card; cnf.jwk = the user's key.
//   L2   signed by the user; sd_hash = hash of L1 as presented. delegate_payload = [{"...": hash}] pointing at mandate
//        disclosures ([salt, value]): IMMEDIATE = final mandate.checkout.1 + mandate.payment.1 (typ kb-sd-jwt);
//        AUTONOMOUS = open mandate.checkout.open.1 + mandate.payment.open.1 carrying cnf.jwk = the agent key
//        (typ kb-sd-jwt+kb). Merchants and items inside constraints are themselves {"...": hash} references.
//   L3a  (payment, for the network) and L3b (checkout, for the merchant), both typ kb-sd-jwt, signed by the agent; each
//        sd_hash binds to the L2 view its recipient saw (L2 issuer JWT + the disclosures routed to it).
// Trust: only rootKeys make a chain ok; referenceKeys (e.g. the example issuer key) check it end to end but leave it
// untrusted — the same rule as AMP.



export const VI_FORMAT = 'vi'
const VI_L1_VCT = 'https://credentials.mastercard.com/card'
const VI_CO_OPEN = 'mandate.checkout.open.1', VI_PAY_OPEN = 'mandate.payment.open.1'
const VI_CO_FINAL = 'mandate.checkout.1', VI_PAY_FINAL = 'mandate.payment.1'
const VI_KNOWN_CONSTRAINTS = new Set(['mandate.checkout.allowed_merchants', 'mandate.checkout.line_items', 'mandate.payment.allowed_payees',
  'mandate.payment.amount_range', 'mandate.payment.reference', 'mandate.payment.budget', 'mandate.payment.recurrence', 'mandate.payment.agent_recurrence'])

export const viHash = async (s) => b64uEncode(await sha256(utf8(s))) // B64U(SHA-256(ASCII(s)))
const viDecode = (s) => JSON.parse(fromUtf8(b64uDecode(s)))
const viObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const viStr = (v) => typeof v === 'string' && v.trim() !== ''
const viInt = (v) => Number.isSafeInteger(v)

function viSplit(serialized, name) {
  if (typeof serialized !== 'string' || !serialized.includes('~')) throw new Error(`${name} is not an SD-JWT (no ~)`)
  const [jwt, ...rest] = serialized.split('~')
  let header, payload
  try { header = viDecode(jwt.split('.')[0]); payload = viDecode(jwt.split('.')[1]) } catch { throw new Error(`${name} is not a JWS`) }
  if (!viObj(payload)) throw new Error(`${name} payload must be a JSON object`)
  return { jwt, header, payload, disclosures: rest.filter(Boolean) }
}
async function viVerifySig(layer, jwk, name) {
  try { await verifyJws(layer.jwt, await importPublicJwk(jwk), `${name} signature`) } catch { throw new Error(`${name} signature verification failed`) }
}
function viHeader(h, name, typ) {
  if (!viObj(h) || h.alg !== 'ES256') throw new Error(`${name} header alg must be ES256`)
  if (h.typ !== typ) throw new Error(`${name} header typ must be '${typ}', got '${h.typ}'`)
}
function viTimes(p, name, now, skew) {
  const bad = (v) => typeof v === 'boolean' || typeof v !== 'number' || !Number.isFinite(v)
  if (p.exp != null && (bad(p.exp) || now > p.exp + skew)) throw new Error(`${name} expired (exp ${p.exp})`)
  if (p.iat != null && (bad(p.iat) || p.iat > now + skew)) throw new Error(`${name} iat is in the future (${p.iat})`)
  if (p._sd_alg != null && p._sd_alg !== 'sha-256') throw new Error(`${name} _sd_alg must be sha-256`)
}
// Claims with disclosures applied, as the reference does: named disclosures bound in _sd become claims; delegate_payload
// {"...": hash} entries are replaced by the disclosed value. Plus a hash → value map for nested references.
async function viResolve(layer) {
  const out = { ...layer.payload }, byHash = new Map(), sd = new Set(Array.isArray(layer.payload._sd) ? layer.payload._sd : [])
  for (const d of layer.disclosures) {
    let v; try { v = viDecode(d) } catch { throw new Error('a disclosure is not base64url JSON') }
    if (!Array.isArray(v) || (v.length !== 2 && v.length !== 3)) throw new Error('a disclosure is not [salt, value] or [salt, name, value]')
    const h = await viHash(d)
    byHash.set(h, { str: d, value: v.at(-1) })
    if (v.length === 3 && sd.has(h)) out[v[1]] = v[2]
  }
  if (Array.isArray(out.delegate_payload)) out.delegate_payload = out.delegate_payload.map((it) => (viObj(it) && '...' in it && byHash.has(it['...']) ? byHash.get(it['...']).value : it))
  return { claims: out, byHash }
}
const viCnf = (m) => (viObj(m?.cnf) && viObj(m.cnf.jwk) && Object.keys(m.cnf.jwk).length ? m.cnf.jwk : null)
const viPublic = (j) => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y })

function viPaymentFields(m, ctx) { // _validate_payment_mandate_required_fields
  if (!viStr(m.transaction_id)) return `${ctx} missing required field: transaction_id`
  if (!viObj(m.payee)) return `${ctx} missing required field: payee`
  if (!viStr(m.payee.name) || !viStr(m.payee.website)) return `${ctx} payee needs name and website`
  if (!viObj(m.payment_amount) || !viStr(m.payment_amount.currency) || !viInt(m.payment_amount.amount)) return `${ctx} payment_amount needs currency and an integer amount`
  if (!viObj(m.payment_instrument) || !viStr(m.payment_instrument.id) || !viStr(m.payment_instrument.type)) return `${ctx} payment_instrument needs id and type`
  return null
}

// Pair checkout and payment mandates (_extract_mandate_pairs, _pair_immediate, _pair_autonomous).
function viPairs(rawDelegates, resolved, byHash, autonomous) {
  const checkouts = [], payments = [], seen = new Set()
  rawDelegates.forEach((raw, i) => {
    const r = resolved[i]
    if (!viObj(r)) return
    const ref = viObj(raw) ? raw['...'] ?? null : null
    if (ref) { if (seen.has(ref)) throw new Error('L2 delegate_payload contains a duplicate disclosure reference (mandate smuggling)'); seen.add(ref) }
    const e = { m: r, ref, disc: ref ? byHash.get(ref)?.str ?? null : null }
    if (r.vct === VI_CO_OPEN || r.vct === VI_CO_FINAL) checkouts.push(e)
    else if (r.vct === VI_PAY_OPEN || r.vct === VI_PAY_FINAL) payments.push(e)
  })
  if (!checkouts.length && !payments.length) throw new Error('L2 delegate_payload resolved zero mandate disclosures')
  if (checkouts.length && payments.length) {
    if (!autonomous) {
      const byCh = new Map(), byTid = new Map()
      for (const c of checkouts) {
        if (c.m.vct === VI_CO_OPEN) throw new Error('Immediate mode does not allow open checkout mandates')
        if (!c.m.checkout_hash) throw new Error('Closed checkout mandate missing checkout_hash for pairing')
        if (byCh.has(c.m.checkout_hash)) throw new Error('duplicate checkout mandates with the same checkout_hash'); byCh.set(c.m.checkout_hash, c)
      }
      for (const p of payments) {
        if (p.m.vct === VI_PAY_OPEN) throw new Error('Immediate mode does not allow open payment mandates')
        if (!p.m.transaction_id) throw new Error('Closed payment mandate missing transaction_id for pairing')
        if (byTid.has(p.m.transaction_id)) throw new Error('duplicate payment mandates with the same transaction_id'); byTid.set(p.m.transaction_id, p)
      }
      const pairs = []
      for (const [ch, c] of byCh) { if (!byTid.has(ch)) throw new Error('Orphaned checkout mandate: no payment mandate with a matching transaction_id'); pairs.push([c, byTid.get(ch)]) }
      if (byTid.size !== byCh.size) throw new Error('Orphaned payment mandate: no checkout mandate with a matching checkout_hash')
      return pairs
    }
    const byRef = new Map()
    for (const c of checkouts) {
      if (!c.ref) throw new Error('Checkout mandate missing disclosure reference for pairing')
      if (byRef.has(c.ref)) throw new Error('duplicate checkout mandate references'); byRef.set(c.ref, c)
    }
    const pairs = [], matched = new Set()
    for (const p of payments) {
      const rc = (p.m.constraints ?? []).find((c) => viObj(c) && c.type === 'mandate.payment.reference')
      if (!rc) throw new Error('Open payment mandate missing mandate.payment.reference constraint for pairing')
      if (!rc.conditional_transaction_id) throw new Error('mandate.payment.reference missing conditional_transaction_id')
      if (matched.has(rc.conditional_transaction_id)) throw new Error('two payment mandates reference the same checkout')
      if (!byRef.has(rc.conditional_transaction_id)) throw new Error('Orphaned payment mandate: conditional_transaction_id matches no checkout disclosure')
      pairs.push([byRef.get(rc.conditional_transaction_id), p]); matched.add(rc.conditional_transaction_id)
    }
    for (const r of byRef.keys()) if (!matched.has(r)) throw new Error('Orphaned checkout mandate: no payment mandate references it')
    return pairs
  }
  if (!autonomous) throw new Error('Immediate mode requires both checkout and payment mandate disclosures')
  return [...checkouts.map((c) => [c, null]), ...payments.map((p) => [null, p])]
}

// _verify_mandate_pair + integrity.verify_checkout_hash_binding / verify_l2_reference_binding
async function viCheckPair([co, pay], autonomous) {
  const c = co?.m ?? null, p = pay?.m ?? null
  if (c?.vct === VI_CO_OPEN && !(c.constraints ?? []).some((x) => viObj(x) && x.type === 'mandate.checkout.line_items')) throw new Error('Open checkout mandate must contain a mandate.checkout.line_items constraint')
  if (p?.vct === VI_PAY_OPEN) {
    if (!(p.constraints ?? []).some((x) => viObj(x) && x.type === 'mandate.payment.reference')) throw new Error('Open payment mandate must contain a mandate.payment.reference constraint')
    if (!viObj(p.payment_instrument) || !p.payment_instrument.id || !p.payment_instrument.type) throw new Error('Open payment mandate missing payment_instrument (id and type)')
  }
  if (!autonomous) {
    if (!c || !p) throw new Error('Immediate mode requires both checkout and payment mandates')
    for (const [m, label] of [[c, 'checkout'], [p, 'payment']]) if ('cnf' in m) throw new Error(`Immediate mode ${label} mandate must not contain cnf`)
    if (!c.checkout_jwt || !c.checkout_hash) throw new Error('Closed checkout mandate needs checkout_jwt and checkout_hash')
    const err = viPaymentFields(p, 'Closed payment mandate'); if (err) throw new Error(err)
    if (typeof c.checkout_jwt !== 'string') throw new Error('checkout_jwt must be a string')
    if ((await viHash(c.checkout_jwt)) !== c.checkout_hash) throw new Error('checkout_hash does not match SHA-256(checkout_jwt)')
    if (p.transaction_id !== c.checkout_hash) throw new Error('payment transaction_id does not match checkout_hash')
  } else if (c && p) {
    if (!co.disc) throw new Error('L2 checkout mandate disclosure is missing (needed for the reference binding)')
    const rc = (p.constraints ?? []).find((x) => viObj(x) && x.type === 'mandate.payment.reference')
    if (rc && (await viHash(co.disc)) !== rc.conditional_transaction_id) throw new Error('conditional_transaction_id does not match the checkout disclosure')
  }
}

// Constraint check (constraint_checker.py) for what ZADA can see: payment limits against L3a, merchant against L3b's
// merchant or L3a's payee. Budget and recurrence are network-enforced across purchases: noted, not evaluated.
function viWithin(l2PayOpen, l2CoOpen, l3Pay, l3Merchant, l2ByHash) {
  const bad = [], skipped = []
  const resolveList = (arr) => (Array.isArray(arr) ? arr.map((m) => (viObj(m) && '...' in m ? l2ByHash.get(m['...'])?.value ?? null : m)).filter(viObj) : [])
  const match = (a, b) => (a.id && b.id ? a.id === b.id : !!a.name && a.name === b.name && !!a.website && a.website === b.website)
  for (const c of l2PayOpen?.constraints ?? []) {
    if (!viObj(c)) { bad.push('constraint entry is not an object'); continue }
    if (c.type === 'mandate.payment.amount_range' && l3Pay) {
      const a = l3Pay.payment_amount
      if (!viObj(a) || !viInt(a.amount)) bad.push('L3a payment_amount missing or not an integer')
      else {
        if (viInt(c.min) && a.amount < c.min) bad.push(`amount ${a.amount} below minimum ${c.min} ${c.currency}`)
        if (viInt(c.max) && a.amount > c.max) bad.push(`amount ${a.amount} above maximum ${c.max} ${c.currency}`)
        if ((a.currency ?? c.currency) !== c.currency) bad.push(`currency ${a.currency} is not ${c.currency}`)
      }
    } else if (c.type === 'mandate.payment.allowed_payees' && l3Pay) {
      const allowed = resolveList(c.allowed)
      if (!allowed.length) skipped.push('allowed_payees (no payees disclosed to us)')
      else if (!viObj(l3Pay.payee) || !allowed.some((m) => match(m, l3Pay.payee))) bad.push(`payee ${l3Pay.payee?.name ?? '?'} is not an allowed payee`)
    } else if (['mandate.payment.budget', 'mandate.payment.recurrence', 'mandate.payment.agent_recurrence'].includes(c.type)) skipped.push(`${c.type} (enforced by the network across purchases)`)
    else if (!VI_KNOWN_CONSTRAINTS.has(c.type)) bad.push(`unknown constraint ${c.type} in an open mandate`)
  }
  for (const c of l2CoOpen?.constraints ?? []) {
    if (!viObj(c)) { bad.push('constraint entry is not an object'); continue }
    if (c.type === 'mandate.checkout.allowed_merchants') {
      const allowed = resolveList(c.allowed), who = l3Merchant
      if (!allowed.length || !who) skipped.push('allowed_merchants (merchant or list not disclosed to us)')
      else if (!allowed.some((m) => match(m, who))) bad.push(`merchant ${who.name ?? '?'} is not an allowed merchant`)
    } else if (c.type === 'mandate.checkout.line_items') skipped.push('line_items (the merchant checks items against its own signed checkout)')
    else if (!VI_KNOWN_CONSTRAINTS.has(c.type)) bad.push(`unknown constraint ${c.type} in an open mandate`)
  }
  return { bad, skipped }
}

// chain: { l1, l2, l3_payment?, l3_checkout?, l2_for_payment?, l2_for_checkout? } — the L2 views are what each L3 was
// bound to (default: l2 as given). Returns { ok, valid, root_trusted, mode, checks[], skipped[], summary }.
export async function verifyViChain(chain, { rootKeys = [], referenceKeys = [], now = Math.floor(Date.now() / 1000), skew = 300 } = {}) {
  const checks = [], add = (id, ok, detail) => { checks.push({ id, ok, ...(detail ? { detail } : {}) }); return ok }
  let rootTrusted = false, mode = null
  const fail = (id, e) => ({ ok: false, valid: false, root_trusted: rootTrusted, mode, checks: [...checks, { id, ok: false, detail: e.message }], skipped: [], summary: null })
  if (!chain || typeof chain.l1 !== 'string' || typeof chain.l2 !== 'string') return fail('shape', new Error('a VI chain needs l1 and l2 (and l3_payment / l3_checkout in autonomous mode)'))
  let L1, L2
  try { L1 = viSplit(chain.l1, 'L1'); L2 = viSplit(chain.l2, 'L2') } catch (e) { return fail('shape', e) }
  // L1 — the card network's key: trusted keys first, a reference key only when none of those verify
  const byKid = (ks) => [...ks.filter((k) => k.kid && k.kid === L1.header.kid), ...ks.filter((k) => !k.kid || k.kid !== L1.header.kid)]
  let signed = false
  for (const [ks, trusted] of [[rootKeys, true], [referenceKeys, false]]) {
    for (const k of byKid(ks)) { try { await viVerifySig(L1, viPublic(k), 'L1'); signed = true; rootTrusted = trusted; break } catch { /* next key */ } }
    if (signed) break
  }
  if (!signed) return fail('L1', new Error(rootKeys.length + referenceKeys.length ? 'L1 signature verification failed' : 'no network key given for L1'))
  let l1Claims
  try {
    viHeader(L1.header, 'L1', 'sd+jwt')
    if (L1.payload.vct !== VI_L1_VCT) throw new Error(`L1 vct must be '${VI_L1_VCT}'`)
    viTimes(L1.payload, 'L1', now, skew)
    if (!viCnf(L1.payload)) throw new Error('L1 missing cnf.jwk (the user key)')
    l1Claims = (await viResolve(L1)).claims
  } catch (e) { return fail('L1', e) }
  add('L1', true, `card credential from ${L1.payload.iss ?? 'the network'} (kid ${L1.header.kid ?? '—'})`)
  add('root_trusted', rootTrusted, rootTrusted ? 'the network key is on our trust list' : 'the network key is NOT on our trust list (reference or unknown key)')
  // L2 — the user's authorisation
  let l2r, pairs, autonomous
  try {
    await viVerifySig(L2, viPublic(viCnf(L1.payload)), 'L2')
    if (!L2.payload.sd_hash) throw new Error('L2 missing sd_hash binding to L1')
    if (L2.payload.sd_hash !== await viHash(chain.l1)) throw new Error('L2 sd_hash does not match L1 as presented')
    viTimes(L2.payload, 'L2', now, skew)
    l2r = await viResolve(L2)
    const vcts = (Array.isArray(l2r.claims.delegate_payload) ? l2r.claims.delegate_payload : []).filter(viObj).map((d) => d.vct)
    const open = vcts.some((v) => v === VI_CO_OPEN || v === VI_PAY_OPEN), fin = vcts.some((v) => v === VI_CO_FINAL || v === VI_PAY_FINAL)
    if (open && fin) throw new Error('L2 mixes open (autonomous) and final (immediate) mandates')
    autonomous = open; mode = autonomous ? 'AUTONOMOUS' : 'IMMEDIATE'
    viHeader(L2.header, 'L2', autonomous ? 'kb-sd-jwt+kb' : 'kb-sd-jwt')
    if (!autonomous && (chain.l3_payment || chain.l3_checkout)) throw new Error('L3 given but L2 holds only immediate (final) mandates')
    if (!Array.isArray(L2.payload.delegate_payload)) throw new Error('L2 delegate_payload must be a list')
    pairs = viPairs(L2.payload.delegate_payload, l2r.claims.delegate_payload, l2r.byHash, autonomous)
    for (const pr of pairs) await viCheckPair(pr, autonomous)
  } catch (e) { return fail('L2', e) }
  add('L2', true, `signed by the user key the card credential binds; ${pairs.length} mandate pair${pairs.length > 1 ? 's' : ''}`)
  add('mode', true, mode)
  // L1 card_id ↔ payment instrument (SHOULD-level in the reference)
  if (L1.payload.card_id) {
    for (const [, p] of pairs) {
      const id = p?.m?.payment_instrument?.id
      if (!id || id !== L1.payload.card_id) return fail('card_id', new Error(`L1 card_id does not match the payment instrument (${id ?? 'missing'})`))
    }
    add('card_id', true, 'the payment instrument is the card in L1')
  }
  const l2Pay = pairs.map((p) => p[1]?.m).find(Boolean) ?? null, l2Co = pairs.map((p) => p[0]?.m).find(Boolean) ?? null
  let l3PayMandate = null, l3Merchant = null, l3CoMandate = null
  if (autonomous) {
    const keys = pairs.flatMap(([c, p]) => [c?.m?.vct === VI_CO_OPEN ? c.m : null, p?.m?.vct === VI_PAY_OPEN ? p.m : null]).filter(Boolean)
    let agentJwk, agentKid
    try {
      for (const m of keys) if (!viCnf(m)) throw new Error('an open mandate is missing cnf.jwk for the agent')
      const first = viCnf(keys[0])
      if (keys.some((m) => viCnf(m).x !== first.x || viCnf(m).y !== first.y)) throw new Error('open mandates delegate to different agent keys')
      const kids = keys.map((m) => viCnf(m).kid).filter(Boolean)
      if (kids.some((k) => k !== kids[0])) throw new Error('open mandates name different agent key ids')
      agentJwk = viPublic(first); agentKid = kids[0] ?? null
    } catch (e) { return fail('L2', e) }
    if (!chain.l3_payment && !chain.l3_checkout) return fail('L3', new Error('AUTONOMOUS mode needs L3 (the agent\'s payment and/or checkout)'))
    if (pairs.length !== 1) return fail('L3', new Error('multi-pair autonomous chains are not supported by ZADA yet'))
    const [co, pay] = pairs[0]
    const results = {}
    for (const [key, label, view, vct, pairDisc] of [['l3_payment', 'L3a', chain.l2_for_payment, VI_PAY_FINAL, pay?.disc], ['l3_checkout', 'L3b', chain.l2_for_checkout, VI_CO_FINAL, co?.disc]]) {
      if (!chain[key]) continue
      try {
        const L3 = viSplit(chain[key], label)
        if ('cnf' in L3.payload) throw new Error(`${label} must not contain cnf (end of the delegation)`)
        await viVerifySig(L3, agentJwk, label)
        viHeader(L3.header, label, 'kb-sd-jwt')
        const seen = typeof view === 'string' ? view : chain.l2
        if (!L3.payload.sd_hash) throw new Error(`${label} missing sd_hash binding to L2`)
        if (L3.payload.sd_hash !== await viHash(seen)) throw new Error(`${label} sd_hash does not match the L2 it was given`)
        if (pairDisc && !seen.split('~').includes(pairDisc)) throw new Error(`${label} was bound to an L2 view without its own mandate`)
        viTimes(L3.payload, label, now, skew)
        if (viInt(L3.payload.iat) && viInt(L3.payload.exp) && L3.payload.exp - L3.payload.iat > 3600) throw new Error(`${label} exp must be within 1 hour of iat`)
        if (!viStr(L3.header.kid)) throw new Error(`${label} header missing kid`)
        if (agentKid && L3.header.kid !== agentKid) throw new Error(`${label} kid does not match the agent key id in L2`)
        const claims = (await viResolve(L3)).claims
        const dels = (claims.delegate_payload ?? []).filter(viObj)
        const mine = dels.find((d) => d.vct === vct)
        if (!mine) throw new Error(`${label} missing its ${vct} mandate`)
        if (vct === VI_PAY_FINAL) {
          const err = viPaymentFields(mine, `${label} payment mandate`); if (err) throw new Error(err)
          const pi2 = pay?.m?.payment_instrument
          if (viObj(pi2) && (mine.payment_instrument.id !== pi2.id || mine.payment_instrument.type !== pi2.type)) throw new Error(`${label} payment_instrument is not the one the user authorised`)
          l3PayMandate = mine; l3Merchant = dels.find((d) => !d.vct && (d.name || d.id)) ?? mine.payee
        } else {
          if (!mine.checkout_jwt || !mine.checkout_hash) throw new Error(`${label} checkout mandate needs checkout_jwt and checkout_hash`)
          if ((await viHash(mine.checkout_jwt)) !== mine.checkout_hash) throw new Error(`${label} checkout_hash does not match its checkout_jwt`) // ours: the reference only pairs by hash
          l3CoMandate = mine
        }
        results[key] = true
        add(label, true, label === 'L3a' ? 'the agent\'s payment, signed by the agent key the user delegated to' : 'the agent\'s checkout, signed by the agent key the user delegated to')
      } catch (e) { return fail(label, e) }
    }
    if (results.l3_payment && results.l3_checkout && l3PayMandate.transaction_id !== l3CoMandate.checkout_hash) return fail('cross_reference', new Error('L3a transaction_id does not match L3b checkout_hash'))
    if (results.l3_payment && results.l3_checkout) add('cross_reference', true, 'payment and checkout name the same checkout')
  }
  // ours: within the user's limits (what the network and merchant would each check, as far as we were shown)
  const w = autonomous ? viWithin(l2Pay, l2Co, l3PayMandate, l3Merchant, l2r.byHash) : { bad: [], skipped: [] }
  if (autonomous) add('within_intent', w.bad.length === 0, w.bad.length ? w.bad.join('; ') : 'the agent\'s purchase fits the user\'s limits')
  const fin = autonomous ? l3PayMandate : l2Pay
  const summary = {
    network: L1.payload.iss ?? null, card: [L1.payload.scheme, L1.payload.pan_last_four ? `•••• ${L1.payload.pan_last_four}` : null].filter(Boolean).join(' ') || null,
    user: L1.payload.sub ?? null, mode, prompt: l2r.claims.prompt_summary ?? null, mandate_pairs: pairs.length,
    payment: fin ? { amount: fin.payment_amount ?? null, payee: fin.payee?.name ?? null } : null,
    merchant: l3Merchant?.name ?? fin?.payee?.name ?? null, email_disclosed: typeof l1Claims.email === 'string',
  }
  // the same display fields as an AMP summary, so the apps show both formats alike
  summary.wallet = summary.card
  summary.checkout = fin?.payment_amount ? { total: { value: String(fin.payment_amount.amount), currency: fin.payment_amount.currency }, merchant: summary.merchant } : null
  const valid = checks.filter((c) => c.id !== 'root_trusted').every((c) => c.ok)
  return { ok: valid && rootTrusted, valid, root_trusted: rootTrusted, mode, checks, skipped: w.skipped, summary }
}

// ---- httpsig.js
// HTTP Message Signatures (RFC 9421) for agent requests — the layer under Visa's Trusted Agent Protocol (TAP),
// Cloudflare's Web Bot Auth, Shopify's "signed" agent tier and UCP request signing (ucp.dev signatures, read 1 Oct 2026).
//   TAP (developer.visa.com TAP spec):  ("@authority" "@path"); created, expires (≤ 8 min apart), keyid, alg, nonce,
//                                       tag = agent-browser-auth | agent-payer-auth
//   UCP default:                         ("@method" "@authority" "@path" [+ "@query"] ["ucp-agent"] ["idempotency-key"]
//                                       ["content-digest" "content-type"]); keyid (alg from the JWK, not sent)
//   UCP / Web Bot Auth shape:            as UCP default + "signature-agent"; created, expires, keyid = RFC 7638
//                                       thumbprint, nonce, tag = web-bot-auth; header Signature-Agent
// Verification always rebuilds the base from the Signature-Input member AS SENT (RFC 9421 §3.2), so signers that
// serialise parameters slightly differently (Visa's reference puts "; " between them) still verify.


const HS_ALGS = {
  'ecdsa-p256-sha256': { import: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' } },
  ed25519: { import: { name: 'Ed25519' }, sign: { name: 'Ed25519' } },
  'rsa-pss-sha512': { import: { name: 'RSA-PSS', hash: 'SHA-512' }, sign: { name: 'RSA-PSS', saltLength: 64 } },
  'rsa-pss-sha256': { import: { name: 'RSA-PSS', hash: 'SHA-256' }, sign: { name: 'RSA-PSS', saltLength: 32 } },
}
const HS_ALIASES = { es256: 'ecdsa-p256-sha256', 'ecdsa-p256-sha256': 'ecdsa-p256-sha256', ed25519: 'ed25519', eddsa: 'ed25519', ps256: 'rsa-pss-sha256', 'rsa-pss-sha256': 'rsa-pss-sha256', ps512: 'rsa-pss-sha512', 'rsa-pss-sha512': 'rsa-pss-sha512' }
export const TAP_TAGS = ['agent-browser-auth', 'agent-payer-auth']
export const TAP_MAX_WINDOW = 480 // seconds: created → expires at most 8 minutes (TAP spec)

export function hsAlgOf(alg, jwk) {
  if (alg) { const a = HS_ALIASES[String(alg).toLowerCase()]; if (!a) throw new Error(`unsupported signature algorithm ${alg}`); return a }
  if (jwk?.kty === 'EC' && jwk.crv === 'P-256') return 'ecdsa-p256-sha256'
  if (jwk?.kty === 'OKP' && jwk.crv === 'Ed25519') return 'ed25519'
  throw new Error('cannot tell the algorithm from the key (UCP derives it from kty/crv)')
}
export async function hsImportKey(jwk, alg, usage) {
  const a = HS_ALGS[hsAlgOf(alg, jwk)]
  const pub = { ...jwk }; if (usage === 'verify') delete pub.d
  delete pub.kid; delete pub.alg; delete pub.use; delete pub.key_ops
  return crypto.subtle.importKey('jwk', pub, a.import, false, [usage])
}
// RFC 7638 thumbprint (the kid Web Bot Auth and UCP's WBA shape require)
export async function jwkThumbprint(jwk) {
  const members = jwk.kty === 'EC' ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y } : jwk.kty === 'OKP' ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x } : jwk.kty === 'RSA' ? { e: jwk.e, kty: jwk.kty, n: jwk.n } : null
  if (!members) throw new Error('unsupported key type for a thumbprint')
  return b64uEncode(await sha256(utf8(JSON.stringify(members))))
}
export const contentDigest = async (body) => `sha-256=:${b64Encode(await sha256(typeof body === 'string' ? utf8(body) : body))}:`

// msg = { method?, url?, status?, headers: { name: value } } — header names any case.
function hsComponent(msg, name) {
  const h = Object.fromEntries(Object.entries(msg.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]))
  if (name.startsWith('@')) {
    const u = msg.url ? new URL(msg.url) : null
    switch (name) {
      case '@method': return String(msg.method ?? 'GET').toUpperCase()
      case '@authority': if (!u) break; return u.host.toLowerCase()
      case '@path': if (!u) break; return u.pathname || '/'
      case '@query': if (!u) break; return u.search || '?'
      case '@target-uri': if (!u) break; return u.href
      case '@scheme': if (!u) break; return u.protocol.replace(':', '')
      case '@request-target': if (!u) break; return `${u.pathname}${u.search}`
      case '@status': if (msg.status == null) break; return String(msg.status)
    }
    throw new Error(`cannot derive ${name} for this message`)
  }
  const v = h[name]
  if (v == null) throw new Error(`the message has no ${name} header to sign`)
  return (Array.isArray(v) ? v.map((x) => String(x).trim()).join(', ') : String(v).trim()).replace(/\r?\n\s*/g, ' ')
}
const hsBase = (msg, components, paramsValue) => [...components.map((c) => `"${c}": ${hsComponent(msg, c)}`), `"@signature-params": ${paramsValue}`].join('\n')
const hsParamsValue = (components, params) =>
  `(${components.map((c) => `"${c}"`).join(' ')})${Object.entries(params).filter(([, v]) => v != null).map(([k, v]) => `;${k}=${typeof v === 'number' ? v : `"${v}"`}`).join('')}`

// Split a structured-field dictionary into members, keeping each member's value text exactly as sent.
function hsDictionary(header) {
  const out = new Map(); let i = 0; const s = String(header ?? '')
  while (i < s.length) {
    while (s[i] === ' ' || s[i] === ',') i++
    const eq = s.indexOf('=', i); if (eq < 0) break
    const label = s.slice(i, eq).trim(); let j = eq + 1, depth = 0, quoted = false, colon = false
    for (; j < s.length; j++) {
      const ch = s[j]
      if (quoted) { if (ch === '\\') j++; else if (ch === '"') quoted = false; continue }
      if (ch === '"') quoted = true
      else if (ch === '(') depth++
      else if (ch === ')') depth--
      else if (ch === ':') colon = !colon
      else if (ch === ',' && depth === 0 && !colon) break
    }
    out.set(label, s.slice(eq + 1, j).trim()); i = j + 1
  }
  return out
}
function hsParseInput(value) {
  const m = /^\(([^)]*)\)(.*)$/s.exec(value); if (!m) throw new Error('Signature-Input member is not an inner list')
  const components = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1])
  const params = {}
  for (const p of m[2].split(';').map((x) => x.trim()).filter(Boolean)) {
    const k = p.slice(0, p.indexOf('=')).trim(), v = p.slice(p.indexOf('=') + 1).trim()
    params[k.toLowerCase() === 'keyid' ? 'keyid' : k] = v.startsWith('"') ? v.slice(1, -1) : /^-?\d+$/.test(v) ? Number(v) : v
  }
  return { components, params }
}

// Sign. key = { jwk (private), alg? }; params in the order they should appear, e.g. { created, expires, keyid, alg, nonce, tag }.
export async function httpSign(msg, { components, params, key, label = 'sig1' }) {
  const alg = hsAlgOf(key.alg, key.jwk), a = HS_ALGS[alg]
  const value = hsParamsValue(components, params)
  const sig = new Uint8Array(await crypto.subtle.sign(a.sign, await hsImportKey(key.jwk, alg, 'sign'), utf8(hsBase(msg, components, value))))
  return { input: `${label}=${value}`, signature: `${label}=:${b64Encode(sig)}:` }
}
// Several signatures on one request (RFC 9421 allows it): join the headers.
export const joinSignatures = (sigs) => ({ 'Signature-Input': sigs.map((s) => s.input).join(', '), Signature: sigs.map((s) => s.signature).join(', ') })

// Verify every label (or `label`) whose rules match. resolveKey(keyid, params) → { jwk, alg? } | null.
// rules: { required: [components], tag?: string|[..], maxWindow?: seconds, requireNonce?, now, skew }
export async function httpVerify(msg, { resolveKey, label = null, rules = {} }) {
  const h = Object.fromEntries(Object.entries(msg.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]))
  const inputs = hsDictionary(h['signature-input']), sigs = hsDictionary(h.signature)
  if (!inputs.size) throw new Error('no Signature-Input header')
  const now = rules.now ?? Math.floor(Date.now() / 1000), skew = rules.skew ?? 60, results = []
  for (const [name, value] of inputs) {
    if (label && name !== label) continue
    const { components, params } = hsParseInput(value)
    const tags = rules.tag == null ? null : [].concat(rules.tag)
    if (tags && !tags.includes(params.tag)) continue // a signature for another regime; not ours to judge
    const fail = (why) => { throw new Error(`${name}: ${why}`) }
    for (const c of rules.required ?? []) if (!components.includes(c)) fail(`does not cover ${c}`)
    if (params.created != null && params.created > now + skew) fail('created is in the future')
    if (params.expires != null && params.expires < now - skew) fail('expired')
    if (rules.maxWindow && (params.created == null || params.expires == null || params.expires - params.created > rules.maxWindow)) fail(`created → expires must be at most ${rules.maxWindow} s`)
    if (rules.requireNonce && !params.nonce) fail('no nonce')
    const key = await resolveKey(params.keyid, params); if (!key) fail(`unknown keyid ${params.keyid}`)
    const alg = hsAlgOf(params.alg ?? key.alg, key.jwk)
    const sm = /^:([^:]*):$/.exec(sigs.get(name) ?? ''); if (!sm) fail('no matching Signature member')
    let sig; try { sig = b64DecodeStrict(sm[1]) } catch { fail('signature is not base64') }
    let base; try { base = hsBase(msg, components, value) } catch (e) { fail(e.message) }
    const a = HS_ALGS[alg], pk = await hsImportKey(key.jwk, alg, 'verify')
    let ok = await crypto.subtle.verify(a.sign, pk, sig, utf8(base))
    if (!ok && alg.startsWith('rsa-pss')) { // Visa's reference signs PSS with the maximum salt length
      const bits = pk.algorithm.modulusLength, h2 = alg.endsWith('512') ? 64 : 32
      ok = await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: Math.ceil((bits - 1) / 8) - h2 - 2 }, pk, sig, utf8(base))
    }
    if (!ok) fail('signature invalid')
    if (h['content-digest'] != null && components.includes('content-digest') && msg.body != null && h['content-digest'] !== await contentDigest(msg.body)) fail('content-digest does not match the body')
    results.push({ label: name, keyid: params.keyid ?? null, alg, tag: params.tag ?? null, nonce: params.nonce ?? null, created: params.created ?? null, expires: params.expires ?? null, components })
  }
  if (!results.length) throw new Error(label ? `no signature labelled ${label}` : 'no signature of the expected kind')
  return results
}

// ---- x401.js
// x401 (HTTP Proof Requirement Protocol, draft 0.2.0, https://x401.proof.com/spec/) — SPIKE, docs/x401-spike.md.
// A site answers a route with PROOF-REQUEST: a signed OpenID4VP request for the Digital Credentials API. The agent gets a
// presentation for it and retries the route with PROOF-RESPONSE. x401 leaves open how the site learns that a person
// allowed THIS agent to do THIS; ZADA adds that as delegation evidence: its signed approval (the PAP signed-approval
// format, pap.js) over terms that name the route, the site's client_id and the request's nonce.
// Pure functions, WebCrypto only: the ZADA service, the test verifier and the test wallet run the same code.






export const X401_VERSION = '0.2.0'
export const X401_SIGNED = 'openid4vp-v1-signed'
export const X401_UNSIGNED = 'openid4vp-v1-unsigned'
export const X401_DELEGATION = 'zada.io/x401-delegation' // the member ZADA adds to a Result Artifact (not defined by x401 0.2.0)
export const X401_ACTION = 'identity.present'

// ── HEADER CODEC (spec § Header Syntax): one base64url (no padding) UTF-8 JSON object per header, never a list.
export const x401Encode = (obj) => b64uEncode(utf8(JSON.stringify(obj)))
export function x401Decode(value) {
  if (typeof value !== 'string' || !value || value.includes(',')) throw new Error('not a single x401 header value')
  let obj
  try { obj = JSON.parse(fromUtf8(b64uDecode(value.trim()))) } catch { throw new Error('not base64url JSON') }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('not a JSON object')
  return obj
}

// PROOF-REQUEST → the x401 payload, checked for the members this version requires.
export function x401Payload(value) {
  const p = typeof value === 'string' ? x401Decode(value) : value
  if (p.scheme !== 'x401') throw new Error('scheme is not x401')
  if (typeof p.version !== 'string') throw new Error('version is missing')
  const reqs = p.credential_requirements?.digital?.requests
  if (!Array.isArray(reqs) || !reqs.length) throw new Error('credential_requirements.digital.requests is missing')
  for (const r of reqs) if (![X401_SIGNED, X401_UNSIGNED].includes(r?.protocol) || !r.data || typeof r.data !== 'object') throw new Error('a request entry is not an OpenID4VP DC API request')
  return p
}

// A signed request (JAR) from a site that names itself `x509_san_dns:<host>`. Checks: ES256 signature by the key in its
// own x5c leaf, an internally consistent chain, the client id's host among the leaf's DNS names, not expired.
// NOT checked: who issued the certificate. x401 names no root store; a relay can only bind to the DNS name the request
// claims, which is why the ZADA service also requires that host to be the host that served the route.
export async function x401ReadSignedRequest(jar, { atTime = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof jar !== 'string') throw new Error('the signed request is missing')
  const header = decodeJwsHeader(jar)
  if (header.alg !== 'ES256') throw new Error(`unsupported request alg ${header.alg}`)
  if (header.typ !== 'oauth-authz-req+jwt') throw new Error('not a signed authorization request')
  if (!Array.isArray(header.x5c) || !header.x5c.length) throw new Error('the request carries no x5c')
  const key = await verifyChain(header.x5c, [header.x5c[header.x5c.length - 1]], atTime) // chain links only; anchored on its own top
  const { payload: claims } = await verifyJws(jar, key, 'request signature')
  const clientId = String(claims.client_id ?? '')
  if (!clientId.startsWith('x509_san_dns:')) throw new Error('client_id is not x509_san_dns:')
  const host = clientId.slice('x509_san_dns:'.length).toLowerCase()
  if (!certDnsNames(b64Decode(header.x5c[0])).includes(host)) throw new Error('the certificate does not cover the client_id host')
  if (claims.response_type !== 'vp_token') throw new Error('response_type is not vp_token')
  if (typeof claims.nonce !== 'string' || claims.nonce.length < 16) throw new Error('the request has no usable nonce')
  if (!Number.isSafeInteger(claims.exp) || claims.exp <= atTime) throw new Error('the request has expired')
  if (!Array.isArray(claims.dcql_query?.credentials) || !claims.dcql_query.credentials.length) throw new Error('the request has no DCQL query')
  return { claims, clientId, host, certSha256: await sha256B64u(b64Decode(header.x5c[0])), requestHash: await sha256B64u(jar) }
}

// ── THE TERMS a person (or their standing permission) approves. Both sides compute them from the request alone.
const pathOf = (p) => (p ?? []).map((s) => (s === null ? '*' : String(s))).join('.')
export function x401Terms({ method, url, payload, request }) {
  const u = new URL(url), c = request.claims
  return { x401: String(payload.version), method: String(method).toUpperCase(), url: `${u.origin}${u.pathname}${u.search}`, verifier: request.clientId,
    request_hash: request.requestHash, nonce: c.nonce, request_exp: c.exp,
    credentials: c.dcql_query.credentials.map((q) => ({ id: String(q.id), format: String(q.format), types: (q.meta?.vct_values ?? q.meta?.type_values ?? []).flat().map(String), claims: (q.claims ?? []).map((x) => pathOf(x.path)) })),
    ...(typeof payload.request_id === 'string' ? { request_id: payload.request_id } : {}), payment_required: payload.payment?.required === true }
}
// One plain sentence, the same on every side (it is part of what the fingerprint covers).
export function x401Summary(t) {
  const u = new URL(t.url), what = t.credentials.map((q) => `${q.claims.length ? q.claims.join(', ') : 'the whole credential'} from ${q.types.join('/') || q.format}`).join('; ')
  return `Show ${what} to ${u.hostname} so your agent can ${t.method} ${u.pathname}${t.payment_required ? ' (the site says payment is also required)' : ''}.`
}
// The terms as a PAP operation (pap.js), so the approval is an ordinary zada-operation-approval+jwt: audience = the site's
// client_id, operation_id from the request hash, fingerprint over summary + terms. It cannot outlive the request.
export const x401Operation = (t) => ({ operation_id: `x401_${t.request_hash}`, revision: 1, summary: x401Summary(t), terms: t, expires_at: new Date(t.request_exp * 1000).toISOString(), state: 'proposed' })

// ZADA's side. `approvedBy`: 'user' | 'standing_permission'; `jkt`: the agent key the approval is bound to, if any.
export const x401SignDelegation = ({ terms, ...rest }) => papSignApproval({ ...rest, audience: terms.verifier, operation: x401Operation(terms) })

// The Result Artifact (spec § Result Artifact) with ZADA's delegation evidence as an extra member.
export const x401ResultArtifact = ({ credentialResult, requestId, delegation }) => ({ ...(requestId ? { request_id: requestId } : {}), credential_result: credentialResult, ...(delegation ? { extensions: { [X401_DELEGATION]: delegation } } : {}) })

// The site's side: the delegation evidence checked against the terms recomputed from the request IT issued.
// acceptedServices / keyFor / seenJti as for papVerifyApproval. Returns the approval's claims, or throws papFail(code).
export async function x401VerifyDelegation(delegation, { terms, acceptedServices, keyFor, seenJti, now }) {
  if (!delegation || typeof delegation.approval !== 'string') { const e = new Error('no delegation evidence'); e.code = 'delegation_missing'; throw e }
  return papVerifyApproval(delegation.approval, { operation: x401Operation(terms), audience: terms.verifier, acceptedServices, keyFor, seenJti, now })
}

// Names (never values) of the claims an SD-JWT presentation discloses: what the record may keep.
export function x401DisclosedNames(presentation) {
  return String(presentation).split('~').slice(1, -1).map((d) => { try { return JSON.parse(fromUtf8(b64uDecode(d)))[1] } catch { return null } }).filter((n) => typeof n === 'string').sort()
}

// ── AGENT BINDING on the retry (spike step 3). The approval names the agent's key (cnf.jkt); the retry carries an RFC 9421
// signature by that key in the Web Bot Auth shape (tag web-bot-auth, keyid = RFC 7638 thumbprint, created/expires/nonce)
// over the method, the target URI, the host, PROOF-RESPONSE and Authorization when present. The agent's public key rides
// in the delegation evidence (agent_jwk); ZADA's signature already binds its thumbprint, so the site needs no directory.
export const X401_SIG_COMPONENTS = ['@method', '@target-uri', '@authority', 'proof-response']
export const X401_SIG_SECONDS = 60
const hasHeader = (msg, name) => Object.keys(msg.headers ?? {}).some((k) => k.toLowerCase() === name)
const x401Fail = (code, message) => Object.assign(new Error(message ?? code), { code })
export async function x401SignRetry(msg, { jwk, jkt, now = Math.floor(Date.now() / 1000), seconds = X401_SIG_SECONDS }) {
  const components = [...X401_SIG_COMPONENTS, ...(hasHeader(msg, 'authorization') ? ['authorization'] : [])]
  const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(16)))
  return joinSignatures([await httpSign(msg, { components, params: { created: now, expires: now + seconds, keyid: jkt, alg: 'ecdsa-p256-sha256', nonce, tag: 'web-bot-auth' }, key: { jwk }, label: 'sig1' })])
}
// The site's side, after x401VerifyDelegation. msg = { method, url, headers } of the retry as received.
// seenNonce(nonce, expires) → true if this signature nonce was used before (remember it until expires).
export async function x401VerifyRetry(msg, { delegation, approval, seenNonce, now = Math.floor(Date.now() / 1000), maxWindow = 300 }) {
  const jkt = approval?.cnf?.jkt
  if (!jkt) throw x401Fail('agent_binding_unavailable', 'the approval names no agent key')
  const jwk = delegation?.agent_jwk
  if (!jwk || typeof jwk !== 'object' || (await jwkThumbprint(jwk)) !== jkt) throw x401Fail('agent_key_mismatch', 'the agent key in the evidence is not the one ZADA approved')
  if (!hasHeader(msg, 'signature-input')) throw x401Fail('agent_binding_required', 'the retry is not signed by the approved agent key')
  const required = [...X401_SIG_COMPONENTS, ...(hasHeader(msg, 'authorization') ? ['authorization'] : [])]
  let r
  try { [r] = await httpVerify(msg, { resolveKey: async (keyid) => (keyid === jkt ? { jwk } : null), rules: { required, tag: 'web-bot-auth', maxWindow, requireNonce: true, now, skew: 30 } }) }
  catch (e) { throw x401Fail(/unknown keyid/.test(e.message) ? 'agent_key_mismatch' : /expired|in the future|at most/.test(e.message) ? 'signature_stale' : 'signature_invalid', e.message) }
  if (seenNonce && (await seenNonce(r.nonce, r.expires))) throw x401Fail('signature_replayed', 'this signature was already used')
  return r
}

// ---- principal.js
// The principal credential (L1, ADR-0017 Addendum A / A.1 / A.2): who stands behind a permission. zada-issuer signs
// an Agent_Principal credential (header typ sd+jwt, the Verifiable Intent L1) under a ZADA-CA leaf, bound (cnf.jwk) to
// the holder's own app key. The holder presents it with NO optional disclosures (tier and scheme are always visible),
// and signs its hash (principal_sd_hash) inside holder_authorization. The ZADA service carries it in the mandate as claim
// `principal`, and puts the L1's signed status-list token into each pack, so a verifier can check offline that the L1
// was valid when the action happened.






export const PRINCIPAL_VCT = 'Agent_Principal'
export const PRINCIPAL_TYP = 'sd+jwt'
export const STATUS_TOKEN_TYP = 'statuslist+jwt'
// The status token is fetched when the action happens; zada-issuer caches its list for a minute and declares ttl 300.
export const STATUS_TOKEN_MAX_AGE = 900

// What the holder presents: the issuer-signed part only, no optional disclosures, no key binding.
export function presentPrincipal(l1) {
  const { issuerJwt } = splitSdJwt(l1)
  return `${issuerJwt}~`
}
export const principalSdHash = (presented) => sha256B64u(presented)

const jwkOf = async (did) => {
  const k = await crypto.subtle.exportKey('jwk', await resolveDidKey(did))
  return { x: k.x, y: k.y }
}

// Checks the presented L1 against the pinned trust: certificate chain to a pinned root (path A), typ, vct, holder
// binding, the holder's signed hash, and validity at the time of the action. Returns what a pack summary shows.
// `holder`: the one key it must be bound to — or `holders`, several candidates (the mandate's key and the keys a pack
// proves replaced it); the result says which (`boundTo`). `signedSdHash` is the holder's own signature over the hash
// (inside the mandate); a pack's `principal_current` carries none (the ZADA service attached it), so it is optional there.
export async function verifyPrincipal(presented, { trust, holder, holders, signedSdHash, atTime }) {
  if (typeof presented !== 'string' || !presented.endsWith('~')) throw new Error('principal credential is not a presented SD-JWT')
  const { issuerJwt, disclosures, kbJwt } = splitSdJwt(presented)
  if (kbJwt) throw new Error('principal credential must not carry a key-binding JWT')
  if (disclosures.length) throw new Error('principal credential is presented with disclosures it should not show')
  if (signedSdHash !== undefined && signedSdHash !== (await principalSdHash(presented))) throw new Error('holder signed a different principal credential')
  const header = decodeJwsHeader(issuerJwt)
  if (header.typ !== PRINCIPAL_TYP) throw new Error(`principal credential type must be ${PRINCIPAL_TYP}`)
  const issuerKey = await verifyChain(header.x5c, trust.roots, atTime)
  await verifyJws(issuerJwt, issuerKey, 'principal credential signature')
  const claims = await resolveClaims(presented)
  if (claims.vct !== PRINCIPAL_VCT) throw new Error('not a principal credential')
  if (!Number.isSafeInteger(claims.exp) || claims.exp <= atTime) throw new Error('principal credential had expired at the time of the action')
  let boundTo = null
  for (const did of holders ?? [holder]) { const h = await jwkOf(did); if (claims.cnf?.jwk?.x === h.x && claims.cnf?.jwk?.y === h.y) { boundTo = did; break } }
  if (!boundTo) throw new Error('principal credential is bound to a different key than the holder')
  const status = claims.status?.status_list
  if (!status || typeof status.uri !== 'string' || !Number.isSafeInteger(status.idx)) throw new Error('principal credential has no status entry')
  return {
    tier: claims.tier ?? null, scheme: claims.scheme ?? null, iss: claims.iss ?? null, exp: claims.exp, boundTo,
    status: { uri: status.uri, idx: status.idx }, cnfJwk: claims.cnf.jwk, leafSpki: parseCertificate(b64Decode(header.x5c[0])).spki,
    identity: pickIdentity(claims), // identity_source / assurance_level / signature_type; null on an L1 from before 20 Oct 2026
  }
}

// One entry of an IETF Token Status List: zlib-deflated bytes, `bits` per entry, least significant bit first.
export async function statusAt(lstB64u, bits, idx) {
  if (![1, 2, 4, 8].includes(bits)) throw new Error('status list has an unsupported bit size')
  const inflated = new Uint8Array(await new Response(new Blob([b64uDecode(lstB64u)]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer())
  const byte = Math.floor((idx * bits) / 8)
  if (byte >= inflated.length) throw new Error('status index is outside the list')
  return (inflated[byte] >> ((idx * bits) % 8)) & ((1 << bits) - 1)
}

// The signed status-list token in a pack: same org key as the L1, for the L1's own list, issued near the action.
export async function verifyPrincipalStatus(token, principal, { trust, atTime }) {
  if (typeof token !== 'string') throw new Error('pack carries no status token for the principal credential')
  const header = decodeJwsHeader(token)
  if (header.typ !== STATUS_TOKEN_TYP) throw new Error('status token has the wrong type')
  const key = await verifyChain(header.x5c, trust.roots, atTime)
  if (!bytesEqual(parseCertificate(b64Decode(header.x5c[0])).spki, principal.leafSpki)) throw new Error('status token is signed by a different key than the principal credential')
  const { payload } = await verifyJws(token, key, 'status token signature')
  if (payload.sub !== principal.status.uri) throw new Error('status token is for a different list')
  if (!Number.isSafeInteger(payload.iat) || Math.abs(atTime - payload.iat) > STATUS_TOKEN_MAX_AGE) throw new Error('status token was not issued at the time of the action')
  const value = await statusAt(payload.status_list?.lst, payload.status_list?.bits, principal.status.idx)
  if (value !== 0) throw new Error(`principal credential was ${value === 1 ? 'revoked' : `in status ${value}`} at the time of the action`)
  return { checked_at: payload.iat }
}

// For tests and demos: decode a status token's payload without checking it.
export const statusTokenPayload = (token) => JSON.parse(fromUtf8(b64uDecode(token.split('.')[1])))

// For the online Verify page: the L1's status NOW, from a freshly fetched token. Chain to the pinned root, signature and
// list are checked; the value is shown next to the offline result ("valid when this happened"), never instead of it.
export async function principalStatusNow(token, statusRef, { trust, atTime }) {
  const [uri, idxStr] = String(statusRef).split('#'), idx = Number(idxStr)
  const header = decodeJwsHeader(token)
  if (header.typ !== STATUS_TOKEN_TYP) throw new Error('status token has the wrong type')
  const { payload } = await verifyJws(token, await verifyChain(header.x5c, trust.roots, atTime), 'status token signature')
  if (payload.sub !== uri || !Number.isSafeInteger(idx)) throw new Error('status token is for a different list')
  return statusAt(payload.status_list?.lst, payload.status_list?.bits, idx)
}

// ---- approval-presentation.js
// THE PERSON'S APPROVAL AS A KEY-BINDING PRESENTATION (17 Nov 2026; docs/device-signed-approval.md).
// STEP 1 OF THAT PROPOSAL: the library only. Nothing calls it yet — the ZADA service, the apps and the demo company still use
// the service-signed approval (pap.js) and the holder's `zada-approval+jwt` answer.
//
// What it is: the device key signs ONE object per approval, `<L1 as presented>~<key-binding JWT>`. The key-binding JWT
// is the OpenID4VP 1.0 one (typ kb+jwt; iat, aud, nonce, sd_hash, transaction_data_hashes, transaction_data_hashes_alg),
// which is also what AP2 v0.2 uses for the user's signature (docs/ap2/agent_authorization.md, read 17 Nov 2026).
// A company verifies it with the credential issuer's key and its own copy of what was approved. No request to ZADA.
//
// TRANSACTION DATA, as in OpenID4VP: each item is a base64url string of a JSON object with a `type`; the signature
// covers SHA-256 of that STRING (no decoding before hashing). Two types here:
//   zada.io/operation-approval  a Personal Agent Protocol operation: operation_id, revision, operation_hash (the shared
//                               v2 hash: no summary). Every member is recomputable by the company from its own copy.
//                               terms_hash is NOT in it: it covers `summary`, which a company may reword under the same
//                               revision (Operations 1.0 section 3), and that must not break the person's signature.
//                               An operation with no object `terms`, or an expiry not in whole seconds, has no shared
//                               hash and cannot be signed this way; an integer revision (before Operations 3) can.
//   zada.io/intent-approval     anything else ZADA holds for an answer: intent_hash.
// AP2's own types (payment_card, delegate) are NOT built here; a purchase adds them in a later step.
//
// Two extra claims ride in the key-binding JWT, outside transaction data because a company cannot recompute them:
//   decision            always "approve" (a decline is never sent to a company)
//   shown_v, shown_hash the screen lines the person saw (shown.js), when the screen passed them
//   input_type          how the person unlocked the answer, as the app wrote it (PAP 0.4's values), when given






export const APPROVAL_KB_TYP = 'kb+jwt'
export const APPROVAL_TD_OPERATION = 'zada.io/operation-approval'
export const APPROVAL_TD_INTENT = 'zada.io/intent-approval'
export const APPROVAL_TD_HASH_ALG = 'sha-256'
export const APPROVAL_PRESENTATION_MAX_AGE = 900 // a company refuses a signature older than 15 minutes, as for the service-signed approval
const APPROVAL_SKEW = 60
const apStr = (v, max = 512) => typeof v === 'string' && v.length >= 1 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v)

// One transaction data item: the object → the string that is hashed and carried.
export const approvalTransactionData = (obj) => b64uEncode(utf8(canonicalize(obj)))
export const approvalTransactionDataHash = (item) => sha256B64u(item)
export function approvalTransactionDataDecode(item) {
  let obj
  try { obj = JSON.parse(fromUtf8(b64uDecode(item))) } catch { throw papFail('malformed', 'a transaction data item is not base64url JSON') }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) || !apStr(obj.type, 200)) throw papFail('malformed', 'a transaction data item has no type')
  return obj
}

// The item for a PAP operation. The company calls this with its OWN copy and compares strings.
export async function approvalOperationData(operation) {
  return approvalTransactionData({ type: APPROVAL_TD_OPERATION, operation_id: operation.operation_id, revision: operation.revision, operation_hash: await papOperationHash(operation) })
}
export const approvalIntentData = (intentHash) => approvalTransactionData({ type: APPROVAL_TD_INTENT, intent_hash: intentHash })

// RFC 7638 thumbprint of the P-256 key in a credential's cnf.jwk: what a company enrols if it keeps its own key list.
export async function approvalKeyThumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw papFail('malformed', 'the key must be a P-256 public key')
  return sha256B64u(canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
}

// THE PERSON'S SIDE. `principal`: the L1 as presented (presentPrincipal). `transactionData`: the items, in order.
// `aud`: the company's identifier · `nonce`: the company's challenge · `privateKey`: the device key (WebCrypto key or
// native signer, as signJws takes) · `shown`: { v, hash } when the screen lines were shown.
export async function signApprovalPresentation({ principal, transactionData, aud, nonce, privateKey, shown, inputType, now = Math.floor(Date.now() / 1000) }) {
  if (typeof principal !== 'string' || !principal.endsWith('~') || splitSdJwt(principal).kbJwt) throw papFail('malformed', 'principal must be the credential as presented, with no key binding')
  if (!Array.isArray(transactionData) || !transactionData.length || transactionData.length > 8) throw papFail('malformed', 'transactionData must hold 1 to 8 items')
  for (const item of transactionData) approvalTransactionDataDecode(item)
  if (!apStr(aud) || !apStr(nonce)) throw papFail('malformed', 'aud and nonce are required')
  if (shown !== undefined && (!Number.isSafeInteger(shown?.v) || !apStr(shown.hash, 100))) throw papFail('malformed', 'shown must be { v, hash }')
  if (inputType !== undefined && !apStr(inputType, 40)) throw papFail('malformed', 'inputType must be a short string')
  const payload = { iat: now, aud, nonce, sd_hash: await sha256B64u(principal),
    transaction_data_hashes: await Promise.all(transactionData.map(approvalTransactionDataHash)), transaction_data_hashes_alg: APPROVAL_TD_HASH_ALG,
    decision: 'approve', ...(shown ? { shown_v: shown.v, shown_hash: shown.hash } : {}), ...(inputType ? { input_type: inputType } : {}) }
  return principal + await signJws({ alg: 'ES256', typ: APPROVAL_KB_TYP }, payload, privateKey)
}

// THE COMPANY'S (or any verifier's) SIDE. Throws papFail(code); returns what was proven.
//   transactionData  the items the company expects, in order — built from its OWN records, never taken from the agent
//   aud, nonce       what the company calls itself, and the challenge it gave for this approval
//   trust            { roots } — the credential issuers' roots the company accepts (as verifyPrincipal takes)
//   enrolledJkt      optional: the key thumbprint the company enrolled for this account; the signing key must be it
//   statusToken      optional: the issuer's signed status list, fetched now; given, the credential must not be revoked
//   seenNonce(nonce, exp) → true if this nonce was used before. Called last, so a failed check uses nothing up.
export async function verifyApprovalPresentation(presentation, { transactionData, aud, nonce, trust, enrolledJkt, statusToken, seenNonce, maxAge = APPROVAL_PRESENTATION_MAX_AGE, now = Math.floor(Date.now() / 1000) }) {
  let principalPart, kbJwt, unverified
  try {
    principalPart = presentedPart(String(presentation)); ({ kbJwt } = splitSdJwt(String(presentation)))
    unverified = decodeJws(splitSdJwt(principalPart).issuerJwt).payload
  } catch { throw papFail('malformed', 'not a credential presentation') }
  if (!kbJwt) throw papFail('malformed', 'the presentation carries no key-binding signature')
  const cnf = unverified?.cnf?.jwk
  let jkt
  try { jkt = await approvalKeyThumbprint(cnf) } catch { throw papFail('malformed', 'the credential names no P-256 holder key') }
  // The credential: chain to an accepted root, type, validity. Its cnf.jwk is trusted only after this passes.
  let principal
  try { principal = await verifyPrincipal(principalPart, { trust, holder: didJwk(cnf), atTime: now }) } catch (e) { throw papFail('credential_not_accepted', `the credential does not check out: ${e.message}`) }
  if (statusToken !== undefined) { try { await verifyPrincipalStatus(statusToken, principal, { trust, atTime: now }) } catch (e) { throw papFail('credential_revoked', `the credential's status does not check out: ${e.message}`) } }
  let header, claims
  try { ({ header, payload: claims } = await verifyJws(kbJwt, await importPublicJwk(principal.cnfJwk), 'key-binding signature')) } catch { throw papFail('bad_signature', 'the key-binding signature is not by the credential\'s key') }
  if (header.typ !== APPROVAL_KB_TYP) throw papFail('malformed', 'not a key-binding JWT')
  if (claims.sd_hash !== (await sha256B64u(principalPart))) throw papFail('credential_mismatch', 'the signature was made over another credential')
  if (enrolledJkt !== undefined && enrolledJkt !== jkt) throw papFail('key_not_enrolled', 'the signing key is not the one enrolled for this account')
  if (claims.aud !== aud) throw papFail('wrong_audience', 'the approval is for another company')
  if (!apStr(nonce) || claims.nonce !== nonce) throw papFail('wrong_nonce', 'the approval answers another challenge')
  if (!Number.isSafeInteger(claims.iat) || claims.iat > now + APPROVAL_SKEW) throw papFail('malformed', 'the approval has no usable time')
  if (now - claims.iat > maxAge) throw papFail('expired', 'the approval was signed too long ago')
  if (claims.decision !== 'approve') throw papFail('not_approved', 'the signed answer is not an approval')
  if (claims.transaction_data_hashes_alg !== APPROVAL_TD_HASH_ALG) throw papFail('malformed', 'the transaction data hash algorithm must be sha-256')
  if (!Array.isArray(transactionData) || !transactionData.length) throw papFail('malformed', 'the verifier must say what was to be approved')
  const expected = await Promise.all(transactionData.map(approvalTransactionDataHash)), got = claims.transaction_data_hashes
  if (!Array.isArray(got) || got.length !== expected.length || got.some((h, i) => h !== expected[i])) throw papFail('terms_mismatch', 'the person signed something other than what this company holds')
  if ((claims.shown_v === undefined) !== (claims.shown_hash === undefined)) throw papFail('malformed', 'shown_v and shown_hash go together')
  if (seenNonce && (await seenNonce(nonce, claims.iat + maxAge))) throw papFail('replayed', 'this approval was used before')
  return { key: { jwk: principal.cnfJwk, jkt }, credential: { iss: principal.iss, tier: principal.tier, identity: principal.identity, status: principal.status, status_checked: statusToken !== undefined },
    signed_at: claims.iat, transaction_data: transactionData.map(approvalTransactionDataDecode), shown: claims.shown_v !== undefined ? { v: claims.shown_v, hash: claims.shown_hash } : null, input_type: typeof claims.input_type === 'string' ? claims.input_type : null }
}

// The common case: one PAP operation. `operation` is the company's OWN current copy.
export async function verifyOperationApprovalPresentation(presentation, { operation, ...rest }) {
  let item
  try { item = await approvalOperationData(operation) } catch (e) { throw papFail(e.code ?? 'malformed', e.message) }
  return verifyApprovalPresentation(presentation, { ...rest, transactionData: [item] })
}

// ── THE HOLD ANSWER (step 2, 17 Nov 2026). When ZADA holds an action for a person, the answer may be the older
// `zada-approval+jwt` (a JWS over the intent hash) or, for an approval, a presentation as above. The convention:
//   transaction data  [ the intent item ] and, when the intent is a PAP operation that has a shared operation hash,
//                     [ the intent item, the operation item ] — so the SAME signature can be handed to the company
//   aud               the company's identifier for an operation (operation.audience), else the ZADA service's issuer
//   nonce             the intent hash (Operations 1.0 has no company challenge; see docs/device-signed-approval.md)
// A decline is never a presentation: it stays a `zada-approval+jwt`.
export const isApprovalPresentation = (s) => typeof s === 'string' && s.includes('~')
const apOpSignable = (op) => !!op && typeof op === 'object' && (typeof op.revision === 'string' || Number.isSafeInteger(op.revision)) && !!op.terms && typeof op.terms === 'object' && !Array.isArray(op.terms)
// Does this operation have a shared operation hash, so that its own item can be signed? Operations 1.0 lets a company
// send any RFC 3339 `expires_at`; the shared hash refuses a non-zero fractional second (and a fraction inside terms).
// Such an operation is still approved and still signed: the intent item covers it, because the intent hash is taken
// over the whole operation as ZADA holds it. What is missing is the item a COMPANY can recompute from its own copy, so
// that signature cannot be handed to the company (seen live 19 Nov 2026, a demo company sending milliseconds).
export const holdAnswerCoversOperation = (operation) => { if (!apOpSignable(operation)) return false; try { papOperationHashInput(operation); return true } catch { return false } }
export async function holdAnswerTransactionData({ intentHash, operation }) {
  const items = [approvalIntentData(intentHash)]
  if (holdAnswerCoversOperation(operation)) { try { items.push(await approvalOperationData(operation)) } catch { /* no shared hash for this operation: the intent item alone */ } }
  return items
}
export const holdAnswerAudience = (operation, issuer) => (apOpSignable(operation) && apStr(operation.audience) ? operation.audience : issuer)

// UNVERIFIED read of either format, for code that only needs to know what the answer says (how it was unlocked, which
// screen it names). Never a reason to act: the signature is checked by verifyHoldAnswerPresentation / the JWS path.
export function holdAnswerClaims(approval) {
  if (isApprovalPresentation(approval)) {
    const { header, payload } = decodeJws(splitSdJwt(approval).kbJwt ?? '')
    return { format: 'presentation', typ: header.typ, decision: payload.decision, iat: payload.iat, input_type: payload.input_type, shown_v: payload.shown_v, shown_hash: payload.shown_hash }
  }
  const { header, payload } = decodeJws(approval)
  return { format: 'jws', typ: header.typ, decision: payload.decision, iat: payload.iat, input_type: payload.input_type, shown_v: payload.shown_v, shown_hash: payload.shown_hash, intent_hash: payload.intent_hash }
}

// Verify a presentation as the answer to one held intent. `signerDid`: the key that must have signed (the holder, or
// whoever the service decided may answer) — the credential must be bound to exactly that key. `operation`: the
// operation inside the intent, if any. `now`: the moment that matters (the ZADA service: now; a pack verifier: the signature's
// own time, since a record is read long after).
export async function verifyHoldAnswerPresentation(presentation, { intentHash, operation, issuer, signerDid, trust, statusToken, maxAge, now }) {
  const r = await verifyApprovalPresentation(presentation, { transactionData: await holdAnswerTransactionData({ intentHash, operation }), aud: holdAnswerAudience(operation, issuer), nonce: intentHash, trust, statusToken, ...(maxAge !== undefined ? { maxAge } : {}), now })
  let want
  try { const k = await crypto.subtle.exportKey('jwk', await resolveDidKey(signerDid)); want = await approvalKeyThumbprint({ kty: 'EC', crv: 'P-256', x: k.x, y: k.y }) } catch { throw papFail('malformed', 'the answering key cannot be read') }
  if (r.key.jkt !== want) throw papFail('wrong_signer', 'the credential is bound to another key than the one that may answer')
  return r
}

// THE COMPANY'S SIDE OF A HOLD ANSWER. The agent hands over the presentation, the transaction data items it was signed
// over and the nonce. The company does not know ZADA's intent item and need not: it requires that ITS OWN operation
// item is among the signed items, and checks everything else as verifyApprovalPresentation does.
export async function verifyCarriedOperationApproval(presentation, { operation, transactionData, ...rest }) {
  let own
  try { own = await approvalOperationData(operation) } catch (e) { throw papFail(e.code ?? 'malformed', e.message) }
  if (!Array.isArray(transactionData) || !transactionData.includes(own)) throw papFail('terms_mismatch', 'the signed items do not include this company\'s operation as it holds it')
  return verifyApprovalPresentation(presentation, { ...rest, transactionData })
}

// THE APP'S SIDE OF A HOLD ANSWER (step 3): one call that follows the convention above. `issuer`: the ZADA service's own
// audience, as the service states it for this hold (used only when the action is not for a company).
export async function signHoldAnswerPresentation({ principal, intentHash, operation, issuer, privateKey, shown, inputType, now }) {
  return signApprovalPresentation({ principal, privateKey, shown, inputType, ...(now !== undefined ? { now } : {}),
    transactionData: await holdAnswerTransactionData({ intentHash, operation }), aud: holdAnswerAudience(operation, issuer), nonce: intentHash })
}
// THE COMPANY'S COPY (19 Nov 2026, docs/device-signed-approval.md § One key per company). What a company receives is
// never the hold answer above: that one is made with the person's own key and their one credential, and would show
// the same key to every company. The app makes a SECOND signature for the company with a key it made for that company
// alone and a credential issued for that key. Its items are the company's operation only (nothing of ZADA's), its
// audience is the company, its nonce the same challenge. A company checks it with verifyCarriedOperationApproval.
export const companyApprovalTransactionData = async (operation) => [await approvalOperationData(operation)]
export async function signCompanyApprovalPresentation({ principal, privateKey, operation, nonce, inputType, now }) {
  if (!holdAnswerCoversOperation(operation) || !apStr(operation.audience)) throw papFail('malformed', 'this operation has nothing a company can check')
  return signApprovalPresentation({ principal, privateKey, inputType, ...(now !== undefined ? { now } : {}), transactionData: await companyApprovalTransactionData(operation), aud: operation.audience, nonce })
}
// Is this credential bound to this key? UNVERIFIED read: the app asks before it signs, so it does not send an answer the
// service is bound to refuse (a credential issued for a key that was since replaced).
export async function approvalCredentialBoundTo(principal, did) {
  try {
    const cnf = decodeJws(splitSdJwt(principal).issuerJwt).payload?.cnf?.jwk
    const k = await crypto.subtle.exportKey('jwk', await resolveDidKey(did))
    return (await approvalKeyThumbprint(cnf)) === (await approvalKeyThumbprint({ kty: 'EC', crv: 'P-256', x: k.x, y: k.y }))
  } catch { return false }
}

// WHAT THE APPROVER IS TOLD (18 Nov 2026): the sentence an approval screen shows when approving will also hand the
// person's own signed presentation to the company. `offer`: the hold's answer_presentation as the service listed it
// ({ aud, forward }). `forward` is the service's word that it forwards; the company's request is read from the intent
// the person signs (operation.company_asks_user_signature). null when nothing more goes to the company. Screen text,
// not signed lines. The app shows it only when it will in fact answer with a presentation (it holds a credential).
export function approvalSignatureShareLine(parameters, offer) {
  const op = parameters && typeof parameters === 'object' ? parameters.operation : null
  if (!offer || offer.forward !== true || !holdAnswerCoversOperation(op) || op.company_asks_user_signature !== true) return null // an operation with no shared hash is signed, but nothing can go to the company
  const company = apStr(op.company_name, 120) ? op.company_name : String(op.company ?? 'the company')
  return `Approving also sends ${company} your own signature and a ZADA credential made for ${company} alone, so it can check your approval itself. The credential does not carry your name, and no other company receives the same key.`
}

// ---- agent-signals.js
// The default checkers for verifyAgentRequest's signals (src/core/pap.js, 13 Nov 2026): one answer for a request that
// carries evidence from several standards. Each checker takes the evidence as the company received it and returns
// ONE signal { kind, verified, issuer, subject, detail, code? } (+ `use`: a jti or nonce to remember, which
// verifyAgentRequest spends only once everything passed). The checks are this repo's own, reused, not new crypto:
//   agent_signature   Web Bot Auth: an RFC 9421 signature (tag web-bot-auth) by a key in the agent's key directory,
//                     named by the Signature-Agent header (src/core/httpsig.js)
//   x401              an x401 Result Artifact's delegation evidence: a ZADA approval over terms the site recomputed from
//                     the request it issued, and optionally the agent's signature on the retry (src/core/x401.js)
//   mandate           an AP2 mandate (SD-JWT, src/core/ucp.js verifyMandate) or a Verifiable Intent chain (src/core/vi.js)
//   user_signature    the person's own device signature over this operation: a key-binding presentation of a credential
//                     whose issuer this company accepts (src/core/approval-presentation.js; 18 Nov 2026)
// What a signal does NOT say: that the agent is good, or that the person is who they claim. A directory proves only that
// the holder of a key published at that address signed this request; the company decides which directories it trusts.







export const AGENT_DIRECTORY_PATH = '/.well-known/http-message-signatures-directory'
// The tags of the HTTP-message-signature regimes for agents that share one check (13 Nov 2026, differentiation read):
// Web Bot Auth itself, Visa Trusted Agent Protocol (agent-browser-auth, agent-payer-auth) and Mastercard Agent Pay
// (Agent-pay-auth, as its guide spells it). Algorithms: Ed25519 and ecdsa-p256-sha256 (and RSA-PSS, which Visa's
// reference uses), all in src/core/httpsig.js. We build no signature scheme of our own.
export const AGENT_SIGNATURE_TAGS = ['web-bot-auth', 'agent-browser-auth', 'agent-payer-auth', 'Agent-pay-auth']
const TAG_NAMES = { 'web-bot-auth': 'Web Bot Auth', 'agent-browser-auth': 'Visa Trusted Agent Protocol, browsing', 'agent-payer-auth': 'Visa Trusted Agent Protocol, paying', 'Agent-pay-auth': 'Mastercard Agent Pay' }
export const AGENT_SIGNATURE_MAX_WINDOW = 480 // seconds from created to expires: Visa's cap (8 minutes), used for every tag
const sigFail = (code, message) => Object.assign(new Error(message), { code })
const headerOf = (msg, name) => { const e = Object.entries(msg?.headers ?? {}).find(([k]) => k.toLowerCase() === name); return e ? String(e[1]) : null }

// Signature-Agent (Web Bot Auth, draft-meunier-http-message-signatures-directory): a dictionary member per signature
// label, `sig1="https://agent.example"`, or (older drafts) one bare quoted string. → [{ label|null, url }]
export function parseSignatureAgent(value) {
  if (!value) return []
  const out = []
  for (const m of String(value).matchAll(/(?:^|,)\s*(?:([a-z*][a-z0-9_.*-]*)=)?"([^"]{1,500})"/g)) out.push({ label: m[1] ?? null, url: m[2] })
  return out
}
// A directory address: https only, no credentials or fragment; an origin alone means its well-known path.
export function directoryUrl(raw) {
  let u; try { u = new URL(raw) } catch { return null }
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || u.port) return null
  // a public name only: no IP literals, no single-label or local names (a company should not be made to fetch inside)
  const h = u.hostname.toLowerCase()
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h) || /^[0-9.]+$/.test(h) || /(^|\.)(localhost|local|internal|lan|home|corp|invalid)$/.test(h)) return null
  return u.pathname === '/' && !u.search ? `${u.origin}${AGENT_DIRECTORY_PATH}` : u.href
}

// trust:
//   directories       the key directories this company accepts, by URL or origin ('*' = any https directory; the signal
//                     then still names it as issuer). Default: none, so an agent signature is listed but not verified.
//   ap2Keys           async (iss, kid) → [JWK] the platform keys an AP2 mandate may be signed with (default: none)
//   ap2Audience       the aud a key-bound AP2 mandate must be presented to (default: the approval's audience)
//   viRootKeys / viReferenceKeys   for Verifiable Intent (vi.js: only root keys make a chain trusted)
//   keyFor            async (keyid, { tag, directory }) → JWK | null: keys the company holds itself (a network's agent
//                     keys it fetched on its own; Visa's and Mastercard's directory addresses are not public, so none is
//                     built in). Asked when no accepted directory has the key, or when the request names no directory.
//   userRoots         the roots of the credential issuers this company accepts for a person's own signature (base64 DER,
//                     as verifyPrincipal takes). Default: none, so a person's signature is listed but not verified.
//   userKeyFor        async ({ operation, approval }) → the key thumbprint this company enrolled for the account, if it
//                     keeps its own key list; given, the signing key must be that one
//   maxWindow         seconds a signature may span (default 480, Visa's cap) · fetch: for directories (default: globalThis.fetch)
export function agentSignalCheckers({ directories = [], keyFor = null, ap2Keys = async () => [], ap2Audience = null, viRootKeys = [], viReferenceKeys = [], userRoots = [], userKeyFor = null, maxWindow = AGENT_SIGNATURE_MAX_WINDOW, fetch: get = globalThis.fetch, cacheSeconds = 300 } = {}) {
  const cache = new Map()
  const trusted = (url) => directories.includes('*') || directories.some((d) => d === url || (directoryUrl(d) === url) || (/^https:\/\/[^/]+$/.test(d) && url.startsWith(`${d}/`)))
  async function directoryKeys(url, now) {
    const hit = cache.get(url)
    if (hit && now - hit.at < cacheSeconds) return hit.keys
    const r = await get(url, { headers: { Accept: 'application/http-message-signatures-directory+json, application/json' }, redirect: 'error', signal: AbortSignal.timeout(8000) }).catch(() => null)
    if (!r?.ok) throw sigFail('directory_unreachable', `the key directory ${url} cannot be read`)
    const doc = await r.json().catch(() => null)
    const keys = Array.isArray(doc?.keys) ? doc.keys.filter((k) => k && typeof k === 'object') : null
    if (!keys) throw sigFail('directory_invalid', `${url} holds no key set`)
    cache.set(url, { at: now, keys })
    return keys
  }

  return {
    // evidence: the request as received { method, url, headers, body? }
    async agent_signature(msg, ctx) {
      if (!headerOf(msg, 'signature-input')) return { verified: false, code: 'unsigned', detail: 'the request is not signed' }
      const agents = parseSignatureAgent(headerOf(msg, 'signature-agent')), a = agents[0] ?? null
      // where the key comes from: the directory the Signature-Agent header names (if this company accepts it), else keyFor
      let url = null, keys = null
      if (a) {
        url = directoryUrl(a.url)
        if (!url && !keyFor) return { verified: false, code: 'directory_invalid', issuer: a.url, detail: 'the key directory is not an https address' }
        if (url && !trusted(url)) { if (!keyFor) return { verified: false, code: 'directory_not_trusted', issuer: url, detail: 'a key directory this company does not accept' }; url = null }
        if (url) keys = await directoryKeys(url, ctx.now)
      } else if (!keyFor) return { verified: false, code: 'no_directory', detail: 'signed, but no Signature-Agent names a key directory, and this company holds no agent keys of its own' }
      let from = url
      const resolveKey = async (kid, params) => {
        const k = keys?.find((x) => x.kid === kid)
        if (k) return { jwk: k }
        const own = keyFor ? await keyFor(kid, { tag: params?.tag ?? null, directory: url }) : null
        if (own) { from = null; return { jwk: own } }
        return null
      }
      const [r] = await httpVerify(msg, { label: a?.label ?? null, resolveKey,
        rules: { tag: AGENT_SIGNATURE_TAGS, required: ['@authority'], maxWindow, now: ctx.now, skew: 60 } }).catch((e) => { throw sigFail(/unknown keyid|no key/.test(e.message) ? 'key_not_in_directory' : /expired|future|at most/.test(e.message) ? 'signature_stale' : 'signature_invalid', e.message) })
      if (!r) return { verified: false, code: 'unsigned', detail: `no signature with an agent tag (${AGENT_SIGNATURE_TAGS.join(', ')})` }
      // per regime: Web Bot Auth covers the Signature-Agent header it names; Visa and Mastercard cover the path and carry a nonce
      if (r.tag === 'web-bot-auth' && a && !r.components.includes('signature-agent')) throw sigFail('signature_invalid', 'a Web Bot Auth signature must cover the Signature-Agent header')
      if (r.tag !== 'web-bot-auth' && !r.components.includes('@path')) throw sigFail('signature_invalid', `a ${TAG_NAMES[r.tag]} signature must cover @path`)
      if (r.tag !== 'web-bot-auth' && !r.nonce) throw sigFail('signature_invalid', `a ${TAG_NAMES[r.tag]} signature must carry a nonce`)
      const binds = ctx.approval?.cnf?.jkt ? (ctx.approval.cnf.jkt === r.keyid ? 'the same key the approval names' : 'not the key the approval names') : null
      return { verified: true, issuer: from ?? 'a key this company holds', subject: r.keyid, use: r.nonce ? { kind: 'signature', nonce: r.nonce, exp: r.expires ?? ctx.now + maxWindow } : null,
        detail: [`${TAG_NAMES[r.tag]} signature (${r.alg}) over ${r.components.join(' ')}`, binds].filter(Boolean).join('; ') }
    },
    // evidence: { delegation, terms, retry? } — terms recomputed by the site from the request IT issued (x401Terms)
    async x401(ev, ctx) {
      if (!ev?.terms) return { verified: false, code: 'malformed', detail: 'x401 evidence needs the terms of the request this site issued' }
      const claims = await x401VerifyDelegation(ev.delegation, { terms: ev.terms, acceptedServices: ctx.acceptedServices, keyFor: ctx.keyFor, now: ctx.now })
      let bound = null
      if (ev.retry) bound = await x401VerifyRetry(ev.retry, { delegation: ev.delegation, approval: claims, now: ctx.now })
      return { verified: true, issuer: claims.iss, subject: claims.principal ?? claims.sub ?? null, use: { kind: 'x401 delegation', jti: claims.jti, exp: claims.exp },
        detail: [`x401 proof for ${ev.terms.method} ${ev.terms.url}`, claims.approved_by === 'user' ? 'the person\'s own yes' : 'a standing permission', bound ? 'the retry signed by the approved agent key' : null].filter(Boolean).join('; ') }
    },
    // evidence: { presentation, transaction_data: [items], nonce } — extensions[...].user_authorization as received.
    // Checked against the company's OWN operation and its own name; nothing is asked of the approval service.
    async user_signature(ev, ctx) {
      if (!ev || typeof ev.presentation !== 'string' || !Array.isArray(ev.transaction_data) || typeof ev.nonce !== 'string') return { verified: false, code: 'malformed', detail: 'a person\'s signature needs presentation, transaction_data and nonce' }
      if (!userRoots.length) return { verified: false, code: 'issuer_not_trusted', detail: 'this company accepts no credential issuer for a person\'s own signature' }
      // the approval service names the signature it saw: a different one beside its approval is refused
      const named = ctx.approval?.user_authorization_hash
      if (named !== undefined && named !== (await sha256B64u(ev.presentation))) throw sigFail('approval_mismatch', 'the approval service names another signature than the one sent')
      const enrolledJkt = userKeyFor ? (await userKeyFor({ operation: ctx.operation, approval: ctx.approval })) ?? undefined : undefined
      const r = await verifyCarriedOperationApproval(ev.presentation, { operation: ctx.operation, transactionData: ev.transaction_data, aud: ctx.audience, nonce: ev.nonce, trust: { roots: userRoots }, ...(enrolledJkt ? { enrolledJkt } : {}), now: ctx.now })
      return { verified: true, issuer: r.credential.iss, subject: r.key.jkt, use: { kind: 'person\'s signature', nonce: `user:${ev.nonce}`, exp: r.signed_at + 900 },
        detail: ['the person\'s own device key signed this operation', r.credential.identity?.assurance_level ? `credential says ${r.credential.identity.assurance_level}` : null, r.input_type ? `unlocked by ${r.input_type.replace('_', ' ')}` : null,
          named !== undefined ? 'the same signature the approval service names' : null, enrolledJkt ? 'by the key enrolled for this account' : null].filter(Boolean).join('; ') }
    },
    // evidence: { format: 'ap2', mandate, vct?, nonce? } or { format: 'vi', chain }
    async mandate(ev, ctx) {
      if (ev?.format === 'vi') {
        const r = await verifyViChain(ev.chain, { rootKeys: viRootKeys, referenceKeys: viReferenceKeys, now: ctx.now })
        const pay = r.summary?.payment
        return { verified: r.ok, code: r.ok ? undefined : r.valid ? 'root_not_trusted' : 'invalid', issuer: r.summary?.network ?? null, subject: r.summary?.user ?? null,
          detail: r.ok ? `Verifiable Intent, ${r.mode} mode${pay?.amount ? `, ${pay.amount.currency ?? ''} ${pay.amount.amount ?? ''}`.trimEnd() : ''}` : (r.checks.find((c) => !c.ok)?.detail ?? 'the chain does not verify') }
      }
      if (ev?.format === 'ap2') {
        const vct = ev.vct ?? AP2_PAYMENT_VCT
        if (![AP2_PAYMENT_VCT, AP2_CHECKOUT_VCT].includes(vct)) return { verified: false, code: 'malformed', detail: `an AP2 mandate is ${AP2_PAYMENT_VCT} or ${AP2_CHECKOUT_VCT}` }
        let head = null; try { head = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(String(ev.mandate).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)))) } catch { /* verifyMandate says why */ }
        const keys = head?.iss ? await ap2Keys(head.iss) : []
        const c = await verifyMandate(ev.mandate, keys, { vct, now: ctx.now, aud: ap2Audience ?? ctx.audience ?? null, nonce: ev.nonce ?? null }).catch((e) => { throw sigFail(e.message, `the AP2 mandate does not verify (${e.message})`) })
        const amt = c.payment_amount
        return { verified: true, issuer: c.iss ?? null, subject: c.sub ?? null, detail: `AP2 ${vct}${amt ? `, ${amt.currency} ${amt.amount}` : ''}` }
      }
      return { verified: false, code: 'malformed', detail: 'mandate evidence needs format ap2 or vi' }
    },
  }
}
