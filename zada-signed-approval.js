// GENERATED from ZADA's source (encoding, jose, identity, pap, pap-stepup) by scripts/build-shop-kit.js — do not edit here.
// The signed-approval extension to the Personal Agent Protocol: the merchant handshake (verifyAgentRequest: agent,
// principal and intent in one offline check), the company's check (papVerifyApproval), the terms fingerprint
// (papTermsHash) and the level 2 receipt (papSignReceipt). WebCrypto only, zero dependencies.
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
