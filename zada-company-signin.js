// GENERATED from ZADA's source (encoding, jose, pap-company-signin) by scripts/build-shop-kit.js — do not edit here.
// Sign-in for personal agents, the company's side: createCompanySignin (README.md, "Let an agent sign in for a customer").
// Do not import this file together with zada-signed-approval.js in ONE module scope under the same names: import what you need by name.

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

// ---- pap-company-signin.js
// SIGN-IN FOR PERSONAL AGENTS, THE COMPANY'S SIDE (19 Nov 2026; docs/company-signins.md, docs/shop-kit.md).
// What a company runs so that a personal agent (ZADA, or any other that follows the Personal Agent Protocol) can sign
// in for one of its customers: the customer signs in on the COMPANY'S OWN page and agrees; the agent gets a token that
// stands for that customer and nothing else. This is OAuth 2.1 as the protocol profiles it (PAP 1.0 §4.1–4.5):
//   - the agent is identified by the URL of a metadata document it publishes (no registration, no shared secret);
//   - it proves itself with a signed assertion checked against the key set that document names (private_key_jwt);
//   - authorization code + PKCE S256, single use, two minutes;
//   - tokens bound to a key the agent holds (DPoP, RFC 9449) whenever the agent offers one;
//   - refresh and revocation.
// No dependencies, WebCrypto only. YOU bring three things: a store (a table or key-value store: get / set with a
// lifetime / del), your own sign-in page, and the list of agents you accept. Tokens are random strings; the store keeps
// only their SHA-256.
//
//   const signin = createCompanySignin({ issuer: 'https://your-company.example', domain: 'your-company.example',
//     clients: ['https://mcp.zada.io/oauth/pap-agent.json'], scopes: ['account'], store })
//   (endpoints: { authorize, token, revoke } when those addresses are not under the issuer)
//   GET  /.well-known/oauth-authorization-server → signin.metadata()
//   GET  /.well-known/oauth-protected-resource   → signin.protectedResource()
//   GET  /oauth/authorize  → const a = await signin.authorizeRequest(query); a.redirect ? redirect : show YOUR page (a.request.client_name asks)
//   POST /oauth/authorize  → after YOUR sign-in: redirect to await signin.approve(query, yourUserId)  (or signin.deny(query))
//   POST /oauth/token      → const r = await signin.token(form, headers); respond(r.status, r.body)
//   POST /oauth/revoke     → const r = await signin.revoke(form); respond(r.status, r.body)
//   your API               → const who = await signin.authenticate({ authorization, dpop, method, url }); who?.user is yourUserId



export const SIGNIN_CODE_SECONDS = 120
export const SIGNIN_ACCESS_SECONDS = 3600
export const SIGNIN_REFRESH_SECONDS = 30 * 86400
export const SIGNIN_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
const SIGNIN_PROOF_WINDOW = 300 // seconds a DPoP proof or a client assertion may be off our clock

const signinRand = (n = 32) => b64uEncode(crypto.getRandomValues(new Uint8Array(n)))
// RFC 7638 thumbprint of a P-256 public key.
export const signinJkt = (jwk) => sha256B64u(`{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`)
const signinHtu = (url) => { const u = new URL(url); return `${u.origin}${u.pathname}` }
const signinHead = (headers, name) => (typeof headers?.get === 'function' ? headers.get(name) : headers?.[name] ?? headers?.[name.toLowerCase()]) ?? null
const signinParams = (p) => (p instanceof URLSearchParams ? p : new URLSearchParams(p ?? {}))
const signinRefuse = (error, description, status = 400) => ({ status, body: { error, error_description: description } })

// A store for tests and single-process demos. A real company uses a table: the entries must outlive one request.
export function signinMemoryStore(now = () => Math.floor(Date.now() / 1000), entries = []) {
  const m = new Map(entries)
  return {
    get: async (k) => { const e = m.get(k); if (!e) return null; if (e.exp <= now()) { m.delete(k); return null } return e.v },
    set: async (k, v, ttl) => { m.set(k, { v, exp: now() + ttl }) },
    del: async (k) => { m.delete(k) },
    entries: () => [...m].filter(([, e]) => e.exp > now()),
  }
}

export function createCompanySignin({ issuer, domain, clients = [], scopes = [], store, fetch: get = (...a) => globalThis.fetch(...a), now = () => Math.floor(Date.now() / 1000),
  paths = { authorize: '/oauth/authorize', token: '/oauth/token', revoke: '/oauth/revoke' }, endpoints = {} }) {
  if (!issuer || !domain || !store) throw new Error('createCompanySignin needs issuer, domain and store')
  // endpoints: { authorize, token, revoke } as full https addresses, when they do not live under the issuer (a sign-in page
  // on your site, the token endpoint on an API host). The agent must be able to call exactly these addresses.
  const self = `https://${domain}`, at = (p) => ({ [paths.authorize]: endpoints.authorize, [paths.token]: endpoints.token, [paths.revoke]: endpoints.revoke })[p] ?? `${issuer}${p}`
  const docs = new Map() // client metadata documents and key sets, kept five minutes

  const metadata = () => ({ issuer, authorization_endpoint: at(paths.authorize), token_endpoint: at(paths.token), revocation_endpoint: at(paths.revoke),
    response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt'], token_endpoint_auth_signing_alg_values_supported: ['ES256'], dpop_signing_alg_values_supported: ['ES256'],
    client_id_metadata_document_supported: true, authorization_response_iss_parameter_supported: true, scopes_supported: scopes,
    protected_resources: [self], poppy_domains: [domain] }) // protected_resources: protocol 0.4 and later; poppy_domains: 0.1 / 0.2
  const protectedResource = () => ({ resource: self, authorization_servers: [issuer] })

  async function readJson(url) {
    const hit = docs.get(url)
    if (hit && hit.exp > now()) return hit.v
    const r = await get(url, { headers: { Accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(8000) }).catch(() => null)
    const v = r?.ok ? await r.json().catch(() => null) : null
    if (v) docs.set(url, { v, exp: now() + 300 })
    return v
  }
  // The agent, from the metadata document its client_id names. Only agents you listed (or '*': any https document).
  async function client(clientId) {
    if (typeof clientId !== 'string' || !(clients.includes(clientId) || clients.includes('*'))) return null
    let u; try { u = new URL(clientId) } catch { return null }
    if (u.protocol !== 'https:') return null
    const doc = await readJson(clientId)
    if (doc?.client_id !== clientId || !Array.isArray(doc.redirect_uris) || typeof doc.jwks_uri !== 'string') return null
    let j; try { j = new URL(doc.jwks_uri) } catch { return null }
    if (j.protocol !== 'https:' || j.host !== u.host) return null // the keys live where the document lives
    return { client_id: clientId, client_name: typeof doc.client_name === 'string' ? doc.client_name.slice(0, 80) : u.host, redirect_uris: doc.redirect_uris.filter((x) => typeof x === 'string'), jwks_uri: doc.jwks_uri }
  }
  const once = async (kind, jti, ttl) => { const k = `jti:${kind}:${await sha256Hex(String(jti))}`; if (await store.get(k)) return false; await store.set(k, 1, ttl); return true }

  // Step 1: what arrived at your authorization page. → { request } to show the person, { redirect } to send them back
  // with an error, or { error } when the agent or its return address cannot be trusted (then show an error; never redirect).
  async function authorizeRequest(params) {
    const q = signinParams(params), c = await client(q.get('client_id'))
    if (!c) return { error: 'invalid_client', error_description: 'this agent is not one this company accepts, or its metadata document cannot be read' }
    const redirectUri = q.get('redirect_uri')
    if (!c.redirect_uris.includes(redirectUri)) return { error: 'invalid_request', error_description: 'redirect_uri is not one the agent publishes' }
    const back = (error, description) => { const u = new URL(redirectUri); u.searchParams.set('error', error); if (description) u.searchParams.set('error_description', description); if (q.get('state')) u.searchParams.set('state', q.get('state')); u.searchParams.set('iss', issuer); return { redirect: u.href } }
    if (q.get('response_type') !== 'code') return back('unsupported_response_type', 'response_type must be code')
    if (!q.get('state')) return back('invalid_request', 'state is required')
    if (q.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge') ?? '')) return back('invalid_request', 'PKCE with S256 is required')
    const asked = (q.get('scope') ?? '').split(' ').filter(Boolean), scope = (scopes.length ? asked.filter((s) => scopes.includes(s)) : asked).join(' ')
    const jkt = q.get('dpop_jkt')
    if (jkt !== null && !/^[A-Za-z0-9_-]{43}$/.test(jkt)) return back('invalid_request', 'dpop_jkt is not a key thumbprint')
    return { request: { client_id: c.client_id, client_name: c.client_name, redirect_uri: redirectUri, scope, state: q.get('state'), code_challenge: q.get('code_challenge'), dpop_jkt: jkt }, deny: () => back('access_denied', 'the person said no').redirect }
  }
  // Step 2: the person signed in on YOUR page and agreed. → the address to send their browser to.
  async function approve(params, user) {
    if (typeof user !== 'string' || !user) throw new Error('approve needs your id for the signed-in customer')
    const a = await authorizeRequest(params)
    if (!a.request) return a
    const code = signinRand(), r = a.request
    await store.set(`code:${await sha256Hex(code)}`, { client_id: r.client_id, redirect_uri: r.redirect_uri, scope: r.scope, code_challenge: r.code_challenge, dpop_jkt: r.dpop_jkt, user }, SIGNIN_CODE_SECONDS)
    const u = new URL(r.redirect_uri); u.searchParams.set('code', code); u.searchParams.set('state', r.state); u.searchParams.set('iss', issuer)
    return { redirect: u.href }
  }
  async function deny(params) { const a = await authorizeRequest(params); return a.request ? { redirect: a.deny() } : a }

  // The agent proves which agent it is: an assertion signed by a key in its published key set, made for THIS issuer.
  async function clientAuth(form) {
    const c = await client(form.get('client_id'))
    if (!c || form.get('client_assertion_type') !== SIGNIN_ASSERTION_TYPE) return null
    let a; try { a = decodeJws(form.get('client_assertion') ?? '') } catch { return null }
    const p = a.payload, t = now(), aud = Array.isArray(p.aud) && p.aud.length === 1 ? p.aud[0] : p.aud
    if (p.iss !== c.client_id || p.sub !== c.client_id || aud !== issuer || !Number.isFinite(p.exp) || p.exp <= t || p.exp > t + 600 || typeof p.jti !== 'string') return null
    const set = await readJson(c.jwks_uri), keys = Array.isArray(set?.keys) ? set.keys : []
    const key = keys.find((k) => k.kid === a.header.kid) ?? (keys.length === 1 ? keys[0] : null)
    if (!key) return null
    try { await verifyJws(form.get('client_assertion'), await importPublicJwk({ kty: key.kty, crv: key.crv, x: key.x, y: key.y })) } catch { return null }
    if (!(await once('assertion', `${c.client_id} ${p.jti}`, 660))) return null
    return c
  }
  // A DPoP proof (RFC 9449 §4.3). → the key's thumbprint, or null when there is no valid proof.
  async function proofKey(proof, { method, url, accessToken = null }) {
    if (typeof proof !== 'string' || !proof) return null
    let d; try { d = decodeJws(proof) } catch { return null }
    const jwk = d.header.jwk
    if (d.header.typ !== 'dpop+jwt' || d.header.alg !== 'ES256' || !jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || jwk.d !== undefined) return null
    try { await verifyJws(proof, await importPublicJwk({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y })) } catch { return null }
    const p = d.payload
    if (p.htm !== method || p.htu !== signinHtu(url) || !Number.isFinite(p.iat) || Math.abs(now() - p.iat) > SIGNIN_PROOF_WINDOW || typeof p.jti !== 'string') return null
    if (accessToken && p.ath !== await sha256B64u(accessToken)) return null
    const jkt = await signinJkt(jwk)
    if (!(await once('dpop', `${jkt} ${p.jti}`, SIGNIN_PROOF_WINDOW * 2))) return null
    return jkt
  }
  async function issue(rec, refresh = null) {
    const access = signinRand(), rt = refresh ?? signinRand(), rtHash = await sha256Hex(rt)
    if (!refresh) await store.set(`rt:${rtHash}`, rec, SIGNIN_REFRESH_SECONDS)
    await store.set(`at:${await sha256Hex(access)}`, { ...rec, rt: rtHash }, SIGNIN_ACCESS_SECONDS)
    return { status: 200, body: { access_token: access, token_type: rec.jkt ? 'DPoP' : 'Bearer', expires_in: SIGNIN_ACCESS_SECONDS, ...(refresh ? {} : { refresh_token: rt }), scope: rec.scope } }
  }
  // POST to the token endpoint. form: the urlencoded body; headers: the request's headers (for DPoP).
  async function token(form, headers = {}) {
    const f = signinParams(form), c = await clientAuth(f)
    if (!c) return signinRefuse('invalid_client', 'the client assertion is missing, not for this issuer, expired, reused, or not signed by a key the agent publishes', 401)
    const proof = signinHead(headers, 'DPoP')
    const jkt = proof ? await proofKey(proof, { method: 'POST', url: at(paths.token) }) : null
    if (proof && !jkt) return signinRefuse('invalid_dpop_proof', 'the DPoP proof does not check out for this request')
    if (f.get('grant_type') === 'authorization_code') {
      const k = `code:${await sha256Hex(f.get('code') ?? '')}`, rec = await store.get(k)
      await store.del(k) // single use, whatever happens next
      if (!rec || rec.client_id !== c.client_id || rec.redirect_uri !== f.get('redirect_uri')) return signinRefuse('invalid_grant', 'the code is unknown, used, expired, or was given to another agent')
      if ((await sha256B64u(f.get('code_verifier') ?? '')) !== rec.code_challenge) return signinRefuse('invalid_grant', 'PKCE verification failed')
      if (rec.dpop_jkt && rec.dpop_jkt !== jkt) return signinRefuse('invalid_dpop_proof', 'this code is bound to a DPoP key: send a proof with that key')
      return issue({ user: rec.user, client_id: c.client_id, scope: rec.scope, jkt })
    }
    if (f.get('grant_type') === 'refresh_token') {
      const rt = f.get('refresh_token') ?? '', rec = await store.get(`rt:${await sha256Hex(rt)}`)
      if (!rec || rec.client_id !== c.client_id) return signinRefuse('invalid_grant', 'the refresh token is unknown, revoked or expired')
      if (rec.jkt && rec.jkt !== jkt) return signinRefuse('invalid_dpop_proof', 'this sign-in is bound to a DPoP key: send a proof with that key')
      return issue(rec, rt) // the refresh token stays the same until it is revoked or expires
    }
    return signinRefuse('unsupported_grant_type', 'authorization_code or refresh_token')
  }
  // POST to the revocation endpoint (RFC 7009): the agent signs out. Ends the sign-in whichever token is named.
  async function revoke(form) {
    const f = signinParams(form), c = await clientAuth(f)
    if (!c) return signinRefuse('invalid_client', 'the client assertion is missing or does not check out', 401)
    const h = await sha256Hex(f.get('token') ?? ''), a = await store.get(`at:${h}`), r = await store.get(`rt:${h}`)
    if (r?.client_id === c.client_id) await store.del(`rt:${h}`)
    if (a?.client_id === c.client_id) { await store.del(`at:${h}`); await store.del(`rt:${a.rt}`) }
    return { status: 200, body: {} }
  }
  // On every API request. → { user, scope, client_id } or null. A key-bound token needs `Authorization: DPoP …` and a proof.
  async function authenticate({ authorization, dpop = null, method, url }) {
    const m = /^(Bearer|DPoP) (\S+)$/i.exec(authorization ?? '')
    if (!m) return null
    const rec = await store.get(`at:${await sha256Hex(m[2])}`)
    if (!rec || !(await store.get(`rt:${rec.rt}`))) return null // signed out: the access token goes with the sign-in
    if (rec.jkt) { if (m[1].toLowerCase() !== 'dpop' || (await proofKey(dpop, { method, url, accessToken: m[2] })) !== rec.jkt) return null }
    else if (m[1].toLowerCase() !== 'bearer') return null
    return { user: rec.user, scope: rec.scope, client_id: rec.client_id }
  }
  return { metadata, protectedResource, authorizeRequest, approve, deny, token, revoke, authenticate, paths }
}
