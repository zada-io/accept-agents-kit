#!/usr/bin/env node
// node check-discovery.js shop.example [https://mcp.zada.io]
// Reads what your shop publishes for everyone, the way an approval service reads it, and says what is missing.
// It signs in nowhere and sends nothing but GET requests to your public addresses and the approval service's key set.
import { realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { papCompanyEntryProblems, PAP_EXTENSION, PAP_EXTENSION_VERSION } from './zada-signed-approval.js'

// The Company's issuer, found as an approval service finds it (the approval's `aud` must equal it).
// Protocol 0.4 and later (§3.2): from the DOMAIN's protected resource metadata, which must be for https://{domain}; one
// authorization server is the issuer, several are chosen between by auth.issuer; the issuer's metadata must list the
// domain in protected_resources. A 404, or no authorization server, is a Company without an issuer: https://{domain}.
// Protocol 0.1 / 0.2: auth.issuer. get(url) → { status, doc } or null when unreachable.
export async function findIssuer(served, doc, get) {
  const self = `https://${served}`
  if (['0.1', '0.2'].includes(String(doc.protocol_version))) return doc.auth?.issuer ? { issuer: doc.auth.issuer } : { problem: `${served} names no auth.issuer (protocol ${doc.protocol_version})` }
  const r = await get(`${self}/.well-known/oauth-protected-resource`)
  if (!r || (r.status !== 200 && r.status !== 404)) return { problem: `${self}/.well-known/oauth-protected-resource cannot be read` }
  if (r.status === 404) return doc.auth?.issuer ? { problem: `${served} names an issuer but publishes no protected resource metadata` } : { issuer: self }
  const prm = r.doc
  if (!prm || prm.resource !== self) return { problem: `${self}/.well-known/oauth-protected-resource is not for ${self} (its resource must be exactly that)` }
  const servers = Array.isArray(prm.authorization_servers) ? prm.authorization_servers.filter((x) => typeof x === 'string') : []
  if (!servers.length) return doc.auth?.issuer ? { problem: `${served} names an issuer its protected resource metadata does not list` } : { issuer: self }
  const issuer = servers.length === 1 ? servers[0] : doc.auth?.issuer
  if (!servers.includes(issuer) || (doc.auth?.issuer !== undefined && doc.auth.issuer !== issuer)) return { problem: `${served} does not say which of its authorization servers personal agents use (set auth.issuer)` }
  let iss; try { iss = new URL(issuer) } catch { return { problem: `${served} names an issuer that is not an address` } }
  if (iss.protocol !== 'https:' || iss.search || iss.hash) return { problem: `${served} names an issuer that is not a plain https address` }
  const metaUrl = `${iss.origin}/.well-known/oauth-authorization-server${iss.pathname === '/' ? '' : iss.pathname}`
  const meta = (await get(metaUrl))?.doc
  if (meta?.issuer !== issuer) return { problem: `the issuer's metadata at ${metaUrl} does not name ${issuer}` }
  const lists = Array.isArray(meta.protected_resources) && meta.protected_resources.some((x) => typeof x === 'string' && x.replace(/^https:\/\/[^/]+/, (h) => h.toLowerCase()) === self)
  if (!lists) return { problem: `the issuer ${issuer} does not list ${self} among its protected_resources` }
  return { issuer }
}

async function main() {
  const domain = String(process.argv[2] ?? '').toLowerCase().replace(/^https:\/\//, '').replace(/\/.*$/, ''), service = process.argv[3] ?? 'https://mcp.zada.io'
  if (!domain) { console.error('usage: node check-discovery.js <your domain> [approval service issuer]'); process.exit(2) }
  const fetchJson = async (url) => { const r = await fetch(url, { headers: { Accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(8000) }).catch(() => null); return r ? { status: r.status, doc: r.ok ? await r.json().catch(() => null) : null } : null }
  const get = async (url) => { const r = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000) }).catch(() => null); return r?.ok ? { doc: await r.json().catch(() => null), host: new URL(r.url).hostname } : null }
  const problems = [], notes = []
  const got = await get(`https://${domain}/.well-known/poppy.json`)
  if (!got?.doc) problems.push(`https://${domain}/.well-known/poppy.json cannot be read as JSON`)
  else {
    const found = await findIssuer(got.host, got.doc, fetchJson)
    if (found.problem) problems.push(found.problem)
    const issuer = found.issuer ?? `https://${got.host}`
    problems.push(...papCompanyEntryProblems(got.doc, { servedHost: got.host, issuer, service }))
    const listed = got.doc.extensions?.[PAP_EXTENSION], e = (Array.isArray(listed) ? listed : [listed]).find((x) => x && String(x.version) === PAP_EXTENSION_VERSION)
    notes.push(found.issuer ? `protocol version ${got.doc.protocol_version ?? '?'}; issuer ${issuer}; the approval's audience must equal this issuer` : `protocol version ${got.doc.protocol_version ?? '?'}; the issuer could not be established`)
    if (e?.level === 2 && typeof e.jwks_uri === 'string') {
      const set = await get(e.jwks_uri), keys = set?.doc?.keys
      if (!Array.isArray(keys) || !keys.length) problems.push(`${e.jwks_uri} serves no key set`)
      else if (!keys.every((k) => k.kty === 'EC' && k.crv === 'P-256' && typeof k.kid === 'string' && k.d === undefined)) problems.push('every receipt key must be a public P-256 key with a kid (and no private part)')
      else notes.push(`${keys.length} receipt key(s) published`)
    }
  }
  const svc = await get(`${service}/.well-known/jwks.json`)
  if (!Array.isArray(svc?.doc?.keys) || !svc.doc.keys.length) problems.push(`the approval service's key set at ${service}/.well-known/jwks.json cannot be read from here`)
  else notes.push(`approval service ${service} publishes ${svc.doc.keys.length} key(s): ${svc.doc.keys.map((k) => k.kid).join(', ')}`)
  for (const n of notes) console.log(`note  ${n}`)
  for (const p of problems) console.log(`FIX   ${p}`)
  console.log(problems.length ? `\n${problems.length} thing(s) to fix.` : '\nYour discovery entry is usable.')
  process.exit(problems.length ? 1 : 0)
}

// Run as a script (not when imported). Real paths, so a kit under a symlinked folder (macOS /tmp, /var) still runs.
const real = (f) => { try { return realpathSync(f) } catch { return f } }
if (process.argv[1] && real(process.argv[1]) === real(fileURLToPath(import.meta.url))) await main()
