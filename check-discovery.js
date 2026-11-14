#!/usr/bin/env node
// node check-discovery.js shop.example [https://mcp.zada.io]
// Reads what your shop publishes for everyone, the way an approval service reads it, and says what is missing.
// It signs in nowhere and sends nothing but GET requests to your public addresses and the approval service's key set.
import { papCompanyEntryProblems, PAP_EXTENSION, PAP_EXTENSION_VERSION } from './zada-signed-approval.js'
const domain = String(process.argv[2] ?? '').toLowerCase().replace(/^https:\/\//, '').replace(/\/.*$/, ''), service = process.argv[3] ?? 'https://mcp.zada.io'
if (!domain) { console.error('usage: node check-discovery.js <your domain> [approval service issuer]'); process.exit(2) }
const get = async (url) => { const r = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000) }).catch(() => null); return r?.ok ? { doc: await r.json().catch(() => null), host: new URL(r.url).hostname } : null }
const problems = [], notes = []
const got = await get(`https://${domain}/.well-known/poppy.json`)
if (!got?.doc) problems.push(`https://${domain}/.well-known/poppy.json cannot be read as JSON`)
else {
  const issuer = got.doc.auth?.issuer ?? `https://${got.host}`
  problems.push(...papCompanyEntryProblems(got.doc, { servedHost: got.host, issuer, service }))
  const listed = got.doc.extensions?.[PAP_EXTENSION], e = (Array.isArray(listed) ? listed : [listed]).find((x) => x && String(x.version) === PAP_EXTENSION_VERSION)
  notes.push(`protocol version ${got.doc.protocol_version ?? '?'}; issuer ${issuer}; the approval's audience must equal this issuer`)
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
