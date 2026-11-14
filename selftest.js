#!/usr/bin/env node
// node selftest.js — checks that the kit works on this machine: every test vector must give its expected answer.
// vectors.json (v1) covers the approval and receipt checks; vectors-v2.json the agent, principal and amount claims and
// the merchant handshake verifyAgentRequest; vectors-step-up.json the step-up approval (request, answer, approval). To test YOUR OWN implementation (any language), read the files: their
// `about` fields say how.
import { existsSync, readFileSync } from 'node:fs'
import * as api from './zada-signed-approval.js'
import { runStepUpVectors, runVectors } from './run-vectors.js'
let failures = 0
for (const file of ['vectors.json', 'vectors-v2.json', 'vectors-step-up.json']) {
  const url = new URL(`./${file}`, import.meta.url)
  if (!existsSync(url)) continue
  const vectors = JSON.parse(readFileSync(url, 'utf8'))
  const results = await (file === 'vectors-step-up.json' ? runStepUpVectors : runVectors)(api, vectors), failed = results.filter((r) => !r.pass)
  for (const r of results) console.log(`${r.pass ? 'ok  ' : 'FAIL'}  ${r.kind.padEnd(11)} ${r.name}${r.pass ? '' : `  (expected ${r.expect}, got ${r.got})`}`)
  console.log(`\n${results.length - failed.length} of ${results.length} vectors give the expected answer (${file}${vectors.extension ? `: extension ${vectors.extension}, version ${vectors.version}` : ''}).\n`)
  failures += failed.length
}
process.exit(failures ? 1 : 0)
