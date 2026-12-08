import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadEuvd, markExploited } from '../src/vulns.js'
import { upsertPrComment, prNumberFromEvent, MARKER } from '../src/github.js'
import { badgeSvg, badgeColor } from '../src/badge.js'

const json = body => ({ ok: true, status: 200, json: async () => body })

test('EUVD: pages through results and indexes every alias', async () => {
  const calls = []
  const fetchFn = async url => {
    calls.push(url)
    const page = Number(new URL(url).searchParams.get('page'))
    return json({ total: 250, items: [{ id: `EUVD-${page}`, aliases: `CVE-2026-${page}\nGHSA-${page}\n`, exploitedSince: 'Dec 7, 2026, 12:00:00 AM' }] })
  }
  const m = await loadEuvd({ url: 'https://euvd/api/search', fetchFn })
  assert.equal(calls.length, 3)
  assert.equal(m.get('GHSA-2').id, 'EUVD-2')
  assert.equal(m.get('CVE-2026-0').source, 'ENISA EUVD')
  assert.equal(m.get('CVE-2026-1').since, '2026-12-07')
})

test('markExploited combines sources', () => {
  const f = [{ id: 'GHSA-x', aliases: ['CVE-1'], exploited: false }]
  markExploited(f, new Map([['CVE-1', { source: 'CISA KEV', id: 'CVE-1' }]]), new Map([['GHSA-x', { source: 'ENISA EUVD', id: 'EUVD-1' }]]))
  assert.equal(f[0].exploited, true)
  assert.deepEqual(f[0].exploitedBy.map(h => h.source), ['CISA KEV', 'ENISA EUVD'])
})

test('PR comment: creates, then updates the same comment', async () => {
  const store = []
  const fetchFn = async (url, init = {}) => {
    if (!init.method) return json(store)
    const body = JSON.parse(init.body).body
    if (init.method === 'POST') { store.push({ id: 7, body }); return json(store[0]) }
    if (init.method === 'PATCH') { assert.match(url, /comments\/7$/); store[0].body = body; return json(store[0]) }
  }
  assert.equal(await upsertPrComment({ token: 't', repo: 'o/r', prNumber: 3, body: 'one', fetchFn }), 'created')
  assert.equal(await upsertPrComment({ token: 't', repo: 'o/r', prNumber: 3, body: 'two', fetchFn }), 'updated')
  assert.equal(store.length, 1)
  assert.equal(store[0].body, `${MARKER}\ntwo`)
})

test('PR comment: permission error surfaces', async () => {
  const fetchFn = async () => ({ ok: false, status: 403, json: async () => ({}) })
  await assert.rejects(upsertPrComment({ token: 't', repo: 'o/r', prNumber: 3, body: 'x', fetchFn }), /HTTP 403/)
})

test('PR number from event payload', () => {
  const d = mkdtempSync(join(tmpdir(), 'pp-'))
  writeFileSync(join(d, 'e.json'), JSON.stringify({ pull_request: { number: 42 } }))
  assert.equal(prNumberFromEvent(join(d, 'e.json')), 42)
  assert.equal(prNumberFromEvent(join(d, 'missing.json')), null)
})

test('badge', () => {
  assert.match(badgeSvg(85), /85\/100/)
  assert.equal(badgeColor(85), '#067647')
  assert.equal(badgeColor(60), '#b54708')
  assert.equal(badgeColor(10), '#b42318')
})
