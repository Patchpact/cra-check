import { test } from 'node:test'
import assert from 'node:assert/strict'
import { uploadDecision, uploadSbom } from '../src/upload.js'

const ev = { repository: { default_branch: 'main' } }
test('uploads from the default branch and tags only', () => {
  assert.equal(uploadDecision({ GITHUB_REF: 'refs/heads/main', GITHUB_EVENT_NAME: 'push' }, ev).ok, true)
  assert.deepEqual(uploadDecision({ GITHUB_REF: 'refs/tags/v1.2.0', GITHUB_EVENT_NAME: 'push' }, ev), { ok: true, version: 'v1.2.0' })
  assert.equal(uploadDecision({ GITHUB_REF: 'refs/heads/feature', GITHUB_EVENT_NAME: 'push' }, ev).ok, false)
  assert.equal(uploadDecision({ GITHUB_REF: 'refs/pull/3/merge', GITHUB_EVENT_NAME: 'pull_request' }, ev).ok, false)
})

test('sends the SBOM with a bearer token and surfaces server errors', async () => {
  let seen
  const ok = async (url, init) => { seen = { url, init }; return new Response(JSON.stringify({ ok: true, components: 2 }), { status: 200 }) }
  const r = await uploadSbom({ url: 'https://pp.test/', token: 'ppk_x', sbom: { bomFormat: 'CycloneDX', components: [] }, repo: { securityMd: 'SECURITY.md', securityTxt: null, supportPeriodEnd: '2030-01-01' }, git: { ref: 'refs/heads/main' }, fetchFn: ok })
  assert.equal(r.components, 2)
  assert.equal(seen.url, 'https://pp.test/api/ingest')
  assert.equal(seen.init.headers.authorization, 'Bearer ppk_x')
  assert.deepEqual(JSON.parse(seen.init.body).repo, { securityMd: true, securityTxt: false, supportPeriodEnd: '2030-01-01' })
  const bad = async () => new Response(JSON.stringify({ statusMessage: 'Invalid upload key' }), { status: 401 })
  await assert.rejects(uploadSbom({ url: 'https://pp.test', token: 'x', sbom: {}, fetchFn: bad }), /401 Invalid upload key/)
})
