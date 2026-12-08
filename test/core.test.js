import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, existsSync, cpSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { collectComponents, toCycloneDX } from '../src/sbom.js'
import { queryOsv, markExploited, shouldFail, severityOf, sortFindings } from '../src/vulns.js'
import { checkRepo, readinessScore, securityTxtTemplate } from '../src/checks.js'
import { run } from '../src/run.js'

const fx = join(import.meta.dirname, 'fixtures')

test('collects across ecosystems and excludes dev by default', () => {
  const { components, files, errors } = collectComponents(fx)
  assert.equal(errors.length, 0)
  assert.equal(files.length, 14)
  assert.ok(!components.some(c => c.dev))
  assert.ok(components.some(c => c.ecosystem === 'pub'))
  const withDev = collectComponents(fx, { includeDev: true }).components
  assert.ok(withDev.length > components.length)
})

test('CycloneDX shape', () => {
  const { components } = collectComponents(join(fx, 'npm'))
  const bom = toCycloneDX(components, { name: 'demo', version: '1.0.0' })
  assert.equal(bom.bomFormat, 'CycloneDX')
  assert.equal(bom.specVersion, '1.6')
  assert.equal(bom.components.length, 3)
  assert.deepEqual(bom.dependencies[0].dependsOn.sort(), ['pkg:npm/%40scope/ui@2.0.0', 'pkg:npm/lodash@4.17.15'])
})

function fakeFetch(routes) {
  return async (url, init) => {
    for (const [pattern, body] of routes) if (url.includes(pattern)) return { ok: true, status: 200, json: async () => (typeof body === 'function' ? body(JSON.parse(init?.body ?? 'null')) : body) }
    return { ok: false, status: 404, json: async () => ({}) }
  }
}

test('OSV results, alias dedupe, KEV marking, fail policy', async () => {
  const comps = [{ name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15', direct: true }, { name: 'ok', version: '1.0.0', purl: 'pkg:npm/ok@1.0.0', direct: true }]
  const fetchFn = fakeFetch([
    ['/v1/querybatch', () => ({ results: [{ vulns: [{ id: 'GHSA-1' }, { id: 'CVE-2020-8203' }] }, {}] })],
    ['/v1/vulns/GHSA-1', { id: 'GHSA-1', aliases: ['CVE-2020-8203'], database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.19' }] }] }] }],
    ['/v1/vulns/CVE-2020-8203', { id: 'CVE-2020-8203', aliases: ['GHSA-1'] }],
  ])
  const f = await queryOsv(comps, { fetchFn })
  assert.equal(f.length, 1)
  assert.equal(f[0].severity, 'HIGH')
  assert.deepEqual(f[0].fixed, ['4.17.19'])
  assert.equal(shouldFail(f, 'exploited'), false)
  assert.equal(shouldFail(f, 'high'), true)
  markExploited(f, new Map([['CVE-2020-8203', { source: 'CISA KEV', id: 'CVE-2020-8203', since: '2026-01-01' }]]), null)
  assert.equal(f[0].exploited, true)
  assert.equal(shouldFail(f, 'exploited'), true)
  assert.equal(shouldFail(f, 'none'), false)
})

test('severity fallback and sort puts exploited first', () => {
  assert.equal(severityOf({ affected: [{ ecosystem_specific: { severity: 'medium' } }] }), 'MODERATE')
  assert.equal(severityOf({}), 'UNKNOWN')
  const mk = (n, s, e) => ({ component: { name: n }, severity: s, exploited: e })
  assert.deepEqual(sortFindings([mk('a', 'CRITICAL', false), mk('b', 'LOW', true)]).map(x => x.component.name), ['b', 'a'])
})

test('repo checks, support period from SECURITY.md, expired security.txt', () => {
  const d = mkdtempSync(join(tmpdir(), 'pp-'))
  writeFileSync(join(d, 'SECURITY.md'), 'Supported until 2031-12-31.')
  mkdirSync(join(d, '.well-known'))
  writeFileSync(join(d, '.well-known', 'security.txt'), 'Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z\n')
  const r = checkRepo(d)
  assert.equal(r.supportStatus, 'ok')
  assert.equal(r.supportPeriodEnd, '2031-12-31')
  assert.equal(r.securityTxtExpired, true)
  assert.equal(readinessScore({ sbomOk: true, vulnCheckOk: true, findings: [], repo: r }), 90)
  assert.match(securityTxtTemplate({ contact: 'sec@x.io' }), /^Contact: mailto:sec@x\.io\nExpires: \d{4}-/)
})

test('end-to-end run with fake network writes SBOM and templates', async () => {
  const d = mkdtempSync(join(tmpdir(), 'pp-'))
  cpSync(join(fx, 'npm'), d, { recursive: true })
  const fetchFn = fakeFetch([['/v1/querybatch', () => ({ results: [{}, {}, {}] })], ['known_exploited', { vulnerabilities: [] }]])
  const logs = []
  const r = await run({ path: d, sbomFile: 'sbom.json', failOn: 'exploited', writeTemplates: true, securityContact: 'sec@x.io', supportPeriodEnd: '2032-01-01', osvUrl: 'https://osv', kevUrl: 'https://kev/known_exploited.json' }, { fetchFn, log: m => logs.push(m) })
  assert.equal(r.failed, false)
  assert.equal(r.outputs.components, 3)
  assert.ok(existsSync(join(d, 'sbom.json')))
  assert.match(readFileSync(join(d, 'patchpact-templates', 'SECURITY.md'), 'utf8'), /sec@x\.io[\s\S]*2032-01-01/)
  assert.match(r.report, /Readiness: \d+\/100/)
})

test('network failure does not crash; reports not checked', async () => {
  const d = mkdtempSync(join(tmpdir(), 'pp-'))
  cpSync(join(fx, 'npm'), d, { recursive: true })
  const r = await run({ path: d, failOn: 'exploited', writeTemplates: false }, { fetchFn: async () => { throw new Error('offline') }, log: () => {} })
  assert.match(r.report, /not checked: offline/)
  assert.equal(r.failed, false)
})
