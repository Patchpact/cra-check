import { writeFileSync, mkdirSync, readFileSync, existsSync } from 'node:fs'
import { join, resolve, basename } from 'node:path'
import { collectComponents, toCycloneDX } from './sbom.js'
import { queryOsv, loadKev, loadEuvd, markExploited, sortFindings, shouldFail } from './vulns.js'
import { checkRepo, readinessScore, securityMdTemplate, securityTxtTemplate } from './checks.js'
import { renderReport } from './report.js'
import { badgeSvg } from './badge.js'
import { scanCrypto, toCbomComponents } from './crypto.js'

function productName(root) {
  for (const f of ['package.json', 'composer.json']) {
    const p = join(root, f)
    if (existsSync(p)) { try { const j = JSON.parse(readFileSync(p, 'utf8')); if (j.name) return { name: j.name, version: j.version ?? '0.0.0' } } catch {} }
  }
  return { name: process.env.GITHUB_REPOSITORY?.split('/')[1] ?? basename(resolve(root)), version: process.env.GITHUB_REF_NAME ?? '0.0.0' }
}

export async function run(opts, { fetchFn = fetch, log = console.log } = {}) {
  const root = resolve(opts.path || '.')
  const { files, components, errors } = collectComponents(root, { includeDev: opts.includeDev })
  const product = productName(root)

  const sbomPath = opts.sbomFile || 'patchpact-sbom.cdx.json'
  const sbom = toCycloneDX(components, product)
  const crypto = opts.cryptoScan === false ? null : scanCrypto(root, components)
  if (crypto?.algorithms.length) sbom.components.push(...toCbomComponents(crypto))
  writeFileSync(join(root, sbomPath), JSON.stringify(sbom, null, 2))

  let findings = []
  const vulnCheck = { ok: true }
  const kevCheck = { ok: true }
  if (components.length) {
    try { findings = await queryOsv(components, { baseUrl: opts.osvUrl, fetchFn }) } catch (e) { vulnCheck.ok = false; vulnCheck.error = e.message }
    const [kev, euvd] = await Promise.allSettled([
      loadKev({ url: opts.kevUrl, fetchFn }),
      opts.euvdUrl ? loadEuvd({ url: opts.euvdUrl, fetchFn }) : Promise.resolve(null),
    ])
    const errs = []
    if (kev.status === 'rejected') errs.push(`CISA KEV: ${kev.reason.message}`)
    if (euvd.status === 'rejected') errs.push(`ENISA EUVD: ${euvd.reason.message}`)
    kevCheck.sources = [kev.status === 'fulfilled' && 'CISA KEV', euvd.status === 'fulfilled' && euvd.value && 'ENISA EUVD'].filter(Boolean)
    if (!kevCheck.sources.length) { kevCheck.ok = false; kevCheck.error = errs.join('; ') } else if (errs.length) kevCheck.partial = errs.join('; ')
    markExploited(findings, kev.value, euvd.value)
  }
  findings = sortFindings(findings)

  const repo = checkRepo(root, { supportPeriodEnd: opts.supportPeriodEnd })
  const templates = []
  if (opts.writeTemplates && (!repo.securityMd || !repo.securityTxt)) {
    const dir = join(root, 'patchpact-templates')
    mkdirSync(dir, { recursive: true })
    if (!repo.securityMd) { writeFileSync(join(dir, 'SECURITY.md'), securityMdTemplate({ product: product.name, contact: opts.securityContact, supportEnd: opts.supportPeriodEnd })); templates.push('patchpact-templates/SECURITY.md') }
    if (!repo.securityTxt) { writeFileSync(join(dir, 'security.txt'), securityTxtTemplate({ contact: opts.securityContact })); templates.push('patchpact-templates/security.txt') }
  }

  const score = readinessScore({ sbomOk: components.length > 0, vulnCheckOk: vulnCheck.ok && kevCheck.ok, findings, repo })
  if (opts.badgeFile) writeFileSync(join(root, opts.badgeFile), badgeSvg(score))
  const report = renderReport({ product: product.name, components, files, errors, findings, vulnCheck, kevCheck, repo, score, sbomPath, templates, badgeFile: opts.badgeFile, crypto })
  const failed = shouldFail(findings, opts.failOn)

  for (const f of findings.filter(x => x.exploited)) log(`::error title=Actively exploited vulnerability::${f.component.name}@${f.component.version} ${f.exploitedBy.map(h => h.matched + ' (' + h.source + ')').join(', ')} is known to be actively exploited. CRA Art. 14: 24-hour early warning if your product is affected.`)
  for (const f of findings.filter(x => !x.exploited && ['CRITICAL', 'HIGH'].includes(x.severity))) log(`::warning title=${f.severity} vulnerability::${f.component.name}@${f.component.version} ${f.id}${f.fixed.length ? ' fixed in ' + f.fixed.join(', ') : ''}`)
  for (const a of crypto?.algorithms.filter(x => x.status === 'weak') ?? []) log(`::notice title=Weak cryptography (${a.name})::${a.count} use(s), first in ${a.occurrences[0].location}:${a.occurrences[0].line}. Fine for checksums and cache keys; not for passwords, signatures or encryption.`)
  if (!vulnCheck.ok) log(`::warning title=Vulnerability check failed::${vulnCheck.error}`)
  if (!kevCheck.ok) log(`::warning title=Exploited check failed::${kevCheck.error}`)
  if (kevCheck.partial) log(`::warning title=Exploited check partial::${kevCheck.partial}`)

  return { report, failed, outputs: { 'sbom-path': sbomPath, components: components.length, vulnerabilities: findings.length, exploited: findings.filter(f => f.exploited).length, readiness: score, 'quantum-vulnerable': crypto?.summary.vulnerable ?? 0, 'weak-crypto': crypto?.summary.weak ?? 0 }, findings, crypto, sbom, repo, product }
}
