import { appendFileSync, readFileSync } from 'node:fs'
import { run } from './run.js'
import { upsertPrComment, prNumberFromEvent } from './github.js'
import { uploadDecision, uploadSbom } from './upload.js'

const input = (name, def = '') => (process.env[`INPUT_${name.toUpperCase()}`] ?? def).trim()
const bool = v => /^(true|yes|1)$/i.test(v)

try {
  const { report, failed, outputs, sbom, repo } = await run({
    path: input('path', '.'),
    sbomFile: input('sbom-file', 'patchpact-sbom.cdx.json'),
    includeDev: bool(input('include-dev', 'false')),
    failOn: input('fail-on', 'exploited'),
    securityContact: input('security-contact'),
    supportPeriodEnd: input('support-period-end'),
    writeTemplates: bool(input('write-templates', 'true')),
    osvUrl: input('osv-url', 'https://api.osv.dev'),
    kevUrl: input('kev-url', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
    euvdUrl: input('euvd-url', 'https://euvdservices.enisa.europa.eu/api/search'),
    badgeFile: input('badge-file', 'patchpact-badge.svg'),
    cryptoScan: bool(input('crypto-scan', 'true')),
  })
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report + '\n')
  else console.log(report)
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(outputs).map(([k, v]) => `${k}=${v}`).join('\n') + '\n')
  const token = input('github-token')
  const prNumber = process.env.GITHUB_EVENT_PATH ? prNumberFromEvent(process.env.GITHUB_EVENT_PATH) : null
  if (bool(input('comment-on-pr', 'true')) && token && prNumber && process.env.GITHUB_REPOSITORY) {
    try {
      const action = await upsertPrComment({ token, repo: process.env.GITHUB_REPOSITORY, prNumber, body: report, apiUrl: process.env.GITHUB_API_URL || 'https://api.github.com' })
      console.log(`Patchpact: PR comment ${action}.`)
    } catch (e) {
      console.log(`::warning title=PR comment skipped::${e.message}. Pull requests from forks and workflows without "pull-requests: write" cannot comment; the report is in the job summary.`)
    }
  }
  const ppToken = input('patchpact-token')
  if (ppToken) {
    let event = null
    try { event = process.env.GITHUB_EVENT_PATH ? JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')) : null } catch {}
    const d = uploadDecision(process.env, event)
    if (!d.ok) console.log(`Patchpact: SBOM not uploaded (${d.reason}).`)
    else {
      try {
        const r = await uploadSbom({
          url: input('patchpact-url', 'https://patchpact.com'), token: ppToken, sbom, repo, version: d.version,
          git: { repository: process.env.GITHUB_REPOSITORY, ref: process.env.GITHUB_REF, sha: process.env.GITHUB_SHA },
        })
        console.log(`Patchpact: SBOM uploaded (${r.components} components${r.changed === false ? ', unchanged' : ''}). Dashboard: ${r.dashboard}`)
      } catch (e) {
        console.log(`::warning title=Patchpact upload failed::${e.message}. The check above still ran; monitoring uses the last SBOM received.`)
      }
    }
  }
  if (failed) { console.log(`::error::Patchpact: failing because fail-on=${input('fail-on', 'exploited')} matched.`); process.exitCode = 1 }
} catch (e) {
  console.log(`::error::Patchpact failed: ${e.stack || e.message}`)
  process.exitCode = 1
}
