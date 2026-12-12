import { HOMEPAGE } from './badge.js'

const ICON = { ok: '✅', no: '❌', warn: '⚠️' }

export function renderReport({ product, components, files, errors, findings, vulnCheck, kevCheck, repo, score, sbomPath, templates, badgeFile, crypto }) {
  const direct = components.filter(c => c.direct).length
  const exploited = findings.filter(f => f.exploited)
  const highFixable = findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity) && f.fixed.length)
  const L = []
  L.push(`## Patchpact · CRA check for ${product}`, '')
  L.push(`**Readiness: ${score}/100** · ${components.length} components · ${exploited.length ? `**${exploited.length} actively exploited**` : 'none actively exploited'}`, '')
  L.push('| Check | Status | CRA |', '|---|---|---|')
  L.push(`| SBOM | ${components.length ? ICON.ok : ICON.no} ${components.length} components (${direct} direct) from ${files.length} file(s) → \`${sbomPath}\` | Annex I Part II(1) |`)
  L.push(`| Known vulnerabilities | ${!vulnCheck.ok ? ICON.warn + ' not checked: ' + vulnCheck.error : findings.length ? `${ICON.warn} ${findings.length} found, ${highFixable.length} critical/high with a fix available` : ICON.ok + ' none found'} | Annex I Part II(2) |`)
  L.push(`| Actively exploited | ${!kevCheck.ok ? ICON.warn + ' not checked: ' + kevCheck.error : exploited.length ? `${ICON.no} ${exploited.length} known to be exploited` : ICON.ok + ' none'} (sources: ${kevCheck.sources?.join(', ') || 'none'}${kevCheck.partial ? '; ' + kevCheck.partial : ''}) | Art. 14 |`)
  L.push(`| Vulnerability contact (SECURITY.md) | ${repo.securityMd ? ICON.ok + ' ' + repo.securityMd : ICON.no + ' missing'} | Annex I Part II(5)-(6) |`)
  L.push(`| security.txt | ${repo.securityTxt ? (repo.securityTxtExpired ? ICON.warn + ' expired or no Expires field' : ICON.ok + ' ' + repo.securityTxt) : ICON.no + ' missing'} | Annex I Part II(6) |`)
  const sp = { ok: `${ICON.ok} until ${repo.supportPeriodEnd}`, expired: `${ICON.no} ended ${repo.supportPeriodEnd}`, invalid: `${ICON.warn} invalid date`, missing: `${ICON.no} not declared` }[repo.supportStatus]
  L.push(`| Support period | ${sp} | Art. 13(8) |`)
  if (crypto) {
    const cs = crypto.summary
    const parts = [cs.vulnerable && `${cs.vulnerable} quantum-vulnerable`, cs.weak && `${cs.weak} weak`, cs.safe && `${cs.safe} post-quantum`].filter(Boolean)
    L.push(`| Cryptography inventory | ${cs.weak ? ICON.warn : 'ℹ️'} ${parts.length ? parts.join(', ') + ' algorithm(s)' : 'no algorithms found in source'}${cs.libraries ? `, ${cs.libraries} crypto librar${cs.libraries === 1 ? 'y' : 'ies'}` : ''} → in the SBOM as a CBOM | Annex I Part I(2)(e) |`)
  }
  L.push('')

  if (exploited.length) {
    L.push('> [!CAUTION]', '> **Actively exploited vulnerability in your components.**', '> If it affects your product, the CRA requires an **early warning within 24 hours** of becoming aware of it, a notification within 72 hours and a final report within 14 days of a fix, through the ENISA single reporting platform (Art. 14). Check whether your product actually uses the vulnerable code path, and record your assessment either way.', '')
  }

  if (findings.length) {
    L.push('### Vulnerabilities', '', '| Component | Version | Advisory | Severity | Fixed in | Exploited |', '|---|---|---|---|---|---|')
    for (const f of findings.slice(0, 30)) {
      const cve = f.aliases.find(a => a.startsWith('CVE-'))
      L.push(`| ${f.component.name}${f.component.direct ? '' : ' (transitive)'} | ${f.component.version} | [${f.id}](https://osv.dev/vulnerability/${encodeURIComponent(f.id)})${cve && cve !== f.id ? ' ' + cve : ''} | ${f.severity} | ${f.fixed.join(', ') || 'no fix yet'} | ${f.exploited ? '**yes** (' + f.exploitedBy.map(h => h.source + (h.since ? ' ' + h.since : '')).join('; ') + ')' : 'no'} |`)
    }
    if (findings.length > 30) L.push('', `…and ${findings.length - 30} more in the job log.`)
    L.push('')
  }

  if (crypto && (crypto.algorithms.length || crypto.libraries.length)) {
    const ST = { vulnerable: 'Quantum-vulnerable', weak: '**Weak today**', safe: 'Post-quantum' }
    L.push('<details><summary><b>Cryptography inventory</b> (post-quantum readiness)</summary>', '')
    if (crypto.algorithms.length) {
      L.push('| Algorithm | Status | Uses | First seen in |', '|---|---|---|---|')
      for (const a of crypto.algorithms) L.push(`| ${a.name} | ${ST[a.status]} | ${a.count} in ${a.files} file(s) | ${a.occurrences.slice(0, 3).map(o => '`' + o.location + ':' + o.line + '`').join(', ')} |`)
      L.push('')
    }
    if (crypto.libraries.length) L.push(`Crypto libraries: ${crypto.libraries.map(l => `\`${l.name}\` ${l.version ?? ''}${l.direct ? '' : ' (transitive)'}`.trim()).join(', ')}`, '')
    L.push('RSA, elliptic curves and Diffie-Hellman will be broken by a large quantum computer. The EU roadmap asks for the transition to start by the end of 2026, for high-risk uses to be done by 2030 and for as much as feasible by 2035; the first step is this inventory. Matches come from source text, so comments count too.', '', '</details>', '')
  }
  if (templates.length) L.push('### Templates written', '', ...templates.map(t => `- \`${t}\`: review, fill in and move into place.`), '')
  if (badgeFile) L.push('<details><summary>Readiness badge for your README</summary>', '', 'Commit `' + badgeFile + '` and add:', '', '```markdown', `[![CRA readiness](${badgeFile})](${HOMEPAGE})`, '```', '</details>', '')
  if (errors.length) L.push('### Files that could not be read', '', ...errors.map(e => `- ${e}`), '')
  L.push('---', `<sub><b>Patchpact</b> · checks what the EU Cyber Resilience Act (Regulation 2024/2847) asks for and what this run could verify. Not legal advice; it does not certify conformity. Daily monitoring and the 24-hour reporting clock: <a href="${HOMEPAGE}">Patchpact</a>.</sub>`, '')
  return L.join('\n')
}
