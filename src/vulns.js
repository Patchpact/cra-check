// Known vulnerabilities from OSV.dev, actively exploited ones from the CISA KEV catalogue.

const SEV_ORDER = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1, UNKNOWN: 0 }

async function getJson(fetchFn, url, init) {
  const res = await fetchFn(url, init)
  if (!res.ok) throw new Error(`${init?.method ?? 'GET'} ${url} -> HTTP ${res.status}`)
  return res.json()
}

export async function queryOsv(components, { baseUrl = 'https://api.osv.dev', fetchFn = fetch, maxDetails = 300 } = {}) {
  const hits = new Map() // purl -> [ids]
  for (let i = 0; i < components.length; i += 1000) {
    const chunk = components.slice(i, i + 1000)
    const body = { queries: chunk.map(c => ({ package: { purl: c.purl } })) }
    const data = await getJson(fetchFn, `${baseUrl}/v1/querybatch`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
    data.results.forEach((r, j) => { if (r.vulns?.length) hits.set(chunk[j].purl, r.vulns.map(v => v.id)) })
  }
  const ids = [...new Set([...hits.values()].flat())].slice(0, maxDetails)
  const details = new Map()
  for (let i = 0; i < ids.length; i += 8) {
    await Promise.all(ids.slice(i, i + 8).map(async id => {
      try { details.set(id, await getJson(fetchFn, `${baseUrl}/v1/vulns/${encodeURIComponent(id)}`)) } catch { details.set(id, { id }) }
    }))
  }
  const findings = []
  for (const c of components) {
    for (const id of hits.get(c.purl) ?? []) {
      const d = details.get(id) ?? { id }
      findings.push({
        component: c, id,
        aliases: d.aliases ?? [],
        summary: d.summary ?? '',
        severity: severityOf(d),
        fixed: fixedVersions(d, c),
        exploited: false,
      })
    }
  }
  return dedupeAliases(findings)
}

export function severityOf(d) {
  const s = String(d?.database_specific?.severity ?? '').toUpperCase()
  if (s in SEV_ORDER) return s === 'MEDIUM' ? 'MODERATE' : s
  for (const a of d?.affected ?? []) {
    const e = String(a?.ecosystem_specific?.severity ?? a?.database_specific?.severity ?? '').toUpperCase()
    if (e in SEV_ORDER) return e === 'MEDIUM' ? 'MODERATE' : e
  }
  return 'UNKNOWN'
}

export function fixedVersions(d, c) {
  const out = new Set()
  for (const a of d?.affected ?? []) {
    if (a.package?.name && a.package.name.toLowerCase() !== c.name.toLowerCase()) continue
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) out.add(e.fixed)
  }
  return [...out]
}

// One advisory is often published under several IDs (GHSA, CVE, PYSEC...). Keep one per component.
function dedupeAliases(findings) {
  const out = []
  const seen = new Set()
  for (const f of findings) {
    const keys = [f.id, ...f.aliases].map(k => `${f.component.purl}|${k}`)
    if (keys.some(k => seen.has(k))) continue
    keys.forEach(k => seen.add(k))
    out.push(f)
  }
  return out
}

export async function loadKev({ url, fetchFn = fetch } = {}) {
  const data = await getJson(fetchFn, url)
  return new Map((data.vulnerabilities ?? []).map(v => [v.cveID, { source: 'CISA KEV', id: v.cveID, since: v.dateAdded }]))
}

// ENISA EU Vulnerability Database: exploited entries, matched on every alias (CVE, GHSA, PYSEC...).
export async function loadEuvd({ url, fetchFn = fetch, pageSize = 100, maxPages = 60 } = {}) {
  const out = new Map()
  const page = async n => getJson(fetchFn, `${url}?exploited=true&size=${pageSize}&page=${n}`)
  const first = await page(0)
  const pages = Math.min(maxPages, Math.ceil((first.total ?? first.items.length) / pageSize))
  const add = items => {
    for (const it of items ?? []) {
      const since = it.exploitedSince ? new Date(it.exploitedSince).toISOString().slice(0, 10) : undefined
      for (const a of [it.id, ...String(it.aliases ?? '').split(/\s+/)].filter(Boolean)) out.set(a, { source: 'ENISA EUVD', id: it.id, since })
    }
  }
  add(first.items)
  for (let n = 1; n < pages; n += 4) {
    const batch = await Promise.all([n, n + 1, n + 2, n + 3].filter(i => i < pages).map(page))
    batch.forEach(b => add(b.items))
  }
  return out
}

// sources: array of Map(alias -> { source, id, since })
export function markExploited(findings, ...sources) {
  for (const f of findings) {
    const ids = [f.id, ...f.aliases]
    const hits = []
    for (const src of sources) {
      if (!src) continue
      const key = ids.find(a => src.has(a))
      if (key) hits.push({ ...src.get(key), matched: key })
    }
    if (hits.length) { f.exploited = true; f.exploitedBy = hits }
  }
  return findings
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => (Number(b.exploited) - Number(a.exploited)) || (SEV_ORDER[b.severity] - SEV_ORDER[a.severity]) || a.component.name.localeCompare(b.component.name))
}

export function shouldFail(findings, failOn) {
  switch (failOn) {
    case 'none': return false
    case 'any': return findings.length > 0
    case 'high': return findings.some(f => f.exploited || ['CRITICAL', 'HIGH'].includes(f.severity))
    case 'critical': return findings.some(f => f.exploited || f.severity === 'CRITICAL')
    case 'exploited':
    default: return findings.some(f => f.exploited)
  }
}
