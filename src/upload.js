// Upload the SBOM to the Patchpact dashboard. Only from the default branch or a tag, never from pull requests.
export function uploadDecision(env, event) {
  const ref = env.GITHUB_REF || ''
  if (env.GITHUB_EVENT_NAME === 'pull_request' || env.GITHUB_EVENT_NAME === 'pull_request_target') return { ok: false, reason: 'pull requests are not uploaded' }
  if (ref.startsWith('refs/tags/')) return { ok: true, version: ref.slice('refs/tags/'.length) }
  const def = event?.repository?.default_branch
  if (def && ref === `refs/heads/${def}`) return { ok: true }
  return { ok: false, reason: `only the default branch${def ? ` (${def})` : ''} and tags are uploaded` }
}

export async function uploadSbom({ url, token, sbom, repo, git, version, fetchFn = fetch }) {
  const res = await fetchFn(`${url.replace(/\/$/, '')}/api/ingest`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'user-agent': 'patchpact-action' },
    body: JSON.stringify({
      sbom,
      version,
      git,
      repo: repo ? { securityMd: !!repo.securityMd, securityTxt: !!repo.securityTxt, supportPeriodEnd: repo.supportPeriodEnd } : undefined,
    }),
  })
  const text = await res.text()
  let data = {}
  try { data = JSON.parse(text) } catch {}
  if (!res.ok) throw new Error(`${res.status} ${data.statusMessage || data.message || text.slice(0, 200)}`)
  return data
}
