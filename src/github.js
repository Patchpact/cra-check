import { readFileSync } from 'node:fs'

export const MARKER = '<!-- patchpact-cra-check -->'

export function prNumberFromEvent(eventPath) {
  try { return JSON.parse(readFileSync(eventPath, 'utf8')).pull_request?.number ?? null } catch { return null }
}

// Creates one comment per pull request and updates it on every run, instead of piling up comments.
export async function upsertPrComment({ token, repo, prNumber, body, apiUrl = 'https://api.github.com', fetchFn = fetch }) {
  const headers = {
    authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28', 'content-type': 'application/json', 'user-agent': 'patchpact-action',
  }
  let existing = null
  for (let page = 1; page <= 10 && !existing; page++) {
    const res = await fetchFn(`${apiUrl}/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`, { headers })
    if (!res.ok) throw new Error(`listing comments: HTTP ${res.status}`)
    const list = await res.json()
    existing = list.find(c => c.body?.includes(MARKER)) ?? null
    if (list.length < 100) break
  }
  const payload = JSON.stringify({ body: `${MARKER}\n${body}` })
  const res = existing
    ? await fetchFn(`${apiUrl}/repos/${repo}/issues/comments/${existing.id}`, { method: 'PATCH', headers, body: payload })
    : await fetchFn(`${apiUrl}/repos/${repo}/issues/${prNumber}/comments`, { method: 'POST', headers, body: payload })
  if (!res.ok) throw new Error(`${existing ? 'updating' : 'creating'} comment: HTTP ${res.status}`)
  return existing ? 'updated' : 'created'
}
