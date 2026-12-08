import { readdirSync, statSync } from 'node:fs'
import { join, relative, basename } from 'node:path'
import { randomUUID } from 'node:crypto'
import { PARSERS } from './parsers/index.js'

const SKIP = new Set(['node_modules', 'vendor', '.git', 'dist', 'build', 'target', '.dart_tool', '.venv', 'venv', '__pycache__', 'patchpact-templates'])

export function findManifests(root, depth = 4) {
  const found = []
  const walk = (dir, d) => {
    let entries
    try { entries = readdirSync(dir) } catch { return }
    for (const e of entries) {
      const p = join(dir, e)
      let st
      try { st = statSync(p) } catch { continue }
      if (st.isDirectory()) { if (!SKIP.has(e) && !e.startsWith('.') && d < depth) walk(p, d + 1) }
      else if (PARSERS[e] || /^requirements.*\.txt$/.test(e)) found.push(p)
    }
  }
  walk(root, 0)
  return found.sort()
}

export function collectComponents(root, { includeDev = false } = {}) {
  const files = findManifests(root)
  const seen = new Map()
  const errors = []
  for (const f of files) {
    const parser = PARSERS[basename(f)] ?? PARSERS['requirements.txt']
    try {
      for (const c of parser(f)) {
        if (c.dev && !includeDev) continue
        const prev = seen.get(c.purl)
        if (prev) { prev.direct ||= c.direct; continue }
        seen.set(c.purl, { ...c, source: relative(root, f).replace(/\\/g, '/') })
      }
    } catch (e) { errors.push(`${relative(root, f)}: ${e.message}`) }
  }
  return { files: files.map(f => relative(root, f).replace(/\\/g, '/')), components: [...seen.values()], errors }
}

export function toCycloneDX(components, { name = 'product', version = '0.0.0', now = new Date() } = {}) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: { components: [{ type: 'application', name: 'patchpact-action', version: '0.1.0' }] },
      component: { type: 'application', name, version, 'bom-ref': 'root' },
    },
    components: components.map(c => ({
      type: 'library', name: c.name, version: c.version, purl: c.purl, 'bom-ref': c.purl,
      scope: c.dev ? 'optional' : 'required',
      properties: [
        { name: 'patchpact:direct', value: String(c.direct) },
        { name: 'patchpact:source', value: c.source },
      ],
    })),
    dependencies: [{ ref: 'root', dependsOn: components.filter(c => c.direct).map(c => c.purl) }],
  }
}
