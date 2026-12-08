// Lockfile and manifest parsers. Each returns components:
// { name, version, ecosystem, purl, direct, dev, source }
// Zero dependencies on purpose: the Action must not download or run third-party code.

import { readFileSync, existsSync } from 'node:fs'
import { join, dirname, basename } from 'node:path'

const enc = s => encodeURIComponent(s)

export function purlOf(ecosystem, name, version) {
  switch (ecosystem) {
    case 'npm': {
      if (name.startsWith('@')) { const [scope, pkg] = name.split('/'); return `pkg:npm/${enc(scope)}/${enc(pkg)}@${enc(version)}` }
      return `pkg:npm/${enc(name)}@${enc(version)}`
    }
    case 'composer': return `pkg:composer/${name}@${enc(version)}`
    case 'cargo': return `pkg:cargo/${enc(name)}@${enc(version)}`
    case 'golang': return `pkg:golang/${name}@${enc(version)}`
    case 'pypi': return `pkg:pypi/${enc(name.toLowerCase().replace(/[-_.]+/g, '-'))}@${enc(version)}`
    case 'pub': return `pkg:pub/${enc(name)}@${enc(version)}`
    case 'gem': return `pkg:gem/${enc(name)}@${enc(version)}`
    case 'maven': { const [g, a] = name.split(':'); return `pkg:maven/${g}/${a}@${enc(version)}` }
    default: throw new Error(`Unknown ecosystem ${ecosystem}`)
  }
}

const comp = (ecosystem, name, version, direct, dev, source) =>
  ({ name, version, ecosystem, purl: purlOf(ecosystem, name, version), direct, dev, source })

const readJson = f => JSON.parse(readFileSync(f, 'utf8'))
const readText = f => readFileSync(f, 'utf8').replace(/\r\n/g, '\n')

// npm package-lock.json v2/v3 ("packages" map)
export function parseNpmLock(file) {
  const lock = readJson(file)
  const out = []
  if (!lock.packages) return out // v1 lockfiles are not supported
  const root = lock.packages[''] ?? {}
  const directNames = new Set([...Object.keys(root.dependencies ?? {}), ...Object.keys(root.devDependencies ?? {}), ...Object.keys(root.optionalDependencies ?? {})])
  for (const [path, p] of Object.entries(lock.packages)) {
    if (!path || p.link || !p.version) continue
    const name = p.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
    const topLevel = path === `node_modules/${name}`
    out.push(comp('npm', name, p.version, topLevel && directNames.has(name), Boolean(p.dev || p.devOptional), file))
  }
  return out
}

// composer.lock (PHP, WordPress plugins)
export function parseComposerLock(file) {
  const lock = readJson(file)
  const manifest = join(dirname(file), 'composer.json')
  const m = existsSync(manifest) ? readJson(manifest) : {}
  const direct = new Set([...Object.keys(m.require ?? {}), ...Object.keys(m['require-dev'] ?? {})].map(s => s.toLowerCase()))
  const out = []
  for (const [list, dev] of [[lock.packages ?? [], false], [lock['packages-dev'] ?? [], true]]) {
    for (const p of list) out.push(comp('composer', p.name, String(p.version).replace(/^v/, ''), direct.has(p.name.toLowerCase()), dev, file))
  }
  return out
}

// Cargo.lock (Rust)
export function parseCargoLock(file) {
  const text = readText(file)
  const manifest = join(dirname(file), 'Cargo.toml')
  const direct = new Set()
  if (existsSync(manifest)) {
    let inDeps = false
    for (const line of readText(manifest).split('\n')) {
      const sec = line.match(/^\s*\[([^\]]+)\]/)
      if (sec) { inDeps = /(^|\.)(dev-|build-)?dependencies$/.test(sec[1]); const tbl = sec[1].match(/dependencies\.([\w-]+)$/); if (tbl) direct.add(tbl[1]); continue }
      const kv = line.match(/^\s*([\w-]+)\s*=/)
      if (inDeps && kv) direct.add(kv[1])
    }
  }
  const out = []
  for (const block of text.split('[[package]]').slice(1)) {
    const name = block.match(/name\s*=\s*"([^"]+)"/)?.[1]
    const version = block.match(/version\s*=\s*"([^"]+)"/)?.[1]
    const source = block.match(/source\s*=\s*"([^"]+)"/)?.[1]
    if (!name || !version || !source) continue // no source = the workspace's own crates
    out.push(comp('cargo', name, version, direct.has(name), false, file))
  }
  return out
}

// go.mod (Go). "// indirect" marks transitive modules.
export function parseGoMod(file) {
  const out = []
  let inBlock = false
  for (const raw of readText(file).split('\n')) {
    const line = raw.trim()
    if (/^require\s*\($/.test(line)) { inBlock = true; continue }
    if (inBlock && line === ')') { inBlock = false; continue }
    const m = inBlock ? line.match(/^(\S+)\s+(v\S+)(.*)$/) : line.match(/^require\s+(\S+)\s+(v\S+)(.*)$/)
    if (m) out.push(comp('golang', m[1], m[2], !/\/\/\s*indirect/.test(m[3]), false, file))
  }
  return out
}

// requirements.txt (Python), pinned lines only
export function parseRequirements(file) {
  const out = []
  for (const raw of readText(file).split('\n')) {
    const line = raw.split('#')[0].trim()
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;]+)/)
    if (m) out.push(comp('pypi', m[1], m[3], true, /dev|test/i.test(basename(file)), file))
  }
  return out
}

// poetry.lock (Python)
export function parsePoetryLock(file) {
  const out = []
  for (const block of readText(file).split('[[package]]').slice(1)) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1]
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1]
    const category = block.match(/^\s*category\s*=\s*"([^"]+)"/m)?.[1]
    if (name && version) out.push(comp('pypi', name, version, false, category === 'dev', file))
  }
  return out
}

// pubspec.lock (Dart and Flutter apps)
export function parsePubspecLock(file) {
  const out = []
  let cur = null
  const flush = () => { if (cur?.name && cur.version && cur.source === 'hosted') out.push(comp('pub', cur.name, cur.version, cur.dep.startsWith('direct'), cur.dep === 'direct dev', file)) }
  for (const line of readText(file).split('\n')) {
    const pkg = line.match(/^ {2}([\w-]+):\s*$/)
    if (pkg) { flush(); cur = { name: pkg[1], dep: '', source: '', version: '' }; continue }
    if (!cur) continue
    const kv = line.match(/^ {4}(dependency|source|version):\s*"?([^"]+)"?\s*$/)
    if (kv) cur[kv[1] === 'dependency' ? 'dep' : kv[1]] = kv[2]
    if (/^\S/.test(line)) { flush(); cur = null }
  }
  flush()
  return out
}

// Gemfile.lock (Ruby)
export function parseGemfileLock(file) {
  const lines = readText(file).split('\n')
  const direct = new Set()
  let section = ''
  const specs = []
  for (const line of lines) {
    if (/^[A-Z]/.test(line)) { section = line.trim(); continue }
    if (section === 'GEM') { const m = line.match(/^ {4}([\w.-]+) \(([^)]+)\)$/); if (m) specs.push([m[1], m[2].split('-')[0]]) }
    if (section === 'DEPENDENCIES') { const m = line.match(/^ {2}([\w.-]+)/); if (m) direct.add(m[1]) }
  }
  return specs.map(([n, v]) => comp('gem', n, v, direct.has(n), false, file))
}


// package.json next to a JS lockfile: which names are direct, which are dev-only
function npmManifest(file) {
  const f = join(dirname(file), 'package.json')
  if (!existsSync(f)) return { prod: new Set(), dev: new Set() }
  const m = readJson(f)
  return { prod: new Set([...Object.keys(m.dependencies ?? {}), ...Object.keys(m.optionalDependencies ?? {})]), dev: new Set(Object.keys(m.devDependencies ?? {})) }
}

// "name@range" or "@scope/name@npm:range" -> name
const npmNameOf = desc => { const d = desc.replace(/^"|"$/g, '').trim(); const at = d.indexOf('@', 1); return at > 0 ? d.slice(0, at) : d }

// yarn.lock, classic (v1) and berry (v2+)
export function parseYarnLock(file) {
  const { prod, dev } = npmManifest(file)
  const out = []
  let cur = null
  const flush = () => {
    if (!cur?.version || /@(workspace|link|portal|patch|file):/.test(cur.header)) return
    const name = npmNameOf(cur.header.split(',')[0])
    out.push(comp('npm', name, cur.version, prod.has(name) || dev.has(name), dev.has(name) && !prod.has(name), file))
  }
  for (const line of readText(file).split('\n')) {
    if (!line || line.startsWith('#') || line.startsWith('__metadata')) continue
    if (/^\S.*:$/.test(line)) { flush(); cur = { header: line.slice(0, -1), version: '' }; continue }
    const v = line.match(/^ {2}version:? "?([^"\s]+)"?/)
    if (v && cur) cur.version = v[1]
  }
  flush()
  const seen = new Set()
  return out.filter(c => !seen.has(c.purl) && seen.add(c.purl))
}

// pnpm-lock.yaml, v6 to v9
export function parsePnpmLock(file) {
  const lines = readText(file).split('\n')
  const directProd = new Set(), directDev = new Set()
  const out = []
  let section = '', depKind = '', cur = null
  const flush = () => {
    if (!cur) return
    const key = cur.key.replace(/^['"]|['"]$/g, '').replace(/^\//, '').replace(/\(.*$/, '')
    const at = key.lastIndexOf('@')
    if (at > 0) {
      const name = key.slice(0, at), version = key.slice(at + 1).split('_')[0]
      if (/^\d/.test(version)) {
        const isDev = cur.dev ?? (directDev.has(name) && !directProd.has(name))
        out.push(comp('npm', name, version, directProd.has(name) || directDev.has(name), isDev, file))
      }
    }
    cur = null
  }
  for (const line of lines) {
    const top = line.match(/^(\w+):/)
    if (top) { flush(); section = top[1]; continue }
    if (section === 'importers' || section === 'dependencies' || section === 'devDependencies') {
      // v6+ importers: "  .:" / "    dependencies:" / "      name:"; v5 top-level dependencies
      const kind = line.match(/^ {2,4}(dependencies|devDependencies|optionalDependencies):\s*$/)
      if (kind) { depKind = kind[1]; continue }
      if (section !== 'importers') depKind = section
      const dep = section === 'importers' ? line.match(/^ {6}(?=\S)['"]?([^'":\s]+)['"]?:/) : line.match(/^ {2}(?=\S)['"]?([^'":\s]+)['"]?:/)
      if (dep && depKind) (depKind === 'devDependencies' ? directDev : directProd).add(dep[1])
      continue
    }
    if (section === 'packages') {
      const key = line.match(/^ {2}(\S.*):\s*$/)
      if (key) { flush(); cur = { key: key[1], dev: undefined }; continue }
      const d = line.match(/^ {4}dev:\s*(true|false)/)
      if (d && cur) cur.dev = d[1] === 'true'
    }
  }
  flush()
  return out
}

// pom.xml (Maven): declared dependencies only; transitive ones need the build tool to resolve
export function parsePom(file) {
  const xml = readText(file).replace(/<!--[\s\S]*?-->/g, '')
  const props = {}
  const pBlock = xml.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] ?? ''
  for (const m of pBlock.matchAll(/<([\w.-]+)>([^<]*)<\/\1>/g)) props[m[1]] = m[2].trim()
  props['project.version'] = xml.replace(/<parent>[\s\S]*?<\/parent>/, '').match(/<version>([^<]+)<\/version>/)?.[1]
  const body = xml.replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '').replace(/<build>[\s\S]*?<\/build>/g, '')
  const out = []
  for (const m of body.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const tag = t => m[1].match(new RegExp(`<${t}>\s*([^<]+?)\s*</${t}>`))?.[1]
    let version = tag('version')
    const g = tag('groupId'), a = tag('artifactId')
    if (!g || !a || !version) continue
    version = version.replace(/\$\{([^}]+)\}/g, (_, k) => props[k] ?? `\${${k}}`)
    if (version.includes('${') || /^[[(]/.test(version)) continue
    out.push(comp('maven', `${g}:${a}`, version, true, tag('scope') === 'test', file))
  }
  return out
}

// gradle.lockfile (Gradle dependency locking)
export function parseGradleLock(file) {
  const out = []
  for (const line of readText(file).split('\n')) {
    const m = line.match(/^([^#:\s]+):([^:\s]+):([^=\s]+)=(.*)$/)
    if (!m) continue
    const configs = m[4].split(',').filter(Boolean)
    const dev = configs.length > 0 && configs.every(c => /test/i.test(c))
    out.push(comp('maven', `${m[1]}:${m[2]}`, m[3], false, dev, file))
  }
  return out
}

export const PARSERS = {
  'package-lock.json': parseNpmLock,
  'composer.lock': parseComposerLock,
  'Cargo.lock': parseCargoLock,
  'go.mod': parseGoMod,
  'requirements.txt': parseRequirements,
  'poetry.lock': parsePoetryLock,
  'pubspec.lock': parsePubspecLock,
  'Gemfile.lock': parseGemfileLock,
  'yarn.lock': parseYarnLock,
  'pnpm-lock.yaml': parsePnpmLock,
  'pom.xml': parsePom,
  'gradle.lockfile': parseGradleLock,
}
