// Cryptography inventory (CBOM): which algorithms the source code uses and which crypto libraries it depends on.
// A first step of the EU post-quantum roadmap (NIS Cooperation Group, June 2025) is knowing where quantum-vulnerable
// public-key cryptography (RSA, elliptic curves, Diffie-Hellman) is used. Pattern matching, so every hit has a file and line.
import { readdirSync, statSync, readFileSync } from 'node:fs'
import { join, relative, extname, sep } from 'node:path'

// status: vulnerable = broken by a large quantum computer (Shor); weak = already unsafe today; safe = post-quantum.
export const ALGORITHMS = [
  { id: 'rsa', name: 'RSA', primitive: 'pke', status: 'vulnerable', re: /\bRSA(?:[-_]?(?:OAEP|PSS|PKCS1(?:v15)?|1024|2048|3072|4096))?\b|\b[RP]S(?:256|384|512)\b|['"`]rsa['"`]|\brsa\.(?:GenerateKey|generate_private_key|SignPKCS1v15|SignPSS|EncryptOAEP|newkeys)\b|\bRsa(?:Encrypt|KeyPair|PrivateKey|PublicKey|Provider)\w*/ },
  { id: 'ecdsa', name: 'ECDSA', primitive: 'signature', status: 'vulnerable', re: /\bECDSA\b|\bEcdsa\w*|\becdsa\.|\bES(?:256K?|384|512)\b|SHA\d+withECDSA/ },
  { id: 'ecdh', name: 'ECDH', primitive: 'key-agree', status: 'vulnerable', re: /\bECDHE?\b|\bEcdh\w*|\bcreateECDH\b|\becdh\./ },
  { id: 'ec-curves', name: 'NIST / secp256k1 elliptic curves', primitive: 'other', status: 'vulnerable', re: /\b(?:P-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|secp256k1|SECP(?:256|384|521)R1)\b/ },
  { id: 'eddsa', name: 'EdDSA (Ed25519, Ed448)', primitive: 'signature', status: 'vulnerable', re: /\bEd(?:25519|448)\b|\bed25519\b|\bEdDSA\b|['"`]ed25519['"`]/ },
  { id: 'x25519', name: 'X25519 / X448 key exchange', primitive: 'key-agree', status: 'vulnerable', re: /\b[Xx](?:25519|448)\b|\bcurve25519\b|\bCurve25519\b/ },
  { id: 'dh', name: 'Diffie-Hellman (finite field)', primitive: 'key-agree', status: 'vulnerable', re: /\bDiffie-?Hellman\b|\bcreateDiffieHellman(?:Group)?\b|\bDH(?:Parameter|PrivateKey|PublicKey|ParameterSpec)\w*|\bdh\.generate_parameters\b|\bffdhe\d{4}\b/ },
  { id: 'dsa', name: 'DSA', primitive: 'signature', status: 'vulnerable', re: /(?<![-\w])DSA\b|SHA\d+withDSA|\bdsa\.(?:generate_private_key|GenerateKey|GenerateParameters)\b/ },
  { id: 'md5', name: 'MD5', primitive: 'hash', status: 'weak', re: /\b[Mm][Dd]5\b/ },
  { id: 'sha1', name: 'SHA-1', primitive: 'hash', status: 'weak', re: /\b(?:SHA-?1|sha-?1|Sha1)\b|\bhashlib\.sha1\b|['"`]sha1['"`]/ },
  { id: 'des', name: 'DES / 3DES', primitive: 'block-cipher', status: 'weak', re: /\b(?:3DES|TripleDES|DESede|DES-EDE3?(?:-CBC)?|des-ede3?(?:-cbc)?|des-cbc|DES-CBC)\b|\bDES\/(?:CBC|ECB)\b|['"`]DES['"`]/ },
  { id: 'rc4', name: 'RC4', primitive: 'stream-cipher', status: 'weak', re: /\b(?:RC4|rc4|ARC4|arcfour)\b/ },
  { id: 'hybrid-kex', name: 'Hybrid post-quantum key exchange (X25519MLKEM768)', primitive: 'kem', status: 'safe', level: 3, re: /\b(?:X25519MLKEM768|X25519Kyber768(?:Draft00)?|SecP256r1MLKEM768|x25519_?mlkem768|X25519_?MLKEM_?768)\b/i },
  { id: 'ml-kem', name: 'ML-KEM (Kyber)', primitive: 'kem', status: 'safe', level: 3, re: /\bML-?KEM(?:-?(?:512|768|1024))?\b|\bml_kem\w*|\bKyber(?:512|768|1024)?\b/i },
  { id: 'ml-dsa', name: 'ML-DSA (Dilithium)', primitive: 'signature', status: 'safe', level: 3, re: /\bML-?DSA(?:-?(?:44|65|87))?\b|\bml_dsa\w*|\bDilithium[235]?\b/i },
  { id: 'slh-dsa', name: 'SLH-DSA (SPHINCS+)', primitive: 'signature', status: 'safe', level: 1, re: /\bSLH-?DSA\w*|\bSPHINCS\+?/i },
]

// Crypto libraries by purl type and name (or name prefix ending in "*").
const LIBS = {
  npm: ['node-forge', 'jsonwebtoken', 'jose', 'elliptic', 'crypto-js', 'node-rsa', 'tweetnacl', '@noble/curves', '@noble/post-quantum', 'secp256k1', 'jsrsasign', 'openpgp', 'ssh2', 'bcrypt', 'argon2', 'sshpk'],
  pypi: ['cryptography', 'pycryptodome', 'pycryptodomex', 'pycrypto', 'rsa', 'ecdsa', 'pyjwt', 'python-jose', 'paramiko', 'pynacl', 'pyopenssl', 'liboqs-python', 'oqs'],
  cargo: ['ring', 'rustls', 'openssl', 'rsa', 'p256', 'p384', 'k256', 'ed25519-dalek', 'x25519-dalek', 'aws-lc-rs', 'jsonwebtoken', 'ml-kem', 'pqcrypto', 'oqs'],
  golang: ['golang.org/x/crypto', 'github.com/golang-jwt/jwt*', 'github.com/cloudflare/circl', 'github.com/open-quantum-safe/liboqs-go', 'filippo.io/mlkem768'],
  maven: ['org.bouncycastle:*', 'com.nimbusds:nimbus-jose-jwt', 'io.jsonwebtoken:*', 'com.auth0:java-jwt', 'org.openquantumsafe:*'],
  composer: ['phpseclib/phpseclib', 'firebase/php-jwt', 'lcobucci/jwt', 'paragonie/sodium_compat', 'web-token/*', 'defuse/php-encryption'],
  gem: ['jwt', 'rbnacl', 'ed25519', 'x25519', 'openssl', 'net-ssh'],
  nuget: ['BouncyCastle*', 'Portable.BouncyCastle', 'System.IdentityModel.Tokens.Jwt', 'NSec.Cryptography', 'jose-jwt'],
  pub: ['pointycastle', 'cryptography', 'crypto', 'dart_jsonwebtoken', 'encrypt'],
}

const CODE = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.vue', '.svelte', '.py', '.go', '.java', '.kt', '.kts', '.scala', '.rb', '.php', '.rs', '.cs', '.swift', '.dart', '.c', '.cc', '.cpp', '.h', '.hpp', '.m', '.ex', '.exs', '.erl', '.lua', '.sh', '.conf', '.yaml', '.yml', '.toml', '.ini'])
const SKIP_DIRS = new Set(['node_modules', 'vendor', '.git', 'dist', 'build', 'out', 'target', '.output', '.nuxt', '.next', '.svelte-kit', 'coverage', '__pycache__', 'venv', '.venv', 'env', '.tox', 'bower_components', 'Pods', '.gradle', 'bin', 'obj', 'test', 'tests', '__tests__', 'spec', 'specs', 'fixtures', 'testdata', 'examples', 'docs', 'patchpact-templates'])
const SKIP_FILE = /\.(?:min|test|spec)\.\w+$|[-_.]test\.go$|_test\.py$|lock\.(?:ya?ml|json)$|^package-lock\.json$/i
const MAX_FILES = 5000
const MAX_BYTES = 1024 * 1024
const MAX_OCC = 20

function libMatch(type, name) {
  const list = LIBS[type]
  if (!list) return false
  return list.some(p => p.endsWith('*') ? name.startsWith(p.slice(0, -1)) : name === p)
}

function nameOf(purl) {
  const m = /^pkg:([a-z]+)\/(.+?)(?:@[^@]*)?$/.exec(purl || '')
  if (!m) return null
  let name = decodeURIComponent(m[2])
  if (m[1] === 'maven') name = name.replace('/', ':')
  return { type: m[1], name }
}

export function cryptoLibraries(components) {
  const seen = new Set()
  const out = []
  for (const c of components) {
    const k = nameOf(c.purl)
    if (!k || !libMatch(k.type, k.name) || seen.has(k.type + '|' + k.name)) continue
    seen.add(k.type + '|' + k.name)
    out.push({ name: k.name, type: k.type, version: c.version, purl: c.purl, direct: !!c.direct })
  }
  return out.sort((a, b) => Number(b.direct) - Number(a.direct) || a.name.localeCompare(b.name))
}

// Scan one file's text; returns [{ id, line }]. Lines longer than 2000 characters (minified code) are skipped.
export function scanText(text) {
  const hits = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]
    if (l.length > 2000) continue
    for (const a of ALGORITHMS) if (a.re.test(l)) hits.push({ id: a.id, line: i + 1 })
  }
  return hits
}

export function scanCrypto(root, components = []) {
  const found = new Map()
  let files = 0
  let truncated = false
  const walk = (dir) => {
    let entries
    try { entries = readdirSync(dir, { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      if (files >= MAX_FILES) { truncated = true; return }
      const p = join(dir, e.name)
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) walk(p); continue }
      if (!e.isFile() || !CODE.has(extname(e.name).toLowerCase()) || SKIP_FILE.test(e.name)) continue
      let size = 0
      try { size = statSync(p).size } catch { continue }
      if (size > MAX_BYTES) continue
      files++
      let text
      try { text = readFileSync(p, 'utf8') } catch { continue }
      const rel = relative(root, p).split(sep).join('/')
      for (const h of scanText(text)) {
        const f = found.get(h.id) ?? { count: 0, files: new Set(), occurrences: [] }
        f.count++
        f.files.add(rel)
        if (f.occurrences.length < MAX_OCC) f.occurrences.push({ location: rel, line: h.line })
        found.set(h.id, f)
      }
    }
  }
  walk(root)
  const order = { weak: 0, vulnerable: 1, safe: 2 }
  const algorithms = ALGORITHMS.filter(a => found.has(a.id)).map((a) => {
    const f = found.get(a.id)
    return { id: a.id, name: a.name, primitive: a.primitive, status: a.status, level: a.level, count: f.count, files: f.files.size, occurrences: f.occurrences }
  }).sort((a, b) => order[a.status] - order[b.status] || b.count - a.count)
  const libraries = cryptoLibraries(components)
  return {
    filesScanned: files,
    truncated,
    algorithms,
    libraries,
    summary: {
      vulnerable: algorithms.filter(a => a.status === 'vulnerable').length,
      weak: algorithms.filter(a => a.status === 'weak').length,
      safe: algorithms.filter(a => a.status === 'safe').length,
      libraries: libraries.length,
    },
  }
}

// CycloneDX 1.6 cryptographic-asset components (the CBOM part of the SBOM).
export function toCbomComponents(crypto) {
  return crypto.algorithms.map(a => ({
    type: 'cryptographic-asset',
    name: a.name,
    'bom-ref': `crypto:${a.id}`,
    cryptoProperties: {
      assetType: 'algorithm',
      algorithmProperties: { primitive: a.primitive, ...(a.status === 'safe' ? { nistQuantumSecurityLevel: a.level ?? 1 } : { nistQuantumSecurityLevel: 0 }) },
    },
    evidence: { occurrences: a.occurrences.map(o => ({ location: o.location, line: o.line })) },
    properties: [
      { name: 'patchpact:crypto-id', value: a.id },
      { name: 'patchpact:quantum', value: a.status },
      { name: 'patchpact:count', value: String(a.count) },
      { name: 'patchpact:files', value: String(a.files) },
    ],
  }))
}
