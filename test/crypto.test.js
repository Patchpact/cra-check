import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scanText, scanCrypto, cryptoLibraries, toCbomComponents } from '../src/crypto.js'

const ids = t => [...new Set(scanText(t).map(h => h.id))].sort()

test('finds quantum-vulnerable, weak and post-quantum algorithms', () => {
  assert.deepEqual(ids("crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })"), ['rsa'])
  assert.deepEqual(ids("jwt.sign(p, k, { algorithm: 'ES256' })"), ['ecdsa'])
  assert.deepEqual(ids('key = ec.generate_private_key(ec.SECP256R1())'), ['ec-curves'])
  assert.deepEqual(ids("createHash('md5')"), ['md5'])
  assert.deepEqual(ids('hashlib.sha1(data)'), ['sha1'])
  assert.deepEqual(ids('Cipher.getInstance("DESede/CBC/PKCS5Padding")'), ['des'])
  assert.deepEqual(ids("ecdhCurve: 'X25519MLKEM768'"), ['hybrid-kex'])
  assert.deepEqual(ids('sig = ml_dsa_65.sign(sk, msg) // ML-DSA-65'), ['ml-dsa'])
  assert.deepEqual(ids('kp := ed25519.GenerateKey(nil)'), ['eddsa'])
})

test('does not confuse ML-DSA with DSA or plain words with algorithms', () => {
  assert.deepEqual(ids('use ML-DSA and SLH-DSA'), ['ml-dsa', 'slh-dsa'])
  assert.deepEqual(ids('const desc = "describe"; let ecdsaLike = 1; const pressure = 256'), [])
  assert.deepEqual(ids('import { DSA } from "x"'), ['dsa'])
  assert.deepEqual(ids('x'.repeat(2500) + ' RSA'), [])
})

test('scans a tree, skips dependencies and tests, and builds CBOM components', () => {
  const root = mkdtempSync(join(tmpdir(), 'pp-crypto-'))
  mkdirSync(join(root, 'src')); mkdirSync(join(root, 'node_modules', 'x'), { recursive: true }); mkdirSync(join(root, 'test'))
  writeFileSync(join(root, 'src', 'auth.js'), "import jwt from 'jsonwebtoken'\njwt.sign(p, key, { algorithm: 'RS256' })\nconst h = createHash('md5')\n")
  writeFileSync(join(root, 'node_modules', 'x', 'index.js'), "createECDH('prime256v1')")
  writeFileSync(join(root, 'test', 'a.js'), 'ECDSA')
  writeFileSync(join(root, 'src', 'a.test.js'), 'ECDSA')
  const r = scanCrypto(root, [{ purl: 'pkg:npm/jsonwebtoken@9.0.0', version: '9.0.0', direct: true }, { purl: 'pkg:npm/lodash@4.17.21', direct: true }])
  assert.equal(r.filesScanned, 1)
  assert.deepEqual(r.algorithms.map(a => a.id), ['md5', 'rsa'])
  assert.deepEqual(r.algorithms[1].occurrences, [{ location: 'src/auth.js', line: 2 }])
  assert.deepEqual(r.summary, { vulnerable: 1, weak: 1, safe: 0, libraries: 1 })
  const cbom = toCbomComponents(r)
  assert.equal(cbom[1].type, 'cryptographic-asset')
  assert.equal(cbom[1].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0)
  assert.equal(cbom[1].properties.find(p => p.name === 'patchpact:quantum').value, 'vulnerable')
})

test('recognises crypto libraries across ecosystems', () => {
  const libs = cryptoLibraries([
    { purl: 'pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78', version: '1.78' },
    { purl: 'pkg:golang/golang.org/x/crypto@v0.21.0', version: 'v0.21.0', direct: true },
    { purl: 'pkg:pypi/cryptography@42.0.0', version: '42.0.0' },
    { purl: 'pkg:npm/express@4.0.0' },
  ])
  assert.deepEqual(libs.map(l => l.name), ['golang.org/x/crypto', 'cryptography', 'org.bouncycastle:bcprov-jdk18on'])
})
