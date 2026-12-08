import { test } from 'node:test'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import * as P from '../src/parsers/index.js'

const fx = (...p) => join(import.meta.dirname, 'fixtures', ...p)
const by = (list, name) => list.find(c => c.name === name)

test('npm lockfile: direct, transitive, dev, links, scoped purl', () => {
  const c = P.parseNpmLock(fx('npm', 'package-lock.json'))
  assert.equal(c.length, 4)
  assert.equal(by(c, 'lodash').direct, true)
  assert.equal(by(c, 'minimist').direct, false)
  assert.equal(by(c, 'jest').dev, true)
  assert.equal(by(c, '@scope/ui').purl, 'pkg:npm/%40scope/ui@2.0.0')
})

test('composer: strips v, marks direct and dev', () => {
  const c = P.parseComposerLock(fx('composer', 'composer.lock'))
  assert.equal(by(c, 'guzzlehttp/psr7').version, '1.6.1')
  assert.equal(by(c, 'guzzlehttp/guzzle').direct, true)
  assert.equal(by(c, 'guzzlehttp/psr7').direct, false)
  assert.equal(by(c, 'phpunit/phpunit').dev, true)
  assert.equal(by(c, 'guzzlehttp/guzzle').purl, 'pkg:composer/guzzlehttp/guzzle@6.5.0')
})

test('cargo: skips workspace crate, reads table-style deps', () => {
  const c = P.parseCargoLock(fx('cargo', 'Cargo.lock'))
  assert.deepEqual(c.map(x => x.name).sort(), ['bytes', 'serde', 'tokio'])
  assert.equal(by(c, 'tokio').direct, true)
  assert.equal(by(c, 'bytes').direct, false)
})

test('go.mod: single and block requires, indirect', () => {
  const c = P.parseGoMod(fx('go', 'go.mod'))
  assert.equal(c.length, 3)
  assert.equal(by(c, 'golang.org/x/net').direct, false)
  assert.equal(by(c, 'github.com/gin-gonic/gin').purl, 'pkg:golang/github.com/gin-gonic/gin@v1.6.0')
})

test('requirements: pinned only, extras and markers', () => {
  const c = P.parseRequirements(fx('py', 'requirements.txt'))
  assert.deepEqual(c.map(x => `${x.name}@${x.version}`), ['Django@3.2.0', 'requests@2.19.0'])
  assert.equal(by(c, 'Django').purl, 'pkg:pypi/django@3.2.0')
})

test('poetry, pubspec, gemfile', () => {
  const po = P.parsePoetryLock(fx('poetry', 'poetry.lock'))
  assert.equal(by(po, 'pytest').dev, true)
  const pu = P.parsePubspecLock(fx('pub', 'pubspec.lock'))
  assert.deepEqual(pu.map(x => x.name), ['http', 'path'])
  assert.equal(by(pu, 'http').direct, true)
  const g = P.parseGemfileLock(fx('ruby', 'Gemfile.lock'))
  assert.equal(by(g, 'nokogiri').version, '1.10.0')
  assert.equal(by(g, 'nokogiri').direct, true)
  assert.equal(by(g, 'racc').direct, false)
})
