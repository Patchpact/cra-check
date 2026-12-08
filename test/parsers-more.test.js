import { test } from 'node:test'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import * as P from '../src/parsers/index.js'

const fx = (...p) => join(import.meta.dirname, 'fixtures', ...p)
const by = (list, name) => list.find(c => c.name === name)

test('yarn v1: multi-descriptor headers, scoped names, direct/dev', () => {
  const c = P.parseYarnLock(fx('yarn1', 'yarn.lock'))
  assert.deepEqual(c.map(x => `${x.name}@${x.version}`).sort(), ['@babel/core@7.0.0', 'jest@29.0.0', 'lodash@4.17.15', 'minimist@1.2.0'])
  assert.equal(by(c, 'lodash').direct, true)
  assert.equal(by(c, 'jest').dev, true)
  assert.equal(by(c, 'minimist').direct, false)
})

test('yarn berry: skips workspace, reads npm: descriptors', () => {
  const c = P.parseYarnLock(fx('berry', 'yarn.lock'))
  assert.deepEqual(c.map(x => `${x.name}@${x.version}`), ['axios@0.21.0', 'follow-redirects@1.13.0'])
  assert.equal(by(c, 'axios').direct, true)
})

test('pnpm v9: importers, peer suffix, dev from importers', () => {
  const c = P.parsePnpmLock(fx('pnpm9', 'pnpm-lock.yaml'))
  assert.deepEqual(c.map(x => x.name).sort(), ['@scope/ui', 'lodash', 'minimist', 'vitest'])
  assert.equal(by(c, '@scope/ui').direct, true)
  assert.equal(by(c, 'vitest').dev, true)
  assert.equal(by(c, 'minimist').direct, false)
  assert.ok(!c.some(x => x.name.includes('specifier')))
})

test('pnpm v6: leading slash and dev flag', () => {
  const c = P.parsePnpmLock(fx('pnpm6', 'pnpm-lock.yaml'))
  assert.deepEqual(c.map(x => `${x.name}@${x.version}`), ['express@4.17.1', 'qs@6.7.0', 'mocha@10.0.0'])
  assert.equal(by(c, 'express').direct, true)
  assert.equal(by(c, 'mocha').dev, true)
})

test('maven: properties, test scope, skips managed, commented and versionless', () => {
  const c = P.parsePom(fx('maven', 'pom.xml'))
  assert.deepEqual(c.map(x => x.purl), ['pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pkg:maven/junit/junit@4.12'])
  assert.equal(c[1].dev, true)
})

test('gradle lockfile: skips empty, test-only configs are dev', () => {
  const c = P.parseGradleLock(fx('gradle', 'gradle.lockfile'))
  assert.equal(c.length, 2)
  assert.equal(by(c, 'junit:junit').dev, true)
  assert.equal(by(c, 'com.fasterxml.jackson.core:jackson-databind').dev, false)
})
