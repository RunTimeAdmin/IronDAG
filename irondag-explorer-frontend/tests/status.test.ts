import { test } from 'node:test'
import assert from 'node:assert/strict'
import { genesisMatches, GENESIS_PIN, noResetProgress, parsePeers, totalRefused } from '../src/lib/status.ts'

test('noResetProgress counts whole days from the era-4 genesis', () => {
  const start = Date.UTC(2026, 11, 12, 6, 5)
  assert.equal(noResetProgress(start).days, 0)
  assert.equal(noResetProgress(start - 60_000).days, 0, 'never negative')
  assert.equal(noResetProgress(start + 86_400_000 - 1).days, 0)
  assert.equal(noResetProgress(start + 86_400_000).days, 1)
  const ninety = noResetProgress(start + 90 * 86_400_000)
  assert.equal(ninety.days, 90)
  assert.equal(ninety.done, true)
  assert.equal(noResetProgress(start + 89 * 86_400_000).done, false)
  assert.equal(new Date(ninety.goalAtMs).toISOString(), '2027-03-12T06:05:00.000Z')
})

test('genesisMatches ignores case and the 0x prefix', () => {
  assert.equal(genesisMatches(GENESIS_PIN), true)
  assert.equal(genesisMatches(GENESIS_PIN.toUpperCase().replace('0X', '')), true)
  assert.equal(genesisMatches('0xdfb3c28cb4d4c62bf62643688936136f14499bbe2c98227395d5796cb0991f97'), false)
  assert.equal(genesisMatches(null), false)
})

test('parsePeers keeps only well-formed addresses', () => {
  const id = 'ab'.repeat(32)
  assert.deepEqual(parsePeers(['192.0.2.1:30480', `${id}@198.51.100.7:30480`]), ['192.0.2.1:30480', `${id}@198.51.100.7:30480`])
  assert.deepEqual(parsePeers({ peers: [' 192.0.2.1:30480 '] }), ['192.0.2.1:30480'])
  assert.deepEqual(parsePeers(['<script>', 'node-a.example:30480', 42, '192.0.2.1']), [])
  assert.deepEqual(parsePeers('192.0.2.1:30480'), [])
  assert.deepEqual(parsePeers(null), [])
})

test('totalRefused sums every reason', () => {
  assert.equal(totalRefused({ pow_stream_b: 3, signature: 1, other: 0 }), 4)
  assert.equal(totalRefused(undefined), 0)
})
