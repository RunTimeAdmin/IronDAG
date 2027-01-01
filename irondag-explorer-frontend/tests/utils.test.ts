import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addressTxKind, formatGwei, formatIdag, isAddress, isHash, parseParams, recentTxHashes } from '../src/lib/utils.ts'

test('isHash and isAddress accept only full-length hex', () => {
  const hash = '0x' + 'aB'.repeat(32)
  const address = '0x' + '1f'.repeat(20)
  assert.equal(isHash(hash), true)
  assert.equal(isAddress(address), true)
  for (const bad of ['', '0x', address, hash.slice(2), hash + '0', hash.slice(0, -1) + 'g', hash + '\n']) {
    assert.equal(isHash(bad), false, bad)
  }
  for (const bad of ['', '0x', hash, address.slice(2), address + '0', address.slice(0, -1) + 'g']) {
    assert.equal(isAddress(bad), false, bad)
  }
})

test('addressTxKind tells money in from money out, and failed or own payments from both', () => {
  const tx = { from: '0xa', to: '0xb', direction: 'outgoing', status: '0x1' } as const
  assert.equal(addressTxKind(tx), 'Sent')
  assert.equal(addressTxKind({ ...tx, direction: 'incoming' }), 'Received')
  assert.equal(addressTxKind({ ...tx, to: '0xa' }), 'To itself')
  assert.equal(addressTxKind({ ...tx, direction: 'incoming', status: '0x0' }), 'Failed')
  assert.equal(addressTxKind({ ...tx, to: '0xa', status: '0x0' }), 'Failed')
})

test('parseParams takes a JSON array and refuses anything else', () => {
  assert.deepEqual(parseParams('["latest", false]'), ['latest', false])
  assert.deepEqual(parseParams('[]'), [])
  assert.deepEqual(parseParams('  '), [])
  for (const bad of ['["latest", false', "['latest']", 'latest', '"latest"', '5', 'null', '{"a":1}']) {
    assert.equal(parseParams(bad), null, bad)
  }
})

test('recentTxHashes takes the newest hashes once each, up to the limit', () => {
  const h = (c: string) => '0x' + c.repeat(64)
  const block = (transactions: unknown[]) => ({ transactions }) as never
  const blocks = [block([h('1'), h('2')]), block([]), block([{ hash: h('3') }, h('1'), h('4')])]
  assert.deepEqual(recentTxHashes(blocks, 10), [h('1'), h('2'), h('3'), h('4')])
  assert.deepEqual(recentTxHashes(blocks, 3), [h('1'), h('2'), h('3')])
  assert.deepEqual(recentTxHashes([], 10), [])
})

test('formatIdag never shows an amount as 0 unless it is', () => {
  const idag = 10n ** 18n
  assert.equal(formatIdag(0n), '0 IDAG')
  assert.equal(formatIdag(50n * idag), '50 IDAG')
  assert.equal(formatIdag(idag + idag / 4n), '1.25 IDAG')
  assert.equal(formatIdag(1n), '<0.0001 IDAG')
  assert.equal(formatIdag(idag / 5_000n, 3), '<0.001 IDAG')
  assert.equal(formatIdag(1n, 18), '0.000000000000000001 IDAG')
})

test('formatGwei shows the usual gas prices in full', () => {
  assert.equal(formatGwei(0n), '0 gwei')
  assert.equal(formatGwei(1_000_000_000n), '1 gwei')
  assert.equal(formatGwei(1_100_000_000n), '1.1 gwei')
  assert.equal(formatGwei(1n), '0.000000001 gwei')
})
