import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isAddress, isHash, recentTxHashes } from '../src/lib/utils.ts'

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

test('recentTxHashes takes the newest hashes once each, up to the limit', () => {
  const h = (c: string) => '0x' + c.repeat(64)
  const block = (transactions: unknown[]) => ({ transactions }) as never
  const blocks = [block([h('1'), h('2')]), block([]), block([{ hash: h('3') }, h('1'), h('4')])]
  assert.deepEqual(recentTxHashes(blocks, 10), [h('1'), h('2'), h('3'), h('4')])
  assert.deepEqual(recentTxHashes(blocks, 3), [h('1'), h('2'), h('3')])
  assert.deepEqual(recentTxHashes([], 10), [])
})
