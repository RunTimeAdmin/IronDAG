import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isAddress, isHash } from '../src/lib/utils.ts'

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
