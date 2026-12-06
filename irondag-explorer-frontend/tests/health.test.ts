import { test } from 'node:test'
import assert from 'node:assert/strict'
import { blockIntervals, streamHealth } from '../src/lib/health.ts'

test('blockIntervals sorts and skips missing timestamps', () => {
  assert.deepEqual(blockIntervals([{ ts: 30, txs: 0 }, { ts: 10, txs: 0 }, { ts: 0, txs: 0 }, { ts: 15, txs: 0 }]), [5, 15])
  assert.deepEqual(blockIntervals([]), [])
})

test('streamHealth with no blocks', () => {
  assert.equal(streamHealth([], 100, 10).state, 'none')
})

test('streamHealth grades the newest block age against the target', () => {
  const s = [{ ts: 100, txs: 1 }, { ts: 110, txs: 2 }, { ts: 120, txs: 3 }]
  const ok = streamHealth(s, 140, 10)
  assert.equal(ok.state, 'ok')
  assert.equal(ok.lastAge, 20)
  assert.equal(ok.avgInterval, 10)
  assert.deepEqual(ok.txs, [1, 2, 3])
  assert.equal(streamHealth(s, 200, 10).state, 'slow')
  assert.equal(streamHealth(s, 300, 10).state, 'stalled')
  // A clock slightly behind the block time never gives a negative age.
  assert.equal(streamHealth(s, 118, 10).lastAge, 0)
})
