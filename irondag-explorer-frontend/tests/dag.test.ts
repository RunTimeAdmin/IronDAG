// Unit tests for the pure DAG functions. Node runs TypeScript directly (type stripping),
// so no test framework is installed: `npm test`.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { layoutDag, hitTest, lineage, lowerBound } from '../src/components/dag/layout.ts'
import { mergeWindow, normalize, parentsOf, walkBack } from '../src/components/dag/data.ts'
import { syntheticDag } from '../src/components/dag/synthetic.ts'
import { GEOM, type DagBlock } from '../src/components/dag/types.ts'

const block = (hash: string, number: number, stream: 'A' | 'B' | 'C', parents: string[] = [], timestamp = number): DagBlock => ({
  hash, number, stream, parents, miner: '0x', timestamp, txCount: 0,
})

test('empty DAG lays out to nothing', () => {
  const l = layoutDag([])
  assert.equal(l.nodes.length, 0)
  assert.equal(l.lanes.length, 0)
  assert.equal(l.tip, -1)
  assert.equal(hitTest(l, 0, 0), -1)
})

test('x follows the block number and lanes follow streams', () => {
  const l = layoutDag([block('b2', 2, 'B', ['a1']), block('a1', 1, 'A')])
  assert.deepEqual(l.nodes.map(n => n.hash), ['a1', 'b2'])
  assert.equal(l.nodes[0].x, GEOM.COL)
  assert.equal(l.nodes[1].x, 2 * GEOM.COL)
  assert.deepEqual(l.lanes.map(x => x.stream), ['A', 'B'])
  assert.ok(l.nodes[1].y > l.nodes[0].y)
  assert.deepEqual(l.edges, [{ from: 0, to: 1, primary: true }])
})

test('competing blocks stack into sub-lanes and widen the lane', () => {
  const one = layoutDag([block('a1', 1, 'A')])
  const two = layoutDag([block('a1', 1, 'A', [], 10), block('a1x', 1, 'A', [], 11)])
  assert.deepEqual(two.nodes.map(n => n.sub), [0, 1])
  assert.equal(two.lanes[0].height - one.lanes[0].height, GEOM.SUB)
})

test('a parent outside the window becomes a stub, and merges are not primary', () => {
  const l = layoutDag([block('a1', 1, 'A'), block('b2', 2, 'B', ['old', 'a1'])])
  assert.deepEqual(l.stubs, [{ to: 1, parent: 'old' }])
  assert.deepEqual(l.edges, [{ from: 0, to: 1, primary: false }])
})

test('only one stream producing blocks gives one lane', () => {
  const l = layoutDag([block('b1', 1, 'B'), block('b2', 2, 'B', ['b1'])])
  assert.deepEqual(l.lanes.map(x => x.stream), ['B'])
  assert.equal(l.lanes[0].top, 0)
})

test('hidden streams are left out', () => {
  const l = layoutDag([block('a1', 1, 'A'), block('b2', 2, 'B', ['a1'])], new Set(['B'] as const))
  assert.equal(l.nodes.length, 1)
  assert.equal(l.stubs.length, 1)
})

test('hit test finds the node under a point and nothing beside it', () => {
  const l = layoutDag(syntheticDag(300))
  const n = l.nodes[150]
  assert.equal(l.nodes[hitTest(l, n.x + 5, n.y - 3)].hash, n.hash)
  assert.equal(hitTest(l, n.x + GEOM.COL / 2, n.y + 400), -1)
  assert.equal(lowerBound(l.nodes, -1), 0)
})

test('lineage holds ancestors and descendants only', () => {
  const l = layoutDag([block('a1', 1, 'A'), block('a2', 2, 'A', ['a1']), block('a3', 3, 'A', ['a2']), block('b2', 2, 'B')])
  const set = lineage(l, l.byHash.get('a2')!)
  assert.deepEqual([...set].map(i => l.nodes[i].hash).sort(), ['a1', 'a2', 'a3'])
})

test('merge keeps the newest blocks per stream and reports arrivals', () => {
  const first = mergeWindow(new Map(), [block('a1', 1, 'A'), block('a2', 2, 'A', ['a1'])], 2)
  assert.equal(first.blocks.size, 2)
  assert.deepEqual(first.arrived, [], 'the first load does not pulse')
  const next = mergeWindow(first.blocks, [block('a2', 2, 'A', ['a1']), block('a3', 3, 'A', ['a2'])], 2)
  assert.deepEqual([...next.blocks.keys()].sort(), ['a2', 'a3'])
  assert.deepEqual(next.arrived, ['a3'])
  const same = mergeWindow(next.blocks, [block('a3', 3, 'A', ['a2'])], 2)
  assert.equal(same.blocks, next.blocks, 'no change keeps the same map')
})

test('a backfilled older block does not pulse', () => {
  const now = mergeWindow(new Map(), [block('a5', 5, 'A', ['a4'])], 10).blocks
  assert.deepEqual(mergeWindow(now, [block('a4', 4, 'A')], 10).arrived, [])
})

// A chain like the testnet's: one selected block per number, every third on Stream A, and
// at every fifth number a side block that a later block merges.
function chain(length: number) {
  const main: DagBlock[] = []
  const side: DagBlock[] = []
  for (let n = 0; n < length; n++) {
    const parents = n === 0 ? [] : [`m${n - 1}`]
    if (n > 2 && n % 5 === 2) parents.push(`s${n - 2}`)
    main.push(block(`m${n}`, n, n % 3 === 0 ? 'A' : 'B', parents))
    if (n > 0 && n % 5 === 0) side.push(block(`s${n}`, n, n % 2 === 0 ? 'A' : 'B', [`m${n - 1}`], n + 0.5))
  }
  const all = [...main, ...side].sort((a, b) => a.number - b.number || a.timestamp - b.timestamp)
  return { main, all, newest: (s: 'A' | 'B', count: number) => all.filter(b => b.stream === s).slice(-count) }
}

async function backfill(c: ReturnType<typeof chain>, perStream: number, listed = 25) {
  const first = [...c.newest('A', listed), ...c.newest('B', listed)]
  let window = mergeWindow(new Map(), first, perStream).blocks
  let calls = 0
  const ask = (blocks: DagBlock[], asked: number) => {
    assert.ok(asked <= 20, `${asked} blocks in one request`)
    calls += asked
    return blocks
  }
  await walkBack(first, perStream, {
    byNumber: async numbers => ask(numbers.map(n => c.main[n]), numbers.length),
    byHash: async hashes => ask(c.all.filter(b => hashes.includes(b.hash)), hashes.length),
  }, blocks => { window = mergeWindow(window, blocks, perStream).blocks })
  return { window, calls }
}

test('a window longer than the node lists fills with the newest blocks of both streams', async () => {
  const c = chain(2000)
  for (const perStream of [50, 100, 250]) {
    const { window, calls } = await backfill(c, perStream)
    const want = [...c.newest('A', perStream), ...c.newest('B', perStream)].map(b => b.hash).sort()
    assert.deepEqual([...window.keys()].sort(), want)
    assert.ok(calls <= 4 * perStream, `${calls} blocks read for ${perStream}`)
  }
})

test('the backfill ends at genesis on a short chain, and asks nothing for a full window', async () => {
  const c = chain(60)
  assert.equal((await backfill(c, 250)).window.size, c.all.length)
  assert.equal((await backfill(chain(2000), 5)).calls, 0)
})

test('normalize reads parentHashes, drops the zero hash and maps the stream', () => {
  const b = normalize({
    hash: '0x01', number: '0x10', parentHash: '0x00', parentHashes: ['0x0000', '0xaa'], timestamp: '0x5',
    difficulty: '0x1', nonce: '0x0', miner: '0xm', gasLimit: '0x0', gasUsed: '0x0', transactions: [], streamType: 'StreamB',
  })
  assert.equal(b.number, 16)
  assert.equal(b.stream, 'B')
  assert.deepEqual(b.parents, ['0xaa'])
})

test('a block names every parent, and genesis names none', () => {
  assert.deepEqual(parentsOf({ parentHash: '0xaa', parentHashes: ['0xaa', '0xbb', '0xcc'] }), ['0xaa', '0xbb', '0xcc'])
  assert.deepEqual(parentsOf({ parentHash: '0xaa' }), ['0xaa'])
  assert.deepEqual(parentsOf({ parentHash: '0x0000', parentHashes: [] }), [])
})

test('the explorer expects no more blocks per stream than the node lists', () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')
  const node = read('../../irondag-blockchain/src/rpc.rs').match(/const MAX_STREAM_BLOCKS: usize = (\d+);/)
  const explorer = read('../src/lib/rpc.ts').match(/const STREAM_LIST_MAX = (\d+)/)
  assert.ok(node && explorer)
  assert.equal(explorer[1], node[1])
})

test('2,000 nodes lay out quickly', () => {
  const blocks = syntheticDag(2000)
  const t0 = performance.now()
  const l = layoutDag(blocks)
  const ms = performance.now() - t0
  assert.equal(l.nodes.length, 2000)
  assert.ok(l.edges.length > 2000)
  assert.ok(ms < 50, `layout took ${ms.toFixed(1)} ms`)
})
