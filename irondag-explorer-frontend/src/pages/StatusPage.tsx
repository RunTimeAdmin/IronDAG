import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { getBlockByNumber, getDagStats, getGenesisHash, getNetworkHealth } from '@/lib/rpc'
import { genesisMatches, GENESIS_PIN, noResetProgress, parsePeers, totalRefused } from '@/lib/status'
import { hexToDecimal, timeAgo } from '@/lib/utils'
import { useNow } from '@/lib/useNow'

const DOCS = 'https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/testnet'

const REASONS: { key: string; label: string }[] = [
  { key: 'pow_stream_a', label: 'Bad proof of work, Stream A' },
  { key: 'pow_stream_b', label: 'Bad proof of work, Stream B' },
  { key: 'stream_b_unchecked', label: 'Stream B dropped unchecked' },
  { key: 'signature', label: 'Bad signature' },
  { key: 'parents', label: 'Bad parents' },
  { key: 'timestamp', label: 'Bad timestamp' },
  { key: 'size', label: 'Too large' },
  { key: 'commitment', label: 'Wrong header commitment' },
  { key: 'reorg_too_deep', label: 'Reorg too deep' },
  { key: 'rules_version', label: 'Other consensus rules' },
  { key: 'other', label: 'Other' },
]

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="card">
      <p className="label">{label}</p>
      <p className="mt-1 font-mono text-xl text-white tnum">{value}</p>
      {note && <p className="mt-1 text-xs text-brand-muted">{note}</p>}
    </div>
  )
}

function fmt(n: number | undefined): string {
  return n == null ? '—' : n.toLocaleString()
}

export function StatusPage() {
  const now = useNow()

  const healthQ = useQuery({
    queryKey: ['networkHealth'],
    queryFn: ({ signal }) => getNetworkHealth(signal),
    refetchInterval: 15_000,
    placeholderData: keepPreviousData,
  })
  const latestQ = useQuery({
    queryKey: ['statusLatest'],
    queryFn: () => getBlockByNumber('latest', false),
    refetchInterval: 10_000,
    placeholderData: keepPreviousData,
  })
  const genesisQ = useQuery({
    queryKey: ['genesisHash'],
    queryFn: ({ signal }) => getGenesisHash(signal),
    staleTime: Infinity,
  })
  const dagQ = useQuery({
    queryKey: ['statusDag'],
    queryFn: getDagStats,
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  })
  const peersQ = useQuery({
    queryKey: ['testnetPeers'],
    queryFn: async () => {
      const res = await fetch('/testnet-peers.json', { cache: 'no-store' })
      return res.ok ? parsePeers(await res.json()) : []
    },
    staleTime: 300_000,
  })

  const run = noResetProgress(now)
  const health = healthQ.data
  const latest = latestQ.data
  const latestTs = latest ? hexToDecimal(latest.timestamp) : null
  const genesis = genesisQ.data
  const blue = dagQ.data?.blue_blocks
  const red = dagQ.data?.red_blocks
  const known = blue != null && red != null && blue + red > 0
  const redShare = known ? `${((red / (blue + red)) * 100).toFixed(1)}%` : '—'
  const peers = peersQ.data ?? []

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold">Testnet status</h1>
        <p className="mt-1 text-sm text-brand-muted">
          The public era-4 testnet, as the explorer's node sees it. What it promises is in the{' '}
          <a className="text-brand-orange hover:underline" href={`${DOCS}/POLICY.md`}>testnet policy</a>; how to
          attack it is in the <a className="text-brand-orange hover:underline" href={`${DOCS}/ADVERSARIAL.md`}>adversarial program</a>.
        </p>
      </div>

      <section className="space-y-3">
        <h2 className="font-semibold text-white">No-reset run</h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <Stat
            label="Days without a reset"
            value={`${run.days} of ${run.goal}`}
            note={run.done ? 'Goal reached.' : `Goal on ${new Date(run.goalAtMs).toISOString().slice(0, 10)}, since the era-4 genesis on 2026-12-12 06:05 UTC.`}
          />
          <div className="card md:col-span-2">
            <p className="label">Genesis</p>
            <p className="mt-1 break-all font-mono text-sm text-white">{GENESIS_PIN}</p>
            <p className="mt-1 text-xs text-brand-muted">
              {genesisQ.isPending
                ? 'Checking the node’s block 0…'
                : genesisMatches(genesis)
                  ? 'The node’s block 0 matches this pin.'
                  : genesis
                    ? `The node’s block 0 is ${genesis}, not the pin.`
                    : 'The node didn’t return block 0.'}{' '}
              Start your node with <code className="font-mono">--genesis-hash</code> and this value.
            </p>
          </div>
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="font-semibold text-white">Chain</h2>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <Stat label="Height" value={latest ? fmt(hexToDecimal(latest.number)) : '—'} />
          <Stat label="Newest block" value={latestTs ? timeAgo(latestTs, now) : '—'} />
          <Stat label="Peers" value={fmt(health?.peers_connected)} note={health ? `${fmt(health.peers_banned)} banned` : undefined} />
          <Stat label="Red share" value={redShare} note={known ? `${fmt(red)} red of ${fmt(blue + red)}` : undefined} />
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="font-semibold text-white">Attack counters</h2>
        <p className="text-sm text-brand-muted">
          {health
            ? `Since the explorer's node started, ${timeAgo(health.node_started_at, now)}.`
            : healthQ.isError
              ? 'The node doesn’t answer irondag_getNetworkHealth yet.'
              : 'Loading…'}
        </p>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <Stat label="Blocks refused" value={health ? fmt(totalRefused(health.blocks_refused)) : '—'} />
          <Stat
            label="Orphans"
            value={fmt(health?.orphans_stored)}
            note={health ? `${fmt(health.orphan_pool_blocks)} waiting, ${fmt(health.orphans_evicted)} evicted` : undefined}
          />
          <Stat label="Reorgs" value={fmt(health?.reorgs)} note={health ? `${fmt(health.reorg_blocks_undone)} blocks undone` : undefined} />
          <Stat label="Deepest reorg" value={health ? `${fmt(health.reorg_depth_max)} blocks` : '—'} note="Limit 200" />
        </div>
        {health && (
          <div className="card overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-brand-muted">
                  <th className="py-1 font-normal">Refused because</th>
                  <th className="py-1 text-right font-normal">Blocks</th>
                </tr>
              </thead>
              <tbody>
                {REASONS.map(r => (
                  <tr key={r.key} className="border-t border-white/5">
                    <td className="py-1">{r.label}</td>
                    <td className="py-1 text-right font-mono tnum">{fmt(health.blocks_refused[r.key] ?? 0)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h2 className="font-semibold text-white">Join</h2>
        <div className="card space-y-2 text-sm">
          {peers.length > 0 ? (
            <>
              <p className="text-brand-muted">Always-on nodes, for <code className="font-mono">--peer</code>:</p>
              <ul className="space-y-1 font-mono text-white">
                {peers.map(p => <li key={p} className="break-all">{p}</li>)}
              </ul>
            </>
          ) : (
            <p className="text-brand-muted">
              Peer addresses aren’t published here yet. Open a GitHub issue titled “Testnet participant” and we’ll send them.
            </p>
          )}
          <p className="text-brand-muted">
            Full steps, targets and rules: <a className="text-brand-orange hover:underline" href={`${DOCS}/ADVERSARIAL.md`}>adversarial testnet program</a>.
            Participants: <a className="text-brand-orange hover:underline" href={`${DOCS}/PARTICIPANTS.md`}>list</a>.
          </p>
        </div>
      </section>
    </div>
  )
}
