import { forwardRef, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { search } from '@/lib/rpc'
import { IconSearch } from './icons'

interface Props {
  compact?: boolean
  /** Show the "/" shortcut hint. */
  shortcut?: boolean
}

export const SearchBar = forwardRef<HTMLInputElement, Props>(function SearchBar({ compact = false, shortcut = false }, ref) {
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const navigate = useNavigate()

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    const q = query.trim()
    if (!q) return
    setError('')
    setLoading(true)
    try {
      const result = await search(q)
      switch (result.kind) {
        case 'block':   navigate(`/block/${result.data.hash}`); break
        case 'tx':      navigate(`/tx/${result.data.hash}`); break
        case 'address': navigate(`/address/${result.address}`); break
        default:        setError('Nothing found for that query.')
      }
    } catch {
      setError('Search failed: the node did not answer.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} role="search" className="relative w-full">
      <IconSearch className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-brand-muted pointer-events-none" />
      <input
        ref={ref}
        type="search"
        value={query}
        onChange={e => { setQuery(e.target.value); setError('') }}
        aria-label="Search by block hash, transaction hash, address or block number"
        aria-invalid={!!error}
        placeholder={compact ? 'Block, tx hash, address…' : 'Search by block hash, tx hash, address or block number'}
        className={`w-full bg-brand-dark/70 border border-brand-border rounded-lg text-gray-100
                    placeholder:text-brand-muted outline-none focus:border-brand-orange/70
                    focus:bg-brand-dark transition-colors pl-9
                    ${compact ? 'h-8 pr-10 text-sm' : 'h-11 pr-24'}`}
      />
      {compact ? (
        shortcut && !query && (
          <kbd className="absolute right-2 top-1/2 -translate-y-1/2 font-mono text-[10px] text-brand-muted border border-brand-border rounded px-1.5 py-0.5 pointer-events-none">
            /
          </kbd>
        )
      ) : (
        <button
          type="submit"
          disabled={loading || !query.trim()}
          className="absolute right-1.5 top-1/2 -translate-y-1/2 btn-primary h-8 py-0 text-sm"
        >
          {loading ? '…' : 'Search'}
        </button>
      )}
      {loading && compact && <span className="sr-only" role="status">Searching</span>}
      {error && (
        <p role="alert" className="absolute left-0 top-full mt-1 text-xs text-red-300 bg-brand-dark/95 rounded px-1 z-10">{error}</p>
      )}
    </form>
  )
})
