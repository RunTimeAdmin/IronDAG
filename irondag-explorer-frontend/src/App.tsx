import { lazy, Suspense } from 'react'
import { Routes, Route } from 'react-router-dom'
import { Layout } from '@/components/Layout'
import { HomePage } from '@/pages/HomePage'
import { BlocksPage } from '@/pages/BlocksPage'
import { BlockDetailPage } from '@/pages/BlockDetailPage'
import { TxDetailPage } from '@/pages/TxDetailPage'
import { AddressPage } from '@/pages/AddressPage'
import { FaucetPage } from '@/pages/FaucetPage'
import { DevToolsPage } from '@/pages/DevToolsPage'
import { StatusPage } from '@/pages/StatusPage'
import { NotFoundPage } from '@/pages/NotFoundPage'

// The DAG canvas engine is the heaviest page; load it only when someone opens it.
const DagPage = lazy(() => import('@/pages/DagPage').then(m => ({ default: m.DagPage })))

function DagFallback() {
  return <div className="h-[calc(100dvh-8.5rem)] min-h-[440px] rounded-xl border border-brand-border bg-brand-card" aria-busy="true" />
}

export function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<HomePage />} />
        <Route path="blocks" element={<BlocksPage />} />
        <Route path="dag" element={<Suspense fallback={<DagFallback />}><DagPage /></Suspense>} />
        <Route path="block/:id" element={<BlockDetailPage />} />
        <Route path="tx/:hash" element={<TxDetailPage />} />
        <Route path="address/:address" element={<AddressPage />} />
        <Route path="faucet" element={<FaucetPage />} />
        <Route path="status" element={<StatusPage />} />
        <Route path="dev" element={<DevToolsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
