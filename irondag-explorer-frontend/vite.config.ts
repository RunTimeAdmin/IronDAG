import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

// Dev server only: /rpc goes to IRONDAG_RPC_URL (default: a node on this machine). If the
// node needs an API key, put IRONDAG_RPC_KEY in .env.local; the proxy adds it server-side,
// so it never reaches the browser bundle (no VITE_ prefix).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'IRONDAG_')
  const rpcKey = env.IRONDAG_RPC_KEY
  return {
    plugins: [react()],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
      },
    },
    server: {
      port: 3001,
      proxy: {
        '/rpc': {
          target: env.IRONDAG_RPC_URL || 'http://localhost:8546',
          changeOrigin: true,
          rewrite: (path) => path.replace(/^\/rpc/, ''),
          headers: rpcKey ? { 'X-API-Key': rpcKey } : undefined,
        },
      },
    },
  }
})
