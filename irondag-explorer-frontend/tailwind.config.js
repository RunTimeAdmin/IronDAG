/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        brand: {
          orange: '#FF6B00',
          dark:   '#0A0E1A',
          card:   '#0F1629',
          raised: '#141D35',
          border: '#1E2D4A',
          // Secondary text. Lifted from #4A6080 so it passes WCAG AA (about 5:1 on dark).
          muted:  '#7186A3',
          faint:  '#3A4B68',
        },
        stream: {
          a: '#60A5FA',
          b: '#B48CF8',
          c: '#34D399',
        },
      },
      fontFamily: {
        // System faces load instantly and cost nothing. Mono carries numbers and labels.
        sans: ['ui-sans-serif', 'system-ui', '-apple-system', '"Segoe UI"', 'Roboto', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', '"JetBrains Mono"', 'Menlo', 'Consolas', 'monospace'],
      },
      boxShadow: {
        panel: 'inset 0 1px 0 0 rgba(255,255,255,0.03), 0 12px 32px -20px rgba(0,0,0,0.7)',
        pop: '0 16px 40px -12px rgba(0,0,0,0.75)',
      },
      keyframes: {
        'row-in': { from: { opacity: '0', transform: 'translateY(-4px)' }, to: { opacity: '1', transform: 'none' } },
        pulse2: { '0%': { transform: 'scale(1)', opacity: '0.7' }, '100%': { transform: 'scale(2.6)', opacity: '0' } },
        sheet: { from: { transform: 'translateY(16px)', opacity: '0' }, to: { transform: 'none', opacity: '1' } },
      },
      animation: {
        'row-in': 'row-in 350ms ease-out both',
        ping2: 'pulse2 1.6s cubic-bezier(0.2, 0.6, 0.3, 1) infinite',
        sheet: 'sheet 220ms cubic-bezier(0.22, 1, 0.36, 1) both',
      },
    },
  },
  plugins: [],
}
