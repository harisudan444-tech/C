/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          canvas: 'var(--color-canvas)',
          panel: 'var(--color-panel)',
          card: 'var(--color-card)',
          cardHover: 'var(--color-card-hover)',
          border: 'var(--color-border)',
          borderSubtle: 'var(--color-border-subtle)',
          borderHover: 'var(--color-info)',
        },
        surface: {
          canvas: 'var(--color-canvas)',
          card: 'var(--color-card)',
          elevated: 'var(--color-panel)',
        },
        content: {
          primary: 'var(--color-text)',
          secondary: 'var(--color-text-muted)',
        },
        edge: {
          subtle: 'var(--color-border-subtle)',
          accent: 'var(--color-border)',
        },
        attacker: {
          DEFAULT: '#ef4444',
          glow: 'rgba(239, 68, 68, 0.35)',
          muted: 'rgba(239, 68, 68, 0.12)',
        },
        defender: {
          DEFAULT: '#10b981',
          glow: 'rgba(16, 185, 129, 0.3)',
          muted: 'rgba(16, 185, 129, 0.12)',
        },
        suspicious: {
          DEFAULT: '#f59e0b',
          glow: 'rgba(245, 158, 11, 0.3)',
          muted: 'rgba(245, 158, 11, 0.12)',
        },
        info: {
          DEFAULT: '#0ea5e9',
          glow: 'rgba(14, 165, 233, 0.3)',
          muted: 'rgba(14, 165, 233, 0.12)',
        },
      },
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
}
