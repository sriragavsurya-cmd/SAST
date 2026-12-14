module.exports = {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Surface tokens (dark mode default)
        'surface-dark': '#0b0c0f',
        'surface': '#14161b',
        'surface-elev': '#1c2027',
        'surface-hover': '#23262e',

        // Text tokens
        'text-primary': '#e8ea-ed',
        'text-secondary': '#8b949e',
        'text-muted': '#6e7681',

        // Border
        'border': '#30363d',
        'border-focus': '#58a6ff',

        // Brand
        'brand': '#58a6ff',
        'brand-hover': '#79b8ff',

        // Verdict colors — color + shape/icon, never color alone
        'verdict-proven': '#2ea043',
        'verdict-proven-bg': '#122d1a',
        'verdict-refuted': '#cf222e',
        'verdict-refuted-bg': '#3b1216',
        'verdict-unknown': '#d29922',
        'verdict-unknown-bg': '#2f210a',

        // Processing states
        'hypothesizing': '#3b82f6',
        'building': '#8b5cf6',
        'proving': '#a855f7',
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
    },
  },
  plugins: [],
}
