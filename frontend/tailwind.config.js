/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
      },
      colors: {
        nexus: {
          bg: '#090d14',
          surface: '#0f1623',
          elevated: '#141d2e',
          border: '#1e293b',
          accent: '#06b6d4',
          blue: '#3b82f6',
        },
      },
    },
  },
  plugins: [],
};
