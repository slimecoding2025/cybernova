/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#0F0F0E", graphite: "#171715", panel: "#201F1C", accent: { DEFAULT: "#C8F25C", dim: "#8FB03A" },
        clay: { DEFAULT: "#D98B5F", deep: "#A8643C" }, bone: "#ECE7DC", silver: "#9A968B", crit: "#FF5A52", ok: "#4CCB9A", amber: "#F0A640",
        line: "rgba(236,231,220,0.12)",
      },
      fontFamily: {
        display: ['"Bricolage Grotesque Variable"', "system-ui", "sans-serif"],
        sans: ['"Inter Variable"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono Variable"', "ui-monospace", "monospace"],
      },
      letterSpacing: { hud: "0.18em" },
      keyframes: {
        scan: { "0%": { transform: "translateY(-100%)" }, "100%": { transform: "translateY(100%)" } },
        pulseRing: { "0%": { transform: "scale(.8)", opacity: ".8" }, "100%": { transform: "scale(2.2)", opacity: "0" } },
        flicker: { "0%,100%": { opacity: "1" }, "50%": { opacity: ".45" } },
      },
      animation: { scan: "scan 6s linear infinite", ring: "pulseRing 1.8s ease-out infinite", flicker: "flicker 1.1s steps(2) infinite" },
    },
  },
  plugins: [],
};
