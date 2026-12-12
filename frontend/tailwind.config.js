/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#07090F", space: "#0B1020", navy: "#10182A", cyan: { DEFAULT: "#00E5FF", dim: "#0A8FA3" },
        violet: { DEFAULT: "#8B5CF6", deep: "#6D28D9" }, ice: "#EAF4FF", silver: "#8D9AAA", crit: "#FF4560", ok: "#30D6A0", amber: "#FFB84D",
        line: "rgba(141,154,170,0.16)",
      },
      fontFamily: {
        display: ['"Space Grotesk Variable"', "system-ui", "sans-serif"],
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
