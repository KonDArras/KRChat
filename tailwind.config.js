/** @type {import('tailwindcss').Config} */
// Colours are CSS variables (frontend/src/style.css) so one class works in light and dark mode.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;
export default {
  content: ["frontend/index.html", "frontend/src/**/*.tsx"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        wall: v("wall"),
        panel: v("panel"),
        ink: v("ink"),
        muted: v("muted"),
        line: v("line"),
        chip: v("chip"),
        neon: "#39ff14", // paint fills: the same in both modes, always with black text
        magenta: "#ff2bd6",
        spray: "#2de2ff",
        "neon-ink": v("neon-ink"), // paint-coloured text, darkened in light mode for contrast
        "magenta-ink": v("magenta-ink"),
      },
      fontFamily: { marker: ['"Permanent Marker"', "Impact", "sans-serif"] },
    },
  },
  plugins: [],
};
