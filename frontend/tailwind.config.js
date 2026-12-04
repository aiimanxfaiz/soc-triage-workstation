import animatePlugin from "tailwindcss-animate";

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "sans-serif"],
        mono: [
          "IBM Plex Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "monospace",
        ],
      },
      colors: {
        obsidian: "#050505",
        surface: "#0d0d10",
        elevated: "#16161a",
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      keyframes: {
        "view-enter": {
          "0%": { opacity: "0", transform: "translateY(8px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        "panel-reveal": {
          "0%": { opacity: "0", transform: "translateY(-4px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        "row-enter": {
          "0%": {
            opacity: "0",
            transform: "translateX(-6px)",
            backgroundColor: "rgba(249, 115, 22, 0.14)",
          },
          "100%": {
            opacity: "1",
            transform: "translateX(0)",
            backgroundColor: "transparent",
          },
        },
        "row-flash": {
          "0%": { backgroundColor: "rgba(249, 115, 22, 0.18)" },
          "100%": { backgroundColor: "transparent" },
        },
        "radar-in": {
          "0%": { opacity: "0", transform: "scale(0.88)" },
          "100%": { opacity: "1", transform: "scale(1)" },
        },
      },
      animation: {
        "view-enter": "view-enter 240ms cubic-bezier(0.16, 1, 0.3, 1)",
        "panel-reveal": "panel-reveal 200ms cubic-bezier(0.16, 1, 0.3, 1)",
        "row-enter": "row-enter 320ms cubic-bezier(0.16, 1, 0.3, 1)",
        "row-flash": "row-flash 1200ms ease-out",
        "radar-in": "radar-in 420ms cubic-bezier(0.16, 1, 0.3, 1)",
      },
    },
  },
  plugins: [animatePlugin],
};
