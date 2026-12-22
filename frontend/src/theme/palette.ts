/**
 * Sodium colours for the drawings made on a canvas, where CSS names do not reach.
 * These drawings keep a night background in both themes. SVG drawings use the CSS names instead.
 */
export const PAL = {
  night: "#0c0d0f",
  dusk: "#17181b",
  ground: "#1e1e1f",
  line: "#3a3934",
  stone: "#6f6a5f",
  soft: "#a09b90",
  body: "#c9c3b6",
  ink: "#ece7de",
  accent: "#f5a623",
  copper: "#b87a4a",
  alert: "#e0673b",
} as const;

/** The same colour, see-through. */
export function veil(color: string, alpha: number): string {
  const n = Number.parseInt(color.slice(1), 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

/** Value of a theme colour now, for libraries that need a real colour (ECharts). */
export function cssColor(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(`--s-${name}`).trim() || PAL.soft;
}
