import type { Dashboard, GridPos, Widget } from './dashboards'

// Three screen sizes (design §8.1): desktop, tablet, phone. They map to the
// `lg`, `md` and `sm` keys of a widget's `layout` in the config file.
export type Bp = 'lg' | 'md' | 'sm'
export const BREAKPOINTS: Record<Bp, number> = { lg: 1000, md: 640, sm: 0 }
export const COLS: Record<Bp, number> = { lg: 12, md: 8, sm: 4 }
export const BPS: Bp[] = ['lg', 'md', 'sm']

export function bpFor(width: number): Bp {
  return width >= BREAKPOINTS.lg ? 'lg' : width >= BREAKPOINTS.md ? 'md' : 'sm'
}

/** derive scales a desktop position to a narrower grid. */
export function derive(lg: GridPos, bp: Bp): GridPos {
  if (bp === 'lg') return lg
  const k = COLS[bp] / COLS.lg
  const x = Math.min(Math.round(lg.x * k), COLS[bp] - 1)
  return { x, y: lg.y, w: Math.min(Math.max(1, Math.round(lg.w * k)), COLS[bp] - x), h: lg.h }
}

/** posFor is where the widget sits at a screen size: its own position there, else derived from the desktop one. */
export function posFor(w: Widget, bp: Bp): GridPos {
  return w.layout[bp] ?? derive(w.layout.lg ?? { x: 0, y: 0, w: COLS.lg / 2, h: 4 }, bp)
}

export function bottom(widgets: Widget[], bp: Bp): number {
  return widgets.reduce((m, w) => { const p = posFor(w, bp); return Math.max(m, p.y + p.h) }, 0)
}

/** place gives a new widget of size w x h a position at the bottom of every screen size. */
export function place(existing: Widget[], w: number, h: number): Widget['layout'] {
  const lg = { x: 0, y: bottom(existing, 'lg'), w, h }
  return { lg, md: { ...derive(lg, 'md'), y: bottom(existing, 'md') }, sm: { ...derive(lg, 'sm'), y: bottom(existing, 'sm') } }
}

/** withAllSizes writes md and sm for widgets that only have a desktop position (used by the presets). */
export function withAllSizes(widgets: Widget[]): Widget[] {
  const order = [...widgets].sort((a, b) => (a.layout.lg?.y ?? 0) - (b.layout.lg?.y ?? 0) || (a.layout.lg?.x ?? 0) - (b.layout.lg?.x ?? 0))
  let smY = 0
  const sm = new Map<string, GridPos>()
  for (const w of order) { const lg = w.layout.lg ?? { x: 0, y: 0, w: 6, h: 4 }; sm.set(w.id, { x: 0, y: smY, w: COLS.sm, h: lg.h }); smY += lg.h }
  return widgets.map(w => ({ ...w, layout: { lg: w.layout.lg, md: derive(w.layout.lg ?? { x: 0, y: 0, w: 6, h: 4 }, 'md'), sm: sm.get(w.id) } }))
}

export function slug(text: string): string {
  const s = text.toLowerCase().replace(/&/g, ' and ').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50).replace(/-+$/, '')
  return s === '' ? 'tab' : s
}

export function uniqueId(base: string, taken: Iterable<string>): string {
  const set = new Set(taken)
  if (!set.has(base)) return base
  for (let n = 2; ; n++) { const id = `${base}-${n}`; if (!set.has(id)) return id }
}

export function nextWidgetId(d: Dashboard): string {
  const used = new Set(d.widgets.map(w => w.id))
  for (let n = 1; ; n++) if (!used.has(`w${n}`)) return `w${n}`
}
