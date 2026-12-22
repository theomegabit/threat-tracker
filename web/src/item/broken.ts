/**
 * broken reports whether a deliberately broken variant of one behaviour is on.
 * It is only ever true in the image the end-to-end suite builds with
 * VITE_TT_BREAK=1; the browser then names the fault in localStorage ("tt-break",
 * comma-separated). In every real build the constant below is false, so the
 * bundler drops the fault code.
 */
const ENABLED = import.meta.env.VITE_TT_BREAK === '1'
export function broken(name: string): boolean {
  if (!ENABLED) return false
  try { return (localStorage.getItem('tt-break') ?? '').split(',').includes(name) } catch { return false }
}
