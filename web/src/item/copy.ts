/**
 * copyText puts text on the clipboard. The served Permissions-Policy denies the
 * asynchronous clipboard API (design §4.4), so the first attempt is expected to
 * be refused on the real server and the selection-based copy does the work.
 */
export async function copyText(text: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(text); return true } catch { /* refused: fall back */ }
  const box = document.createElement('textarea')
  box.value = text
  box.readOnly = true
  box.className = 'tt-copy-buffer'
  document.body.appendChild(box)
  box.select()
  let ok: boolean
  try { ok = document.execCommand('copy') } catch { ok = false }
  box.remove()
  return ok
}
