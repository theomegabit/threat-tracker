import { createElement, Fragment } from 'react'
import type { ReactNode } from 'react'

// The tags the server's summary policy keeps (design §4.5). The server has
// already sanitized the text; this renders it as React elements of this list
// only, never as raw HTML, so a mistake there cannot become script here.
const KEEP = new Set(['P', 'UL', 'OL', 'LI', 'STRONG', 'EM', 'B', 'I', 'CODE', 'PRE', 'BLOCKQUOTE'])
const DROP = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'IFRAME', 'OBJECT', 'EMBED', 'NOSCRIPT'])
const MAX = 200_000

function render(node: Node, key: number): ReactNode {
  if (node.nodeType === Node.TEXT_NODE) return node.textContent
  if (node.nodeType !== Node.ELEMENT_NODE) return null
  const el = node as Element
  if (DROP.has(el.tagName)) return null
  if (el.tagName === 'BR') return <br key={key} />
  const children = Array.from(el.childNodes).map((c, i) => render(c, i))
  // Links, and every tag that is not listed, keep only their text.
  if (KEEP.has(el.tagName)) return createElement(el.tagName.toLowerCase(), { key }, children)
  return <Fragment key={key}>{children}</Fragment>
}

/** SafeHtml shows the item's sanitized summary. */
export default function SafeHtml({ html }: { html: string }) {
  const doc = new DOMParser().parseFromString(html.slice(0, MAX), 'text/html') // an inert document: nothing runs or loads
  return <div className="summary">{Array.from(doc.body.childNodes).map((c, i) => render(c, i))}</div>
}
