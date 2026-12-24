import { useState } from 'react'
import { useSummary } from '../ioc/data'
import TrackButton from '../ioc/TrackButton'
import type { Summary } from '../ioc/types'
import { broken } from './broken'
import { copyText } from './copy'
import type { IocGroup, ItemIOC } from './types'

/** collapsedLine is "IOCs: 52 IPs · 14 domains · …" in the server's fixed order, zero counts left out. */
export function collapsedLine(groups: IocGroup[]): string {
  let shown = broken('ioc-zero-counts') ? groups : groups.filter(g => g.count > 0)
  if (broken('ioc-order')) shown = [...shown].reverse()
  if (shown.length === 0) return 'IOCs: none'
  return 'IOCs: ' + shown.map(g => `${g.count} ${g.count === 1 ? g.label_one : g.label_other}`).join(' · ')
}

async function download(id: number, ext: 'csv' | 'stix.json'): Promise<boolean> {
  const response = await fetch(`/api/items/${id}/iocs.${ext}`, { credentials: 'same-origin' })
  if (!response.ok) return false
  const url = URL.createObjectURL(await response.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = `item-${id}-iocs.${ext}`
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return true
}

/** trackOff is why an indicator cannot be tracked, or undefined when it can. */
function trackOff(type: string, summary: Summary | undefined): string | undefined {
  if (!summary) return 'the IOC Tracker is unavailable'
  if (!summary.enabled) return 'the IOC Tracker is switched off'
  return summary.types.includes(type) ? undefined : 'the IOC Tracker does not track this type'
}

function Ioc({ ioc, say, off }: { ioc: ItemIOC; say: (m: string) => void; off?: string }) {
  const copy = async (what: string, text: string) => say((await copyText(text)) ? `Copied ${what} value` : 'Copy failed')
  return <li className="ioc" data-ioc={ioc.id} data-type={ioc.type}>
    {/* An indicator is text, never a link (design §4.5). */}
    {broken('ioc-link') ? <a className="ioc-value" href={`#${ioc.value_norm}`}>{ioc.display}</a> : <code className="ioc-value">{ioc.display}</code>}
    <span className="ioc-meta">{ioc.type}{ioc.confidence !== null && <> · confidence {ioc.confidence.toFixed(2)}</>}{ioc.extraction === 'llm' && <> · LLM-found</>}</span>
    <span className="ioc-meta">seen in {ioc.seen_in_other_items} other {ioc.seen_in_other_items === 1 ? 'item' : 'items'}</span>
    <span className="ioc-actions">
      <button onClick={() => void copy('defanged', ioc.display)} aria-label={`Copy defanged ${ioc.display}`}>Copy defanged</button>
      <button onClick={() => void copy('refanged', ioc.value_norm)} aria-label={`Copy refanged ${ioc.display}`}>Copy refanged</button>
      <TrackButton value={ioc.value_norm} type={ioc.type} display={ioc.display} off={off} />
    </span>
  </li>
}

/** IocSection is the collapsed IOC line (design §6.2, §8.4); it opens into grouped lists with copy, export and Track. */
export default function IocSection({ id, groups }: { id: number; groups: IocGroup[] }) {
  const [open, setOpen] = useState(false), [status, setStatus] = useState('')
  const summary = useSummary()
  const total = groups.reduce((n, g) => n + g.count, 0)
  const line = collapsedLine(groups)
  if (total === 0) return <section aria-labelledby="ioc-line" className="item-section"><p id="ioc-line" className="ioc-line-static">{line}</p></section>
  async function exportAs(ext: 'csv' | 'stix.json') { setStatus((await download(id, ext)) ? `Exported ${ext === 'csv' ? 'CSV' : 'STIX'}` : 'Export failed') }
  return <section aria-labelledby="ioc-line" className="item-section">
    <button id="ioc-line" className="ioc-line" aria-expanded={open} aria-controls="ioc-panel" onClick={() => setOpen(!open)}>{line}</button>
    {open && <div id="ioc-panel" className="ioc-panel">
      <div className="row">
        <button onClick={() => void exportAs('csv')}>Export CSV</button>
        <button onClick={() => void exportAs('stix.json')}>Export STIX 2.1</button>
        <span role="status" aria-live="polite" className="ioc-status">{status}</span>
      </div>
      {groups.filter(g => g.count > 0).map(g => <section key={g.key} className="ioc-group" data-group={g.key} aria-label={g.label_other}>
        <h4>{g.count} {g.count === 1 ? g.label_one : g.label_other}</h4>
        <ul className="ioc-list">{g.iocs.map(x => <Ioc key={x.id} ioc={x} say={setStatus} off={trackOff(x.type, summary.data)} />)}</ul>
        {g.capped && <p className="empty">Showing the first {g.iocs.length} of {g.count}. The exports hold them all.</p>}
      </section>)}
    </div>}
  </section>
}
