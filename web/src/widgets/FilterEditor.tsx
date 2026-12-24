import { RANKINGS, SEVERITIES, WINDOWS } from './data'
import type { Filters } from './data'
import type { WidgetType } from './catalog'

const list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])
const split = (s: string) => s.split(/[,\n]/).map(x => x.trim()).filter(Boolean)
const GROUPED: WidgetType[] = ['emerging'], RANKED: WidgetType[] = ['top-list'], LISTED: WidgetType[] = ['emerging', 'top-list', 'kev', 'watchlist', 'techniques', 'actors', 'ioc-summary', 'social', 'most-discussed']
const ITEM_FILTERED = (t: WidgetType) => t !== 'cve-tracker' && t !== 'source-health' && t !== 'social'

/**
 * FilterEditor edits the shared filters of one widget (design §8.2): time
 * window, sources, severity, keywords, KEV only, and the grouping mode of the
 * widget. There is no tags filter: no item carries tags yet.
 */
export default function FilterEditor({ type, filters, onSave, onCancel }: { type: WidgetType; filters: Filters; onSave: (next: Filters) => void; onCancel: () => void }) {
  return <form className="filters panel" aria-label="Widget filters" onSubmit={e => {
    e.preventDefault()
    const f = new FormData(e.currentTarget)
    const next: Filters = { ...filters }
    const put = (key: string, value: unknown) => { if (value === '' || value === undefined || (Array.isArray(value) && value.length === 0) || value === false) delete next[key]; else next[key] = value }
    put('window', String(f.get('window') ?? ''))
    if (ITEM_FILTERED(type) || type === 'source-health') put('sources', split(String(f.get('sources') ?? '')))
    if (ITEM_FILTERED(type)) {
      put('severity', SEVERITIES.filter(s => f.get(`sev-${s}`) === 'on'))
      put('keywords', split(String(f.get('keywords') ?? '')))
      put('kev_only', f.get('kev_only') === 'on')
    }
    if (GROUPED.includes(type)) put('grouping', String(f.get('grouping') ?? ''))
    if (RANKED.includes(type)) put('rank_by', String(f.get('rank_by') ?? ''))
    if (LISTED.includes(type)) { const n = Number(f.get('limit')); put('limit', Number.isInteger(n) && n >= 1 && n <= 50 ? n : '') }
    if (type === 'timeline') { put('bucket', String(f.get('bucket') ?? '')); put('stack_by', String(f.get('stack_by') ?? '')) }
    if (type === 'cve-tracker') put('cves', split(String(f.get('cves') ?? '')).map(c => c.toUpperCase()).slice(0, 32))
    onSave(next)
  }}>
    {type !== 'cve-tracker' && type !== 'source-health' && <label>Time window <select name="window" defaultValue={String(filters.window ?? '')}><option value="">Default</option>{WINDOWS.map(w => <option key={w} value={w}>{w}</option>)}</select></label>}
    {(ITEM_FILTERED(type) || type === 'source-health') && <label>Sources (ids, comma separated) <input name="sources" defaultValue={list(filters.sources).join(', ')} /></label>}
    {ITEM_FILTERED(type) && <>
      <fieldset><legend>Severity</legend>{SEVERITIES.map(s => <label key={s} className="check"><input type="checkbox" name={`sev-${s}`} defaultChecked={list(filters.severity).includes(s)} />{s}</label>)}</fieldset>
      <label>Keywords (comma separated) <input name="keywords" defaultValue={list(filters.keywords).join(', ')} /></label>
      <label className="check"><input type="checkbox" name="kev_only" defaultChecked={filters.kev_only === true} />KEV only</label>
    </>}
    {GROUPED.includes(type) && <label>Grouping <select name="grouping" defaultValue={String(filters.grouping ?? '')}><option value="">Configured default</option><option value="cve+title">CVE and title</option><option value="actor">Actor</option><option value="none">None</option></select></label>}
    {RANKED.includes(type) && <label>Rank by <select name="rank_by" defaultValue={String(filters.rank_by ?? 'newest')}>{RANKINGS.map(([v, label, ok]) => <option key={v} value={v} disabled={!ok}>{label}</option>)}</select></label>}
    {LISTED.includes(type) && <label>How many <input name="limit" type="number" min={1} max={50} defaultValue={typeof filters.limit === 'number' ? filters.limit : ''} /></label>}
    {type === 'timeline' && <>
      <label>Bars per <select name="bucket" defaultValue={String(filters.bucket ?? '')}><option value="">Automatic</option><option value="hour">Hour</option><option value="day">Day</option></select></label>
      <label>Stack by <select name="stack_by" defaultValue={String(filters.stack_by ?? 'severity')}><option value="severity">Severity</option><option value="source">Source</option></select></label>
    </>}
    {type === 'cve-tracker' && <label>Pinned CVEs (comma separated) <textarea name="cves" rows={3} defaultValue={list(filters.cves).join(', ')} /></label>}
    <p className="meta">Tags are not offered: no item carries tags yet.</p>
    <p className="row"><button className="primary">Save filters</button><button type="button" onClick={onCancel}>Cancel</button></p>
  </form>
}
