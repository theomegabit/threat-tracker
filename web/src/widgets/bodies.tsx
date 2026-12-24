import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import { inApp, iocHref, openIoc } from '../ioc/route'
import type { Hit } from '../ioc/types'
import Value from '../ioc/Value'
import { fmtTime, num, query, useWidget } from './data'
import type { Filters, Group, Item, ItemList, SocialPost } from './data'

// Widget bodies (design §8.2). Charts are SVG with attributes only (the CSP
// allows no inline style) and every item links to /items/{id}. Nothing here
// builds a link from feed text other than that one path.

function Status({ q }: { q: { isPending: boolean; isError: boolean; error: Error | null } }) {
  if (q.isPending) return <p className="muted" role="status">Loading…</p>
  if (q.isError) return <p role="alert" className="error">Could not load: {q.error?.message}</p>
  return null
}
const itemHref = (id: number) => `/items/${id}`

function ItemRows({ items, extra }: { items: Item[]; extra?: (i: Item) => string }) {
  return <ul className="rows">{items.map(i => <li key={i.id} data-item={i.id}>
    <a href={itemHref(i.id)}>{i.title}</a>
    <span className="meta">{i.source} · {fmtTime(i.fetched_at)}{i.cvss !== null ? ` · CVSS ${num(i.cvss)}` : ''}{i.kev ? ' · KEV' : ''}{extra ? ` · ${extra(i)}` : ''}</span>
  </li>)}</ul>
}

export function Emerging({ filters }: { filters: Filters }) {
  const q = useWidget<{ mode: string; groups: Group[]; truncated: boolean }>('emerging', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.groups.length === 0) return <p className="muted">No threats in this window.</p>
  return <><ul className="rows" data-mode={q.data.mode}>{q.data.groups.map(g => <li key={g.key} data-group={g.key} data-count={g.count}>
    <a href={itemHref(g.items[0].id)}>{g.items[0].title}</a>
    <span className="meta">{g.count > 1 ? `${g.count} items · ` : ''}{g.source_count} {g.source_count === 1 ? 'source' : 'sources'} · {fmtTime(g.newest_at)}</span>
    {(g.cves.length > 0 || g.actors.length > 0) && <span className="tags">{g.cves.map(c => <span key={c} className="chip">{c}</span>)}{g.actors.map(a => <span key={a} className="chip">{a}</span>)}</span>}
    {g.items.length > 1 && <details><summary>{g.items.length} items</summary><ul className="rows">{g.items.map(i => <li key={i.id}><a href={itemHref(i.id)}>{i.title}</a><span className="meta">{i.source} · {fmtTime(i.fetched_at)}</span></li>)}</ul></details>}
  </li>)}</ul>{q.data.truncated && <p className="meta">Grouped from the newest items of the window only.</p>}</>
}

export function TopList({ filters }: { filters: Filters }) {
  const rank = typeof filters.rank_by === 'string' ? filters.rank_by : 'newest'
  const q = useWidget<{ rank_by: string; items: Item[] }>('top-list', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.items.length === 0) return <p className="muted">Nothing to rank in this window.</p>
  const extra = (i: Item) => rank === 'epss' ? `EPSS ${num(i.epss, 3)}` : rank === 'source_count' ? `${i.source_count} sources` : rank === 'ioc_count' ? `${i.ioc_count} IOCs` : rank === 'discussed' ? `${i.discussions} posts` : ''
  return <ol className="rows ranked" data-rank={q.data.rank_by}>{q.data.items.map(i => <li key={i.id} data-item={i.id}>
    <a href={itemHref(i.id)}>{i.title}</a>
    <span className="meta">{i.source} · {fmtTime(i.fetched_at)}{i.cvss !== null ? ` · CVSS ${num(i.cvss)}` : ''}{i.kev ? ' · KEV' : ''}{extra(i) ? ` · ${extra(i)}` : ''}</span>
  </li>)}</ol>
}

export function Count({ filters }: { filters: Filters }) {
  const [open, setOpen] = useState(false)
  const q = useWidget<{ count: number; previous: number }>('count', query(filters))
  const list = useWidget<ItemList>('items', query(filters), open)
  if (q.isPending || q.isError) return <Status q={q} />
  const delta = q.data.count - q.data.previous
  const window = typeof filters.window === 'string' ? filters.window : '24h'
  return <div className="count">
    <p className="big" data-count={q.data.count}>{q.data.count}</p>
    <p className="meta" data-previous={q.data.previous}>{delta === 0 ? 'no change' : `${delta > 0 ? '+' : '−'}${Math.abs(delta)}`} vs the previous {window} ({q.data.previous})</p>
    <button aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide items' : 'Show items'}</button>
    {open && (list.isPending || list.isError ? <Status q={list} /> : list.data.items.length === 0 ? <p className="muted">No items.</p> : <>
      <ItemRows items={list.data.items} />
      {list.data.total > list.data.items.length && <p className="meta">Showing the newest {list.data.items.length} of {list.data.total}.</p>}
    </>)}
  </div>
}

interface Bucket { start: string; total: number; counts: Record<string, number> }
const BAR_W = 14, GAP = 4, H = 120

export function Timeline({ filters }: { filters: Filters }) {
  const [pick, setPick] = useState<{ start: string; series?: string } | null>(null)
  const q = useWidget<{ bucket: 'hour' | 'day'; stack_by: string; keys: string[]; buckets: Bucket[] }>('timeline', query(filters))
  const bucketMs = q.data?.bucket === 'hour' ? 3_600_000 : 86_400_000
  const extra = pick ? { from: pick.start, to: new Date(new Date(pick.start).getTime() + bucketMs).toISOString(), ...(pick.series ? { series: pick.series } : {}), stack_by: q.data?.stack_by ?? 'severity' } : {}
  const list = useWidget<ItemList>('items', query(filters, extra), pick !== null && q.data !== undefined)
  if (q.isPending || q.isError) return <Status q={q} />
  const { keys, buckets } = q.data
  const max = Math.max(1, ...buckets.map(b => b.total))
  const width = buckets.length * (BAR_W + GAP)
  return <div className="timeline" data-bucket={q.data.bucket} data-stack={q.data.stack_by}>
    <svg role="group" aria-label={`Items per ${q.data.bucket}, stacked by ${q.data.stack_by}`} viewBox={`0 0 ${Math.max(width, 1)} ${H + 4}`} preserveAspectRatio="none" className="chart">
      {buckets.map((b, i) => {
        let y = H
        return <g key={b.start} className={pick?.start === b.start ? 'bar picked' : 'bar'} data-start={b.start} data-total={b.total} role="button" tabIndex={0}
          aria-label={`${fmtTime(b.start)}: ${b.total} items`}
          onClick={e => { const s = (e.target as SVGElement).dataset.series; setPick(pick?.start === b.start && pick.series === s ? null : { start: b.start, series: s }) }}
          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setPick(pick?.start === b.start ? null : { start: b.start }) } }}>
          <rect className="hit" x={i * (BAR_W + GAP)} y={0} width={BAR_W + GAP} height={H} />
          {keys.map((k, ki) => {
            const n = b.counts[k] ?? 0
            if (n === 0) return null
            const h = (n / max) * H
            y -= h
            return <rect key={k} className={`seg ${q.data.stack_by === 'severity' ? `sev-${k}` : `series-${ki % 9}`}`} data-series={k} data-count={n} x={i * (BAR_W + GAP)} y={y} width={BAR_W} height={h}><title>{k}: {n}</title></rect>
          })}
        </g>
      })}
    </svg>
    <p className="legend">{keys.map((k, ki) => <span key={k}><i className={q.data.stack_by === 'severity' ? `swatch sev-${k}` : `swatch series-${ki % 9}`} />{k}</span>)}</p>
    {pick && <div className="picked-list" data-picked={pick.start}>
      <p className="row"><strong>{fmtTime(pick.start)}{pick.series ? `, ${pick.series}` : ''}</strong><button onClick={() => setPick(null)}>Clear</button></p>
      {list.isPending || list.isError ? <Status q={list} /> : list.data.items.length === 0 ? <p className="muted">No items.</p> : <ItemRows items={list.data.items} />}
      {list.data && list.data.total > list.data.items.length && <p className="meta">Showing the newest {list.data.items.length} of {list.data.total}.</p>}
    </div>}
  </div>
}

const BAND_LABEL: Record<string, string> = { critical: 'Critical (9.0–10)', high: 'High (7.0–8.9)', medium: 'Medium (4.0–6.9)', low: 'Low (0.1–3.9)', none: 'No CVSS' }
export function Severity({ filters }: { filters: Filters }) {
  const q = useWidget<{ bands: { band: string; count: number }[] }>('severity', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  const max = Math.max(1, ...q.data.bands.map(b => b.count))
  return <ul className="bars">{q.data.bands.map(b => <li key={b.band} data-band={b.band} data-count={b.count}>
    <span className="label">{BAND_LABEL[b.band] ?? b.band}</span>
    <svg viewBox="0 0 100 8" preserveAspectRatio="none" className="bar-svg" aria-hidden="true"><rect className={`sev-${b.band}`} x="0" y="0" width={(b.count / max) * 100} height="8" /></svg>
    <span className="n">{b.count}</span>
  </li>)}</ul>
}

export function Kev({ filters }: { filters: Filters }) {
  const q = useWidget<{ added_today: number; added_window: number; cves: { cve_id: string; kev_added_at: string; cvss: number | null; epss: number | null; mentions: number }[] }>('kev', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  return <div>
    <p className="row"><span data-kev-today={q.data.added_today}><strong>{q.data.added_today}</strong> added today</span><span data-kev-window={q.data.added_window}><strong>{q.data.added_window}</strong> in the window</span></p>
    {q.data.cves.length === 0 ? <p className="muted">No KEV additions in this window.</p> : <table className="grid-table"><thead><tr><th>CVE</th><th>Added</th><th>CVSS</th><th>EPSS</th><th>Items</th></tr></thead>
      <tbody>{q.data.cves.map(c => <tr key={c.cve_id} data-cve={c.cve_id}><td>{c.cve_id}</td><td>{fmtTime(c.kev_added_at)}</td><td>{num(c.cvss)}</td><td>{num(c.epss, 3)}</td><td>{c.mentions}</td></tr>)}</tbody></table>}
  </div>
}

export function Watchlist({ filters }: { filters: Filters }) {
  const q = useWidget<ItemList>('watchlist', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.items.length === 0) return <p className="muted">No watchlist hits in this window.</p>
  return <div><p className="meta" data-total={q.data.total}>{q.data.total} {q.data.total === 1 ? 'hit' : 'hits'}</p>
    <ul className="rows">{q.data.items.map(i => <li key={i.id} data-item={i.id}><a href={itemHref(i.id)}>{i.title}</a>
      <span className="meta">{i.source} · {fmtTime(i.fetched_at)}</span><span className="tags">{(i.reasons ?? []).map(r => <span key={r} className="chip">{r}</span>)}</span></li>)}</ul></div>
}

export function CveTracker({ filters }: { filters: Filters }) {
  const pinned = Array.isArray(filters.cves) ? filters.cves.length : 0
  const q = useWidget<{ cves: { cve_id: string; known: boolean; cvss: number | null; epss: number | null; epss_percentile: number | null; kev: boolean; kev_added_at: string | null; mentions: number }[]; note: string }>('cve-tracker', query(filters), pinned > 0)
  if (pinned === 0) return <p className="muted">No CVEs are pinned. Open Filters and list the CVE ids to track.</p>
  if (q.isPending || q.isError) return <Status q={q} />
  return <div><table className="grid-table"><thead><tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Mentions</th></tr></thead>
    <tbody>{q.data.cves.map(c => <tr key={c.cve_id} data-cve={c.cve_id}>
      <td>{c.cve_id}</td>
      {c.known ? <><td>{num(c.cvss)}</td><td>{num(c.epss, 3)}</td><td>{c.kev ? `Yes (${fmtTime(c.kev_added_at).slice(0, 10)})` : 'No'}</td><td>{c.mentions}</td></> : <td colSpan={4}>not seen yet</td>}
    </tr>)}</tbody></table>
    <p className="meta">EPSS trend: not available yet. It needs a history of scores, which is not collected; the current score is shown.</p></div>
}

export function Actors({ filters }: { filters: Filters }) {
  const q = useWidget<{ bucket: string; buckets: string[]; actors: { name: string; total: number; counts: number[] }[] }>('actors', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.actors.length === 0) return <p className="muted">No actor mentions in this window.</p>
  return <ul className="rows">{q.data.actors.map(a => {
    const max = Math.max(1, ...a.counts), n = Math.max(1, a.counts.length - 1)
    const points = a.counts.map((c, i) => `${(i / n) * 100},${20 - (c / max) * 18}`).join(' ')
    return <li key={a.name} data-actor={a.name} data-total={a.total} className="actor">
      <span className="label">{a.name}</span>
      <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="spark" role="img" aria-label={`${a.name}: ${a.total} mentions per ${q.data.bucket}`}><polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" /></svg>
      <span className="n">{a.total}</span>
    </li>
  })}</ul>
}

export function Techniques({ filters }: { filters: Filters }) {
  const q = useWidget<{ techniques: { id: string; count: number }[] }>('techniques', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.techniques.length === 0) return <p className="muted">No techniques mentioned in this window.</p>
  const max = Math.max(1, ...q.data.techniques.map(t => t.count))
  return <ul className="bars">{q.data.techniques.map(t => <li key={t.id} data-technique={t.id} data-count={t.count}>
    <span className="label">{t.id}</span>
    <svg viewBox="0 0 100 8" preserveAspectRatio="none" className="bar-svg" aria-hidden="true"><rect className="series-0" x="0" y="0" width={(t.count / max) * 100} height="8" /></svg>
    <span className="n">{t.count}</span>
  </li>)}</ul>
}

export function IocSummary({ filters }: { filters: Filters }) {
  const q = useWidget<{ by_type: { type: string; count: number }[]; newest: { type: string; value: string; seen_at: string; mentions: number }[] }>('ioc-summary', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.by_type.length === 0) return <p className="muted">No indicators in this window.</p>
  return <div>
    <ul className="chips">{q.data.by_type.map(t => <li key={t.type} className="chip" data-ioc-type={t.type} data-count={t.count}>{t.type}: {t.count}</li>)}</ul>
    <ul className="rows" aria-label="Newest indicators (defanged)">{q.data.newest.map((n, i) => <li key={i} data-ioc={n.type}><code>{n.value}</code><span className="meta">{n.type} · {fmtTime(n.seen_at)}</span></li>)}</ul>
    <p className="meta">Values are defanged and never links.</p>
  </div>
}

export function SourceHealth({ filters }: { filters: Filters }) {
  const q = useWidget<{ sources: { id: string; name: string; enabled: boolean; health: string; consecutive_failures: number; last_success_at: string | null; next_run_at: string | null; errors_24h: number; last_error?: string; items_24h: number; items_per_day_7d: number }[] }>('source-health', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.sources.length === 0) return <p className="muted">No sources are configured.</p>
  return <table className="grid-table"><thead><tr><th>Source</th><th>Health</th><th>Last success</th><th>Errors 24 h</th><th>Next poll</th><th>Items 24 h</th><th>Per day (7 d)</th></tr></thead>
    <tbody>{q.data.sources.map(s => <tr key={s.id} data-source={s.id} data-health={s.health}>
      <td>{s.name || s.id}{s.enabled ? '' : ' (off)'}</td><td>{s.health}</td><td>{fmtTime(s.last_success_at)}</td>
      <td title={s.last_error}>{s.errors_24h}</td><td>{s.enabled ? fmtTime(s.next_run_at) : 'off'}</td><td>{s.items_24h}</td><td>{num(s.items_per_day_7d)}</td>
    </tr>)}</tbody></table>
}

/** LLMUsage is the Ops view of the LLM providers: what was used this month, and which are paused. */
export function LLMUsage() {
  const q = useWidget<{ providers: { id: string; label: string; enabled: boolean; monthly_token_budget: number; month: string; input_tokens: number; output_tokens: number; calls: number; spend_estimate: number; paused: boolean }[] }>('llm-usage', '')
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.providers.length === 0) return <p className="muted">No LLM provider is on (Settings, AI/LLM).</p>
  return <table className="grid-table"><thead><tr><th>Provider</th><th>Calls</th><th>Input tokens</th><th>Output tokens</th><th>Budget</th><th>Spend (estimate)</th><th>State</th></tr></thead>
    <tbody>{q.data.providers.map(p => <tr key={p.id} data-provider={p.id} data-paused={p.paused}>
      <td>{p.label}</td><td>{p.calls}</td><td>{p.input_tokens}</td><td>{p.output_tokens}</td>
      <td>{p.monthly_token_budget > 0 ? p.monthly_token_budget : 'none'}</td><td>${p.spend_estimate.toFixed(2)}</td>
      <td>{p.paused ? 'Budget used up: paused until next month' : p.enabled ? 'on' : 'off'}</td>
    </tr>)}</tbody></table>
}

/** webLink: a post's link is untrusted, so only an http(s) address is ever made a link. */
const webLink = (u: string) => (/^https?:\/\//i.test(u) ? u : null)

export function MostDiscussed({ filters }: { filters: Filters }) {
  const q = useWidget<{ items: Item[] }>('most-discussed', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.items.length === 0) return <p className="muted">No discussions found for items in this window. Turn on a discussion integration (Settings, Integrations) and give it time to run.</p>
  return <ol className="rows ranked" data-widget="most-discussed">{q.data.items.map(i => <li key={i.id} data-item={i.id} data-discussions={i.discussions}>
    <a href={itemHref(i.id)}>{i.title}</a>
    <span className="meta">{i.discussions} {i.discussions === 1 ? 'post' : 'posts'} on {i.platforms} {i.platforms === 1 ? 'platform' : 'platforms'} · {i.source} · {fmtTime(i.fetched_at)}</span>
  </li>)}</ol>
}

export function Social({ filters }: { filters: Filters }) {
  const q = useWidget<{ posts: SocialPost[] }>('social', query(filters))
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.posts.length === 0) return <p className="muted">No posts in this window. Add search queries to X, Bluesky or Mastodon (Settings, Integrations) and turn the integration on.</p>
  return <ul className="rows" data-widget="social">{q.data.posts.map(p => {
    const href = webLink(p.url)
    const text = p.title || p.url
    return <li key={`${p.platform} ${p.url}`} data-platform={p.platform}>
      {href ? <a href={href} target="_blank" rel="noopener noreferrer">{text}</a> : <span>{text}</span>}
      <span className="meta">{p.platform}{p.author ? ` · ${p.author}` : ''} · {fmtTime(p.posted_at)}{p.score !== null ? ` · ${p.score} likes` : ''} · query: {p.query}</span>
    </li>
  })}</ul>
}

/** IocHits is the hits of the tracked indicators, unseen first (the server's order). */
export function IocHits() {
  const q = useQuery({ queryKey: ['widget', 'ioc-hits'], queryFn: () => api<{ hits: Hit[]; unseen: number; total: number }>('ioc-tracker/hits?limit=20', 'GET', undefined, true), refetchInterval: 15_000, retry: false, refetchOnWindowFocus: false })
  if (q.isPending || q.isError) return <Status q={q} />
  if (q.data.hits.length === 0) return <p className="muted">No hits yet. Indicators you track show here when a new feed item mentions them or a lookup result changes.</p>
  return <div data-widget="ioc-hits"><p className="meta" data-unseen={q.data.unseen}>{q.data.unseen} unseen of {q.data.total}</p>
    <ul className="rows">{q.data.hits.map(h => <li key={h.id} data-hit={h.kind} data-seen={h.seen}>
      <span>{!h.seen && <span className="chip">new</span>} {h.ioc && <Value text={h.ioc.display} />}</span>
      <span className="meta">{h.kind === 'feed-mention' ? 'Seen in a feed item' : 'Lookup result changed'} · {fmtTime(h.at)}{h.lookup ? ` · ${h.lookup.provider}: ${h.lookup.verdict ?? 'no verdict'}` : ''}</span>
      {h.item && <a href={itemHref(h.item.id)}>{h.item.title}</a>}
      {h.ioc && <a href={iocHref(h.ioc.id)} aria-label={`IOC Tracker entry for ${h.ioc.display}`} onClick={e => inApp(e, () => openIoc(h.ioc!.id))}>View in the IOC Tracker</a>}
    </li>)}</ul>
  </div>
}
