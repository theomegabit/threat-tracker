import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api'
import { broken } from './broken'
import IocSection from './IocSection'
import SafeHtml from './SafeHtml'
import type { ItemCVE, ItemDetail as Detail, LLMMade, Marks } from './types'
import './item.css'

const when = (t: string | null) => (t ? <time dateTime={t}>{new Date(t).toLocaleString()}</time> : <span>unknown</span>)
const num = (n: number | null, d = 1) => (n === null ? '–' : n.toFixed(d))
const PLATFORMS: Record<string, string> = { x: 'X', bluesky: 'Bluesky', mastodon: 'Mastodon', reddit: 'Reddit', hackernews: 'Hacker News', web: 'Web' }
/** A feed's link is untrusted: only http(s) is ever made a link. */
const webUrl = (u: string | null) => (u !== null && /^https?:\/\//i.test(u) ? u : null)

/** Marker goes on everything a language model wrote (design §11). */
function Marker({ by, what }: { by: LLMMade; what: string }) {
  return <p><span className="chip llm">LLM-made</span> <span className="ioc-meta">{what}
    {by.model && <> · {by.provider} {by.model}</>}{by.at && <> · <time dateTime={by.at}>{new Date(by.at).toLocaleString()}</time></>}</span></p>
}

function Vulnerability({ c }: { c: ItemCVE }) {
  return <li className="cve" data-cve={c.id}>
    <strong>{c.id}</strong>
    {c.kev && <span className="chip kev">KEV{c.kev_added_at ? ` since ${new Date(c.kev_added_at).toLocaleDateString()}` : ''}</span>}
    {c.severity && <span className="chip">{c.severity}</span>}
    <span className="ioc-meta">CVSS v3 {num(c.cvss_v3)} · v4 {num(c.cvss_v4)} · EPSS {c.epss === null ? '–' : `${(c.epss * 100).toFixed(1)}%`}{c.epss_percentile !== null && ` (percentile ${(c.epss_percentile * 100).toFixed(0)})`}</span>
    {c.cwe.length > 0 && <span className="ioc-meta">CWE {c.cwe.join(', ')}</span>}
    {c.vendors.length > 0 && <span className="ioc-meta">Vendors: {c.vendors.join(', ')}</span>}
    {c.products.length > 0 && <span className="ioc-meta">Products: {c.products.join(', ')}</span>}
  </li>
}

/** ItemDetailView is the item of design §8.4, in the drawer and on the full page. onOpen opens another item (the "also reported by" list). */
export default function ItemDetailView({ id, onOpen }: { id: number; onOpen: (id: number) => void }) {
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['item', id], queryFn: () => api<Detail>(`items/${id}`) })
  const save = useMutation({
    mutationFn: (m: Partial<Marks>) => api<Marks>(`items/${id}/marks`, 'PUT', m),
    onSuccess: marks => {
      client.setQueryData<Detail>(['item', id], d => (d ? { ...d, marks } : d))
      void client.invalidateQueries({ queryKey: ['items-list'] })
    },
  })
  if (query.isError) return <p role="alert">This item could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p>
  const item = query.data
  if (!item) return <p>Loading…</p>
  const href = webUrl(item.canonical_url)
  const showLLM = item.summary_llm?.llm === true || broken('llm-marker-always')
  return <article className="item" aria-label="Item detail" data-item={item.id}>
    <header>
      <h2 className="item-title">
        {href ? <a href={href} target="_blank" rel={broken('title-rel') ? 'noreferrer' : 'noopener noreferrer'}>{item.title}</a> : item.title}
        {href && item.domain && <span className="domain"> ({item.domain})</span>}
      </h2>
      <p className="ioc-meta">{item.source.name} · trust {item.source.trust}/5 · published {when(item.published_at)} · fetched {when(item.fetched_at)}</p>
    </header>
    <div className="row item-actions" role="group" aria-label="Item actions">
      <button disabled title="Coming with the watchlist settings">Add to watchlist</button>
      <button aria-pressed={item.marks.read} disabled={save.isPending} onClick={() => save.mutate({ read: !item.marks.read })}>{item.marks.read ? 'Mark as unread' : 'Mark as read'}</button>
      <button aria-pressed={item.marks.hidden} disabled={save.isPending} onClick={() => save.mutate({ hidden: !item.marks.hidden })}>{item.marks.hidden ? 'Unhide' : 'Hide'}</button>
      {save.isError && <span role="alert">The change was not saved.</span>}
      {item.marks.hidden && <span className="ioc-meta">Hidden: this item no longer appears in lists.</span>}
    </div>
    <p className="ioc-meta">Add to watchlist is coming with the watchlist settings.</p>
    {item.watchlist.matched && <p className="watch" data-watch>On your watchlist: {item.watchlist.reasons.join(', ')}</p>}

    <section className="item-section" aria-labelledby="sec-summary">
      <h3 id="sec-summary">Summary</h3>
      {item.summary ? <SafeHtml html={item.summary} /> : <p className="empty">No summary.</p>}
      {showLLM && <div className="llm-summary" data-llm>
        <Marker by={item.summary_llm ?? {}} what="written by a language model; check it against the source" />
        <p>{item.summary_llm?.text}</p>
      </div>}
    </section>

    {item.cves.length > 0 && <section className="item-section" aria-labelledby="sec-vuln">
      <h3 id="sec-vuln">Vulnerabilities</h3>
      <ul className="plain">{item.cves.map(c => <Vulnerability key={c.id} c={c} />)}</ul>
    </section>}

    {(item.actors.length > 0 || item.techniques.length > 0) && <section className="item-section" aria-labelledby="sec-threat">
      <h3 id="sec-threat">Threat context</h3>
      {item.actors.length > 0 && <p>Actors and campaigns: {item.actors.map(a => <span key={a.name} className="chip">{a.name} ({a.kind})</span>)}</p>}
      {item.techniques.length > 0 && <p>ATT&amp;CK techniques: {item.techniques.map(t => <span key={t} className="chip">{t}</span>)}</p>}
    </section>}

    <IocSection id={item.id} groups={item.iocs.groups} />

    {item.tags_llm && <section className="item-section" aria-labelledby="sec-tags" data-llm-tags>
      <h3 id="sec-tags">Suggested tags</h3>
      <Marker by={item.tags_llm} what="suggested by a language model" />
      <p>{item.tags_llm.tags.length === 0 ? <span className="empty">None.</span> : item.tags_llm.tags.map(t => <span key={t} className="chip">{t}</span>)}</p>
    </section>}

    {item.review_llm && item.review_llm.suggestions.length > 0 && <section className="item-section" aria-labelledby="sec-review" data-llm-review>
      <h3 id="sec-review">Extraction review</h3>
      <Marker by={item.review_llm} what="suggestions only; nothing was changed" />
      <ul className="plain">{item.review_llm.suggestions.map(s => <li key={`${s.kind}-${s.type}-${s.value}`} data-verdict={s.verdict}>
        <strong>{s.verdict === 'keep' ? 'Keep' : 'Drop'}</strong> {s.type} <code>{s.value}</code> <span className="ioc-meta">{s.reason}</span>
      </li>)}</ul>
    </section>}

    <section className="item-section" aria-labelledby="sec-also">
      <h3 id="sec-also">Also reported by</h3>
      {item.also_reported.items.length === 0 ? <p className="empty">No other items in this group{item.also_reported.mode === 'none' ? ' (grouping is off)' : ''}.</p>
        : <ul className="plain">{item.also_reported.items.map(r => <li key={r.id}>
          <button className="linklike" onClick={() => onOpen(r.id)}>{r.title}</button> <span className="ioc-meta">{r.source} · {when(r.fetched_at)}</span>
        </li>)}</ul>}
      {item.also_reported.more && <p className="empty">More items are in this group.</p>}
    </section>

    <section className="item-section" aria-labelledby="sec-talk">
      <h3 id="sec-talk">Where people are talking</h3>
      {item.discussions.length === 0 ? <p className="empty">No discussion integrations enabled.</p>
        : item.discussions.map(d => <div key={d.platform} className="talk" data-platform={d.platform} data-count={d.count}>
          <h4>{PLATFORMS[d.platform] ?? d.platform} <span className="ioc-meta">{d.count} {d.platform === 'web' ? (d.count === 1 ? 'result' : 'results') : (d.count === 1 ? 'post' : 'posts')} · last checked {d.last_checked ? when(d.last_checked) : 'never'}{d.enabled ? '' : ' · switched off'}</span></h4>
          {d.posts.length === 0 ? <p className="empty">Nothing found yet.</p> : <ul className="plain">{d.posts.map(p => {
            const link = webUrl(p.url)
            const text = p.title || p.url
            return <li key={p.url}>
              {link ? <a href={link} target="_blank" rel="noopener noreferrer">{text}</a> : <span>{text}</span>}
              <span className="ioc-meta">{p.host ? ` ${p.host} ·` : ''}{p.author ? ` ${p.author} ·` : ''} {p.score !== null ? `score ${p.score} · ` : ''}{p.posted_at ? when(p.posted_at) : 'time unknown'}</span>
              {p.snippet && <p className="talk-snippet">{p.snippet}</p>}
            </li>
          })}</ul>}
          {d.count > d.posts.length && <p className="empty">Showing the top {d.posts.length} of {d.count}.</p>}
        </div>)}
    </section>
  </article>
}
