import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import { openItem } from './route'
import './item.css'

interface Listed { id: number; title: string; source: string; fetched_at: string; watchlist: boolean }
interface Answer { groups: { items: Listed[] }[] }

/** ItemList is the newest items, one row each, as a place to open the item detail from. */
export default function ItemList() {
  const query = useQuery({ queryKey: ['items-list'], queryFn: () => api<Answer>('items?mode=none&since=7d&limit=50') })
  if (query.isError) return <p role="alert">The items could not be loaded: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p>
  if (!query.data) return <p>Loading…</p>
  const items = query.data.groups.flatMap(g => g.items)
  return <section aria-labelledby="items-title" className="panel">
    <h2 id="items-title">Items</h2>
    {items.length === 0 ? <p className="empty">No items in the last 7 days.</p> : <ul className="plain item-list">{items.map(i => <li key={i.id}>
      <button className="linklike" onClick={() => openItem(i.id)}>{i.title}</button>
      <span className="ioc-meta"> {i.source} · <time dateTime={i.fetched_at}>{new Date(i.fetched_at).toLocaleString()}</time>{i.watchlist && ' · watchlist'}</span>
    </li>)}</ul>}
  </section>
}
