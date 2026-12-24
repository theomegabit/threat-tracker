import Add from './Add'
import { useSummary } from './data'
import IocDetail from './IocDetail'
import IocList from './IocList'
import type { IocRoute } from './route'
import './ioc.css'

/** IocView is the second main view (design §8.6): the list with the submit forms, or one indicator. */
export default function IocView({ route }: { route: Exclude<IocRoute, { kind: 'none' }> }) {
  const summary = useSummary()
  if (summary.isError && !summary.data) return <p role="alert">The IOC Tracker could not be loaded: {summary.error.message}. <button onClick={() => void summary.refetch()}>Retry</button></p>
  if (!summary.data) return <p>Loading…</p>
  if (route.kind === 'detail') return <IocDetail key={route.id} id={route.id} summary={summary.data} />
  return <section className="ioc-view" aria-labelledby="ioc-title">
    <h2 id="ioc-title">IOC Tracker</h2>
    {!summary.data.enabled && <p role="status" className="notice">The IOC Tracker is switched off (ioc_tracker.enabled). Nothing can be added.</p>}
    <Add summary={summary.data} />
    <IocList summary={summary.data} />
  </section>
}
