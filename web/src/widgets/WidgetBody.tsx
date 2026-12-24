import { useState } from 'react'
import { sync } from '../sync'
import type { Widget } from '../dashboards'
import { EMPTY } from './catalog'
import type { WidgetType } from './catalog'
import { Actors, Count, CveTracker, Emerging, IocSummary, Kev, MostDiscussed, Severity, SourceHealth, Social, Techniques, TopList, Timeline, Watchlist } from './bodies'
import FilterEditor from './FilterEditor'
import type { Filters } from './data'

const BODIES: Partial<Record<WidgetType, (p: { filters: Filters }) => React.JSX.Element>> = {
  emerging: Emerging, 'top-list': TopList, count: Count, timeline: Timeline, severity: Severity, kev: Kev, watchlist: Watchlist,
  'cve-tracker': CveTracker, actors: Actors, techniques: Techniques, 'ioc-summary': IocSummary, 'source-health': SourceHealth, social: Social, 'most-discussed': MostDiscussed,
}

/** WidgetBody is what a widget shows under its title: its data, and a Filters panel that edits the widget's `filters` in the config file. */
export default function WidgetBody({ widget, tabId }: { widget: Widget; tabId: string }) {
  const [editing, setEditing] = useState(false)
  const Body = BODIES[widget.type]
  const empty = EMPTY[widget.type]
  if (empty) return <div className="widget-content" data-empty-state={widget.type}><p className="muted">{empty}</p></div>
  if (!Body) return null
  return <div className="widget-content">
    <div className="widget-tools"><button aria-expanded={editing} aria-label={`Filters for ${widget.title || widget.type}`} onClick={() => setEditing(!editing)}>Filters</button></div>
    {editing && <FilterEditor type={widget.type} filters={widget.filters} onSave={next => { sync.edit(ds => ds.map(d => d.id !== tabId ? d : { ...d, widgets: d.widgets.map(w => w.id === widget.id ? { ...w, filters: next } : w) })); setEditing(false) }} onCancel={() => setEditing(false)} />}
    <Body filters={widget.filters} />
  </div>
}
