import { Responsive, useContainerWidth } from 'react-grid-layout'
import type { Layout, LayoutItem } from 'react-grid-layout'
import { useMemo, useState } from 'react'
import { sync } from './sync'
import { LAYOUT_DEBOUNCE_MS } from './dashboards'
import type { Dashboard, DashboardsData, Widget } from './dashboards'
import { BREAKPOINTS, COLS, bpFor, nextWidgetId, place, posFor } from './layout'
import type { Bp } from './layout'
import { PRESET_COUNT, presetTabs } from './presets'
import { addTab, deleteTab, duplicateTab, MAX_NAME, MAX_TABS, moveTab, renameTab } from './tabs'
import { CATALOG, WIDGET_TYPES } from './widgets'
import type { WidgetType } from './widgets'
import 'react-grid-layout/css/styles.css'
import 'react-resizable/css/styles.css'

const TAB_KEY = 'tt.dashboard.tab', SKIP_KEY = 'tt.presets.skipped'
function remembered(key: string): string | null { try { return localStorage.getItem(key) } catch { return null } }
function remember(key: string, value: string) { try { localStorage.setItem(key, value) } catch { /* private window: nothing is remembered */ } }

type Mode = 'idle' | 'add-tab' | 'rename' | 'delete' | 'catalog'

export default function DashboardView({ data }: { data: DashboardsData }) {
  const tabs = data.dashboards
  const [activeId, setActiveId] = useState(() => remembered(TAB_KEY) ?? ''), [edit, setEdit] = useState(false), [mode, setMode] = useState<Mode>('idle')
  const [skipped, setSkipped] = useState(() => remembered(SKIP_KEY) === '1')
  const active = tabs.find(t => t.id === activeId) ?? tabs[0]
  function choose(id: string) { setActiveId(id); remember(TAB_KEY, id); setMode('idle') }

  if (tabs.length === 0 && !skipped) {
    return <section aria-labelledby="presets-title" className="panel">
      <h2 id="presets-title">Start with the preset tabs?</h2>
      <p>ThreatTracker can set up {PRESET_COUNT} tabs for you: Overview, Vulnerabilities, Actors &amp; campaigns, IOCs, Social chatter, Watchlist and Ops. They are saved to your configuration file, and you can rename, change or delete them afterwards.</p>
      <p className="row"><button className="primary" onClick={() => { const next = presetTabs([]); sync.edit(() => next); choose(next[0].id) }}>Add the preset tabs</button>
        <button onClick={() => { remember(SKIP_KEY, '1'); setSkipped(true) }}>Skip</button></p>
    </section>
  }

  return <section aria-label="Dashboard">
    <div className="tabbar">
      <div role="tablist" aria-label="Dashboard tabs" className="tabs">
        {tabs.map(t => <button key={t.id} role="tab" aria-selected={t.id === active?.id} className="tab" onClick={() => choose(t.id)}>{t.name}</button>)}
      </div>
      <button disabled={tabs.length >= MAX_TABS} onClick={() => setMode(mode === 'add-tab' ? 'idle' : 'add-tab')}>Add tab</button>
    </div>
    {mode === 'add-tab' && <NameForm label="New tab name" action="Create tab" initial="" onCancel={() => setMode('idle')}
      onSubmit={name => { const r = addTab(tabs, name); sync.edit(() => r.next); choose(r.id) }} />}
    {tabs.length === 0 && <div className="panel"><p>There are no tabs yet. Add one, or load the presets.</p>
      <p className="row"><button onClick={() => { const next = presetTabs([]); sync.edit(() => next); choose(next[0].id) }}>Add the preset tabs</button></p></div>}
    {active && <>
      <div className="toolbar" role="toolbar" aria-label="Tab actions">
        <button onClick={() => setMode(mode === 'rename' ? 'idle' : 'rename')}>Rename tab</button>
        <button disabled={tabs.length >= MAX_TABS} onClick={() => { const r = duplicateTab(tabs, active.id); sync.edit(() => r.next); choose(r.id) }}>Duplicate tab</button>
        <button disabled={tabs[0].id === active.id} onClick={() => sync.edit(d => moveTab(d, active.id, -1))}>Move tab left</button>
        <button disabled={tabs[tabs.length - 1].id === active.id} onClick={() => sync.edit(d => moveTab(d, active.id, 1))}>Move tab right</button>
        <button onClick={() => setMode(mode === 'delete' ? 'idle' : 'delete')}>Delete tab</button>
        <span className="spacer" />
        {edit && <button onClick={() => setMode(mode === 'catalog' ? 'idle' : 'catalog')}>Add widget</button>}
        <label className="check"><input type="checkbox" checked={edit} onChange={e => { setEdit(e.target.checked); if (!e.target.checked && mode === 'catalog') setMode('idle') }} />Edit layout</label>
      </div>
      {mode === 'rename' && <NameForm label="Tab name" action="Save name" initial={active.name} onCancel={() => setMode('idle')} onSubmit={name => sync.edit(d => renameTab(d, active.id, name))} />}
      {mode === 'delete' && <p role="alertdialog" aria-label="Delete tab" className="panel row">Delete the tab “{active.name}” and its {active.widgets.length} widgets?
        <button className="danger" onClick={() => { const rest = deleteTab(tabs, active.id); sync.edit(() => rest); setMode('idle') }}>Delete</button><button onClick={() => setMode('idle')}>Cancel</button></p>}
      {mode === 'catalog' && edit && <Catalog onPick={type => { sync.edit(d => addWidget(d, active.id, type)); setMode('idle') }} onClose={() => setMode('idle')} />}
      <Grid key={active.id} tab={active} edit={edit} />
    </>}
  </section>
}

function addWidget(ds: Dashboard[], tabId: string, type: WidgetType): Dashboard[] {
  return ds.map(d => {
    if (d.id !== tabId || d.widgets.length >= 60) return d
    const info = CATALOG[type]
    const widget: Widget = { id: nextWidgetId(d), type, title: '', filters: {}, layout: place(d.widgets, info.w, info.h) }
    return { ...d, widgets: [...d.widgets, widget] }
  })
}

function NameForm({ label, action, initial, onSubmit, onCancel }: { label: string; action: string; initial: string; onSubmit: (name: string) => void; onCancel: () => void }) {
  return <form className="panel row" onSubmit={e => { e.preventDefault(); const name = String(new FormData(e.currentTarget).get('name') || '').trim(); if (name) { onSubmit(name); onCancel() } }}>
    <label>{label} <input name="name" defaultValue={initial} required maxLength={MAX_NAME} autoFocus /></label>
    <button className="primary">{action}</button><button type="button" onClick={onCancel}>Cancel</button>
  </form>
}

function Catalog({ onPick, onClose }: { onPick: (type: WidgetType) => void; onClose: () => void }) {
  return <section className="panel" aria-label="Widget catalog">
    <p className="row"><strong>Add a widget</strong><span className="spacer" /><button onClick={onClose}>Close catalog</button></p>
    <ul className="catalog">{WIDGET_TYPES.map(type => <li key={type}>
      <button onClick={() => onPick(type)} aria-label={`Add ${CATALOG[type].label}`} data-type={type}><strong>{CATALOG[type].label}</strong><span>{CATALOG[type].shows}</span></button>
    </li>)}</ul>
  </section>
}

function toItems(widgets: Widget[], bp: Bp): Layout {
  return widgets.map(w => { const p = posFor(w, bp); return { i: w.id, x: p.x, y: p.y, w: p.w, h: p.h, minW: 1, minH: 1 } })
}

function Grid({ tab, edit }: { tab: Dashboard; edit: boolean }) {
  const { width, containerRef, mounted } = useContainerWidth()
  const bp = bpFor(width)
  const layouts = useMemo(() => ({ lg: toItems(tab.widgets, 'lg'), md: toItems(tab.widgets, 'md'), sm: toItems(tab.widgets, 'sm') }), [tab.widgets])
  // A drag or resize that ends is one gesture: the whole layout of this screen
  // size is written once, a second after the last one.
  function gestureEnd(layout: Layout) {
    const at = new Map<string, LayoutItem>(layout.map(item => [item.i, item]))
    sync.edit(ds => ds.map(d => d.id !== tab.id ? d : { ...d, widgets: d.widgets.map(w => {
      const item = at.get(w.id)
      return item ? { ...w, layout: { ...w.layout, [bp]: { x: item.x, y: item.y, w: item.w, h: item.h } } } : w
    }) }), LAYOUT_DEBOUNCE_MS)
  }
  return <div ref={containerRef} className={edit ? 'grid editing' : 'grid'} data-breakpoint={bp}>
    {tab.widgets.length === 0 && <p className="empty">This tab has no widgets yet.{edit ? ' Use Add widget.' : ' Turn on Edit layout to add some.'}</p>}
    {mounted && <Responsive width={width} breakpoint={bp} breakpoints={BREAKPOINTS} cols={COLS} layouts={layouts} margin={[12, 12]} containerPadding={[0, 0]}
      rowHeight={40}
      dragConfig={{ enabled: edit, bounded: false, handle: '.widget-handle', threshold: 3 }} resizeConfig={{ enabled: edit, handles: ['se'] }}
      onDragStop={gestureEnd} onResizeStop={gestureEnd}>
      {tab.widgets.map(w => <div key={w.id} className="widget" data-widget={w.id} data-type={w.type}>
        <div className={edit ? 'widget-head widget-handle' : 'widget-head'}>
          <span className="widget-title">{w.title || CATALOG[w.type].label}</span><span className="chip">{w.type}</span>
          {edit && <button className="widget-remove" aria-label={`Remove ${w.title || CATALOG[w.type].label}`} onMouseDown={e => e.stopPropagation()} onClick={() => sync.edit(ds => ds.map(d => d.id !== tab.id ? d : { ...d, widgets: d.widgets.filter(x => x.id !== w.id) }))}>Remove</button>}
        </div>
        <p className="widget-body">Placeholder for the {CATALOG[w.type].label} widget. Its content arrives in a later release.</p>
      </div>)}
    </Responsive>}
  </div>
}
