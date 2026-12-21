import type { Dashboard } from './dashboards'
import { slug, uniqueId } from './layout'

export const MAX_TABS = 24
export const MAX_NAME = 60

export function addTab(ds: Dashboard[], name: string): { next: Dashboard[]; id: string } {
  const id = uniqueId(slug(name), ds.map(d => d.id))
  return { id, next: [...ds, { id, name: name.trim().slice(0, MAX_NAME), widgets: [] }] }
}

export function renameTab(ds: Dashboard[], id: string, name: string): Dashboard[] {
  return ds.map(d => (d.id === id ? { ...d, name: name.trim().slice(0, MAX_NAME) } : d))
}

export function moveTab(ds: Dashboard[], id: string, by: -1 | 1): Dashboard[] {
  const i = ds.findIndex(d => d.id === id), j = i + by
  if (i < 0 || j < 0 || j >= ds.length) return ds
  const next = [...ds]
  ;[next[i], next[j]] = [next[j], next[i]]
  return next
}

export function duplicateTab(ds: Dashboard[], id: string): { next: Dashboard[]; id: string } {
  const i = ds.findIndex(d => d.id === id)
  if (i < 0) return { next: ds, id }
  const src = ds[i]
  const name = `${src.name} copy`.slice(0, MAX_NAME)
  const newId = uniqueId(slug(name), ds.map(d => d.id))
  const copy: Dashboard = { id: newId, name, widgets: src.widgets.map(w => ({ ...w, filters: structuredClone(w.filters), layout: structuredClone(w.layout) })) }
  return { id: newId, next: [...ds.slice(0, i + 1), copy, ...ds.slice(i + 1)] }
}

export function deleteTab(ds: Dashboard[], id: string): Dashboard[] { return ds.filter(d => d.id !== id) }
