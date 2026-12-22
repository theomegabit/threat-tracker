import { useEffect, useRef } from 'react'
import ItemDetailView from './ItemDetail'
import { closeItem, expandDrawer, openItem } from './route'
import './item.css'

/** ItemDrawer is the item over the current view. Its state is the URL and the history entry, so Back closes it and Forward reopens it. */
export default function ItemDrawer({ id }: { id: number }) {
  const ref = useRef<HTMLElement>(null)
  useEffect(() => {
    ref.current?.focus()
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') closeItem() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [id])
  return <>
    <div className="drawer-backdrop" onClick={closeItem} aria-hidden="true" />
    <aside ref={ref} tabIndex={-1} className="drawer" role="dialog" aria-modal="true" aria-label="Item detail">
      <div className="row drawer-bar">
        <button onClick={closeItem}>Close</button>
        <button onClick={() => expandDrawer(id)}>Open full page</button>
      </div>
      <ItemDetailView id={id} onOpen={openItem} />
    </aside>
  </>
}
