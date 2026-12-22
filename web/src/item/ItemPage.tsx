import ItemDetailView from './ItemDetail'
import { goHome, openItemPage } from './route'
import './item.css'

/** ItemPage is the full page of one item, at its own URL /items/{id}. */
export default function ItemPage({ id }: { id: number }) {
  return <section className="item-page" aria-label="Item page">
    <p><button onClick={goHome}>Back to the dashboard</button></p>
    <ItemDetailView id={id} onOpen={openItemPage} />
  </section>
}
