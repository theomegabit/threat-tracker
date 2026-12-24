import { broken } from '../item/broken'

/** An indicator is text, never a link (design §4.5, §6.2). */
export default function Value({ text }: { text: string }) {
  if (broken('ioc-view-link')) return <a className="ioc-value" href={`#${text}`}>{text}</a>
  return <code className="ioc-value">{text}</code>
}
