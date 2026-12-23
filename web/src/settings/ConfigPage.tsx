import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import { SETTINGS_KEY } from './types'

interface Issue { path: string; line: number; severity: string; message: string }
interface ConfigInfo {
  path: string; hash: string; size: number; modified_at: string
  validation: { ok: boolean; issues: Issue[] }
  yaml: string | null
  last_change: { at: string; origin: string; hash: string } | null
}

/**
 * ConfigPage describes the config file (design §8.5): where the app sees it,
 * when and from where it last changed, whether it validates now, and its text.
 * The text is the file as stored; it is withheld while the file is invalid.
 */
export default function ConfigPage() {
  const query = useQuery({ queryKey: [...SETTINGS_KEY, 'config'], queryFn: () => api<ConfigInfo>('settings/config', 'GET', undefined, true) })
  const [showYaml, setShowYaml] = useState(false)
  const [downloadMessage, setDownloadMessage] = useState('')
  // The download needs a fresh re-authentication: fetched (not a plain link) so a
  // refusal shows as a message instead of a downloaded error page.
  async function download() {
    setDownloadMessage('')
    const r = await fetch('/api/settings/config/download', { credentials: 'same-origin' })
    if (!r.ok) {
      let error = 'The download was refused.'
      try { error = ((await r.json()) as { error?: string }).error ?? error } catch { /* not JSON */ }
      setDownloadMessage(error === 're-authentication required' ? 'Re-authenticate in Account settings first (it is valid for 5 minutes), then download again.' : error)
      return
    }
    const url = URL.createObjectURL(await r.blob())
    const a = document.createElement('a')
    a.href = url
    a.download = 'threattracker.yaml'
    a.click()
    URL.revokeObjectURL(url)
  }
  if (query.isError) return <section className="settings-block"><h2>Config file</h2><p role="alert">The config file could not be described: {(query.error as Error).message}. <button onClick={() => void query.refetch()}>Retry</button></p></section>
  const c = query.data
  if (!c) return <section className="settings-block"><h2>Config file</h2><p>Loading…</p></section>
  const ok = c.validation.ok
  return <section className="settings-block config-page" aria-label="Config file">
    <h2>Config file</h2>
    <p className="muted">Every setting lives in this one file. The pages here write it and hand edits show up here within seconds.</p>
    <dl className="facts">
      <dt>Path (as the app sees it)</dt><dd><code data-config-path>{c.path}</code></dd>
      <dt>File modified</dt><dd><time dateTime={c.modified_at}>{new Date(c.modified_at).toLocaleString()}</time> ({c.size} bytes)</dd>
      <dt>Last change</dt><dd data-last-change>{c.last_change ? <>{new Date(c.last_change.at).toLocaleString()}, made {c.last_change.origin === 'ui' ? 'in the UI' : 'on disk (a hand edit)'}</> : 'No change recorded yet.'}</dd>
      <dt>Validation</dt><dd data-validation={ok ? 'ok' : 'invalid'}>{ok ? 'The file is valid.' : 'The file is invalid; the app keeps running on the last good version.'}</dd>
    </dl>
    {c.validation.issues.length > 0 && <ul className="issues" aria-label="Validation issues">{c.validation.issues.map((i, n) => <li key={n} className={i.severity === 'warning' ? 'muted' : 'error'}>
      {i.severity === 'warning' ? 'Warning' : 'Error'}{i.path ? <> in <code>{i.path}</code></> : ''}{i.line > 0 ? <> (line {i.line})</> : ''}: {i.message}</li>)}</ul>}
    <p className="actions">
      <button type="button" aria-expanded={showYaml} disabled={!ok} onClick={() => setShowYaml(!showYaml)}>{showYaml ? 'Hide YAML' : 'Show as YAML'}</button>{' '}
      {ok ? <button type="button" onClick={() => void download()}>Download</button> : <span className="muted">Download and the YAML are available while the file is valid: fix the issues above on disk first.</span>}
      {downloadMessage && <span role="status" className="message"> {downloadMessage}</span>}
    </p>
    {showYaml && c.yaml !== null && <pre className="yaml" data-yaml tabIndex={0} aria-label="Config file as YAML">{c.yaml}</pre>}
    <p className="muted">The YAML shown here replaces every secret field with only whether it is set and its kind. The download is the file exactly as stored (with its secret references), so it needs a re-authentication in the last 5 minutes.</p>
  </section>
}
