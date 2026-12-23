import { useQuery } from '@tanstack/react-query'
import { api } from '../api'
import SecretField from '../integrations/SecretField'
import type { SecretState } from '../integrations/types'
import { queryClient } from '../sync'

interface SecretsStatus { provider: string; provider_needs_restart: boolean; fields: ({ path: string } & SecretState)[]; hash: string }
const KEY = ['settings', 'secrets-status']

const PROVIDERS: Record<string, string> = {
  keychain: 'macOS Keychain',
  onepassword: '1Password',
  sealed: 'Encrypted in the config file',
  file: 'Plain files in ./secrets',
}

/**
 * SecretsPage (design §4.7, §8.5): which provider holds the secrets and, for
 * every secret field of the config, whether it is set and the kind of
 * reference. The server never sends a value or a reference string. A key is
 * stored through SecretField, as on the Integrations page.
 */
export default function SecretsPage() {
  const query = useQuery({ queryKey: KEY, queryFn: () => api<SecretsStatus>('settings/secrets-status', 'GET', undefined, true) })
  const refresh = () => void queryClient.invalidateQueries({ queryKey: KEY })
  if (query.isError) return <section aria-label="Secrets"><h2>Secrets</h2><p role="alert">The secrets status could not be loaded: {(query.error as Error).message}</p></section>
  if (!query.data) return <section aria-label="Secrets"><h2>Secrets</h2><p>Loading…</p></section>
  const d = query.data
  const groups = new Map<string, typeof d.fields>()
  for (const f of d.fields) {
    const top = f.path.split('.')[0]
    groups.set(top, [...(groups.get(top) ?? []), f])
  }
  return <section aria-label="Secrets" className="settings-block">
    <h2>Secrets</h2>
    <p className="settings-path"><code>secrets</code></p>
    <p data-secrets-provider={d.provider}>Secrets provider: <strong>{PROVIDERS[d.provider] ?? d.provider}</strong>. Changing it is done with <code>make init</code> and needs a restart (<code>make up</code>).</p>
    <p>Only whether each secret is set, and the kind of reference that holds it, is shown here: never a value or where it is stored. Storing a key needs a re-authentication in the last 5 minutes.</p>
    {d.fields.length === 0 && <p>The config file has no secret fields.</p>}
    {[...groups.entries()].map(([top, fields]) => <div key={top} className="secrets-group">
      <h3><code>{top}</code></h3>
      {fields.map(f => <SecretField key={f.path} path={f.path} label={f.path} state={{ set: f.set, kind: f.kind }} provider={d.provider} onChanged={refresh} />)}
    </div>)}
  </section>
}
