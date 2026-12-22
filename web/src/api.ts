let csrf = ''
/** An error answer from the API; status is the HTTP status. */
export class ApiError extends Error {
  readonly status: number
  readonly body: Record<string, unknown>
  constructor(message: string, status: number, body: Record<string, unknown>) { super(message); this.status = status; this.body = body }
}
export interface Session { authenticated: boolean; setup?: boolean; defaultMode?: string; username?: string; mode?: string; enrolment?: boolean; csrf: string; reauthenticated?: boolean }
/** api calls the server. `passive` marks a GET that is not user activity (it does not extend the session's idle time). */
export async function api<T>(path: string, method = 'GET', data?: unknown, passive = false): Promise<T> {
  const response = await fetch(`/api/${path}`, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', ...(method === 'GET' ? (passive ? { 'X-TT-Passive': '1' } : {}) : { 'X-TT-CSRF': csrf }) }, ...(data === undefined ? {} : { body: JSON.stringify(data) }) })
  const body = await response.json()
  if (body.csrf) csrf = body.csrf
  if ((response.status === 401 || (response.status === 403 && ['CSRF check failed', 'passkey enrolment required'].includes(body.error)))) window.dispatchEvent(new Event('tt-session-expired'))
  if (!response.ok) throw new ApiError(body.error || 'Request refused', response.status, body)
  return body as T
}
export function unbase64(value: string): ArrayBuffer { return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer }
function base64(value: ArrayBuffer): string { return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }
type Descriptor = Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string }
export interface Creation { publicKey: Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & { challenge: string; user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string }; excludeCredentials?: Descriptor[] } }
export interface Assertion { publicKey: Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & { challenge: string; allowCredentials?: Descriptor[] } }
function credentialJSON(credential: PublicKeyCredential | null) {
  if (!credential) throw new Error('Passkey operation cancelled')
  const response = credential.response
  const common = { id: credential.id, rawId: base64(credential.rawId), type: credential.type, authenticatorAttachment: credential.authenticatorAttachment || undefined, clientExtensionResults: credential.getClientExtensionResults() }
  if (response instanceof AuthenticatorAttestationResponse) return { ...common, response: { clientDataJSON: base64(response.clientDataJSON), attestationObject: base64(response.attestationObject), transports: response.getTransports() } }
  const a = response as AuthenticatorAssertionResponse
  return { ...common, response: { clientDataJSON: base64(a.clientDataJSON), authenticatorData: base64(a.authenticatorData), signature: base64(a.signature), userHandle: a.userHandle ? base64(a.userHandle) : null } }
}
export async function registerPasskey(name: string): Promise<Session> {
  const { publicKey: raw } = await api<Creation>('passkeys/start', 'POST', { name })
  const publicKey: PublicKeyCredentialCreationOptions = { ...raw, challenge: unbase64(raw.challenge), user: { ...raw.user, id: unbase64(raw.user.id) }, excludeCredentials: raw.excludeCredentials?.map(c => ({ ...c, id: unbase64(c.id) })) }
  return api<Session>('passkeys/finish', 'POST', credentialJSON(await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null))
}
export async function assertPasskey(options: Assertion, finish: string): Promise<Session> {
  const raw = options.publicKey
  const publicKey: PublicKeyCredentialRequestOptions = { ...raw, challenge: unbase64(raw.challenge), allowCredentials: raw.allowCredentials?.map(c => ({ ...c, id: unbase64(c.id) })) }
  return api<Session>(finish, 'POST', credentialJSON(await navigator.credentials.get({ publicKey }) as PublicKeyCredential | null))
}
