/** What GET /api/integrations returns (design §10). */
export interface Claim { text: string; verified: boolean }
export type CostKind = 'free' | 'limited' | 'limited_then_paid' | 'paid'
export interface Offer { cost: CostKind; cost_verified: boolean; allowance: Claim[]; rate: Claim[]; pricing_url: string; checked: string }
export interface ProviderDef { id: string; label: string; offer: Offer; egress: string[] }
export type FieldKind = 'text' | 'url' | 'select' | 'secret' | 'number' | 'duration' | 'list'
/** secretState is what the server reports for a secret field: whether a value is set, never the value. */
export interface SecretState { set: boolean; kind?: string }
export interface FieldDef {
  name: string; path: string; label: string; kind: FieldKind; required: boolean; help?: string
  options?: string[]; provider?: string; value: unknown; secret?: SecretState
}
export interface IntegrationState {
  calls_today: number; daily_cap: number | null; last_run_at: string | null; last_error: string | null
  last_test_at: string | null; last_test_result: string | null
}
export interface Settings { enabled: boolean; interval?: string; daily_cap: number; lookback?: string; provider?: string; values: Record<string, unknown>; missing: string[] }
export interface Integration {
  id: string; label: string; purpose: string; offer: Offer; providers?: ProviderDef[]
  has_interval: boolean; has_daily_cap: boolean; has_lookback: boolean
  egress: string[]; test: string; available: boolean; settings: Settings; fields: FieldDef[]; state: IntegrationState
}
export interface IntegrationsData { integrations: Integration[]; hash: string; secrets_provider: string }
export const QUERY_KEY = ['integrations']
