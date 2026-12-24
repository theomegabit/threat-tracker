/** What GET /api/llm returns (design §11). A key is only ever "set or not". */
import type { SecretState } from '../integrations/types'

export interface LLMUsage { month: string; input_tokens: number; output_tokens: number; calls: number; spend_estimate: number; paused: boolean }
export interface LLMProvider {
  id: string; label: string; enabled: boolean; key_path: string; key: SecretState
  model: string; max_output_tokens: number; timeout: string; monthly_token_budget: number; price_input: number; price_output: number
  organization: string; project: string; base_url: string; display_name: string; allow_private_endpoint: string
  models: string[]; last_test_at: string | null; last_test_result: string | null; last_error: string | null; usage: LLMUsage
}
export interface LLMFeature { id: string; enabled: boolean; provider: string; daily_cap: number; calls_today: number; groups?: string; min_sources?: number }
export interface LLMData { hash: string; secrets_provider: string; acknowledged_data_egress: boolean; providers: LLMProvider[]; features: LLMFeature[] }
export const LLM_KEY = ['llm']
