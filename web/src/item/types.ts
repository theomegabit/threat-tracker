/** Shapes of the item detail API (GET /api/items/{id}). */
export interface ItemSource { id: string; name: string; trust: number }
export interface ItemCVE {
  id: string; cvss_v3: number | null; cvss_v4: number | null; severity: string | null
  epss: number | null; epss_percentile: number | null; kev: boolean; kev_added_at: string | null
  cwe: string[]; vendors: string[]; products: string[]
}
export interface ItemActor { name: string; kind: string }
export interface ItemIOC {
  id: number; type: string; value_norm: string; display: string; confidence: number | null
  extraction: string; seen_in_other_items: number
}
export interface IocGroup { key: string; label_one: string; label_other: string; count: number; iocs: ItemIOC[]; capped: boolean }
export interface Related { id: number; title: string; source: string; canonical_url: string | null; published_at: string | null; fetched_at: string }
export interface Discussion { title: string | null; author: string | null; url: string; score: number | null; posted_at: string | null; snippet?: string; host?: string }
export interface DiscussionPlatform { platform: string; enabled: boolean; count: number; last_checked: string | null; posts: Discussion[] }
/** Who made an LLM result, and when. */
export interface LLMMade { provider?: string; model?: string; at?: string }
export interface LLMSuggestion { kind: string; type: string; value: string; verdict: string; reason: string }
export interface Marks { read: boolean; hidden: boolean }
export interface ItemDetail {
  id: number; title: string; canonical_url: string | null; domain: string
  source: ItemSource; published_at: string | null; fetched_at: string
  summary: string | null; summary_llm: ({ text: string; llm: boolean } & LLMMade) | null
  tags_llm?: ({ tags: string[]; llm: boolean } & LLMMade) | null
  review_llm?: ({ suggestions: LLMSuggestion[]; llm: boolean } & LLMMade) | null
  cves: ItemCVE[]; actors: ItemActor[]; techniques: string[]
  iocs: { total: number; groups: IocGroup[] }
  also_reported: { mode: string; items: Related[]; more: boolean }
  watchlist: { matched: boolean; reasons: string[] }
  discussions: DiscussionPlatform[]
  marks: Marks
}
