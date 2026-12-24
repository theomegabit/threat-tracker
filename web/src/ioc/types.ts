/** Shapes of the IOC Tracker API (/api/ioc-tracker, design §8.6). */
export interface Summary {
  enabled: boolean; default_share: boolean; default_recheck: string; max_tracked: number; tracked: number; types: string[]
  providers: { id: string; types: string[]; enabled: boolean }[]
}
export interface Ioc {
  id: number; type: string; display: string; tags: string[]; notes: string | null; case_name: string | null
  share: boolean; recheck_interval: string; status: 'active' | 'archived'; added_at: string
  last_checked_at: string | null; changed_at: string | null; recheck_requested_at: string | null
  seen_in_feed_items: number; sources_checked: number; sources_flagged: number; unseen_hits: number
}
export interface IocList { iocs: Ioc[]; total: number; limit: number; offset: number }
export interface Lookup {
  id: number; provider: string; checked_at: string; verdict: string | null; score: number | null; tags: string[]; related: string[]
  first_seen: string | null; last_seen: string | null; link: string | null; error: string | null
}
export interface Hit {
  id: number; kind: 'feed-mention' | 'lookup-change'; at: string; seen: boolean
  ioc?: { id: number; type: string; display: string; status: string }
  item: { id: number; title: string; source: string } | null
  lookup: { provider: string; verdict: string | null; score: number | null } | null
}
export interface Detail { ioc: Ioc; feed_items: { id: number; title: string; source: string }[]; lookups: Lookup[]; latest: Record<string, Lookup>; hits: Hit[] }
export interface PreviewRow { type: string; value: string; display: string; tracked: boolean }
export interface Preview { rows: PreviewRow[]; unsupported: number; truncated: boolean }
export interface Saved { added: number; existing: number; skipped?: number; rejected: { index: number; reason: string }[] }
export interface DryRun { dry_run: true; valid: number; skipped: number; rejected: { index: number; reason: string }[]; types: Record<string, number> }
/** The settings of a submission; a field left out takes the server's default. */
export interface Meta { tags?: string[]; notes?: string; case_name?: string; recheck_interval?: string; share?: boolean }
