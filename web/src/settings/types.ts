/** What GET /api/settings/{section} returns. */
export type FieldKind = 'bool' | 'duration' | 'number' | 'int' | 'enum' | 'list'
export interface SettingField {
  key: string; path: string; label: string; kind: FieldKind; help?: string
  min?: string; max?: string; options?: string[]; max_items?: number; max_len?: number
}
export interface SettingsData {
  section: string; fields: SettingField[]; values: Record<string, unknown>; hash: string; restart_required: string[]
}
export const SETTINGS_KEY = ['settings'] as const
