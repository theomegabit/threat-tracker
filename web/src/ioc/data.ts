import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../api'
import type { Summary } from './types'

export const IOC_KEY = ['ioc']

/**
 * useIocRead reads one /api/ioc-tracker path. The first read of a path is the
 * user looking at it; reading it again (timer, change event) is passive, so an
 * open page still reaches the idle sign-out.
 */
export function useIocRead<T>(path: string, every?: number) {
  const client = useQueryClient()
  const key = [...IOC_KEY, path]
  return useQuery({
    queryKey: key,
    queryFn: () => api<T>(path === '' ? 'ioc-tracker' : `ioc-tracker/${path}`, 'GET', undefined, client.getQueryData(key) !== undefined),
    refetchInterval: every, refetchOnWindowFocus: false, retry: false,
  })
}
export const useSummary = () => useIocRead<Summary>('')

/** defang writes text from a lookup provider so that nothing in it can be clicked or pasted by accident (the server does the same for tracked values). */
export function defang(v: string): string {
  const scheme = v.replace(/^http(s?):\/\//i, 'hxxp$1://')
  const colons = /^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,}$/i.test(scheme) ? scheme.replace(/:/g, '[:]') : scheme
  return colons.replace(/\./g, '[.]').replace(/@/g, '[@]')
}
/** A provider's link is untrusted: only http(s) is ever made a link. */
export const webUrl = (u: string | null) => (u !== null && /^https?:\/\//i.test(u) ? u : null)

export async function downloadExport(ext: 'csv' | 'stix.json', query: string): Promise<boolean> {
  const response = await fetch(`/api/ioc-tracker/export.${ext}?${query}`, { credentials: 'same-origin' })
  if (!response.ok) return false
  const url = URL.createObjectURL(await response.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = `tracked-iocs.${ext}`
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return true
}
