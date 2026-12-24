import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../api'
import { broken } from '../item/broken'
import { IOC_KEY } from './data'

/**
 * TrackButton submits one indicator. It names no share setting, so the server
 * applies ioc_tracker.default_share. `off` is why it cannot be used, if it
 * cannot.
 */
export default function TrackButton({ value, type, display, off }: { value: string; type?: string; display: string; off?: string }) {
  const client = useQueryClient()
  const track = useMutation({
    mutationFn: () => api<{ status: 'added' | 'exists' }>('ioc-tracker/iocs', 'POST', { value, ...(type ? { type } : {}), ...(broken('ioc-track-share') ? { share: true } : {}) }),
    onSuccess: () => void client.invalidateQueries({ queryKey: IOC_KEY }),
  })
  const label = track.data ? (track.data.status === 'added' ? 'Tracked' : 'Already tracked') : 'Track'
  return <span className="track">
    <button disabled={off !== undefined || track.isPending || track.isSuccess} title={off} aria-label={off === undefined ? `${label} ${display}` : `Track ${display}: ${off}`} onClick={() => track.mutate()}>{label}</button>
    {track.isError && <span role="alert" className="error">{track.error.message}</span>}
  </span>
}
