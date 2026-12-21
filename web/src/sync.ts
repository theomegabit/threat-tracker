import { QueryClient } from '@tanstack/react-query'
import { Sync } from './dashboards'

export const queryClient = new QueryClient()
export const sync = new Sync(queryClient)
