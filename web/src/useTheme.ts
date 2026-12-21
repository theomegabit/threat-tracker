import { useEffect } from 'react'
import type { Theme } from './dashboards'

/**
 * useTheme sets data-theme on <html>. "light" and "dark" force a scheme; "auto"
 * leaves the choice to the stylesheet, which follows prefers-color-scheme and
 * so follows the system live with no script involved.
 */
export function useTheme(theme: Theme) {
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    return () => { delete document.documentElement.dataset.theme }
  }, [theme])
}
