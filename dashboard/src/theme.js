const STORAGE_KEY = 'wv-theme'

export function systemTheme() {
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export function storedTheme() {
  try {
    const value = localStorage.getItem(STORAGE_KEY)
    return value === 'light' || value === 'dark' ? value : null
  } catch {
    return null
  }
}

export function applyTheme(theme) {
  const next = theme === 'light' ? 'light' : 'dark'
  document.documentElement.dataset.theme = next
  document.documentElement.style.colorScheme = next
  return next
}

export function initTheme() {
  return applyTheme(storedTheme() || systemTheme())
}

export function setTheme(theme) {
  const next = applyTheme(theme)
  try { localStorage.setItem(STORAGE_KEY, next) } catch { /* 隐私模式下忽略 */ }
  return next
}

export function clearThemePreference() {
  try { localStorage.removeItem(STORAGE_KEY) } catch { /* 忽略 */ }
  return applyTheme(systemTheme())
}
