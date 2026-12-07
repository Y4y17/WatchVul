import React from 'react'
import { createRoot } from 'react-dom/client'

// 字体本地打包：展示字 IBM Plex Mono（等宽数字/英文），中文正文 Noto Sans SC
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'
import '@fontsource/ibm-plex-mono/600.css'
import '@fontsource/noto-sans-sc/400.css'
import '@fontsource/noto-sans-sc/500.css'
import '@fontsource/noto-sans-sc/700.css'

import './styles/tokens.css'
import './styles/base.css'
import './styles/components.css'
import './styles/console.css'

import App from './App.jsx'
import { initTheme } from './theme.js'

initTheme()

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
)
