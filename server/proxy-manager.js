const express = require('express')
const http = require('http')
const https = require('https')
const fs = require('fs')
const path = require('path')
const botProtection = require('../bot-protection')
const store = require('../bot-protection/ip-store')

const proxies = new Map()
const DATA_DIR = path.join(__dirname, 'data')
const PROXY_CONFIGS_FILE = path.join(DATA_DIR, 'proxy-configs.json')

function readPersistedProxies() {
  try {
    if (!fs.existsSync(PROXY_CONFIGS_FILE)) return []
    const raw = fs.readFileSync(PROXY_CONFIGS_FILE, 'utf8')
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

function saveProxyConfigs() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true })
    const configs = Array.from(proxies.values()).map(({ config }) => config)
    fs.writeFileSync(PROXY_CONFIGS_FILE, JSON.stringify(configs, null, 2))
  } catch (err) {
    console.error('[Proxy] Failed to save proxy configs:', err.message)
  }
}

function parseTarget(target) {
  try {
    const url = new URL(target)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return { error: 'target must start with http:// or https://' }
    }
    return { url }
  } catch {
    return { error: 'target must be a valid URL (example: http://127.0.0.1:5001)' }
  }
}

function createProxy(url) {
  const protocol = url.protocol === 'https:' ? https : http
  const defaultPort = url.protocol === 'https:' ? 443 : 80

  // Force IPv4 for localhost to avoid ::1 mismatch on Windows.
  const hostname = url.hostname === 'localhost' ? '127.0.0.1' : url.hostname

  return (req, res) => {
    const options = {
      hostname,
      port: url.port || defaultPort,
      path: req.url,
      method: req.method,
      headers: { ...req.headers, host: url.host }
    }

    const proxyReq = protocol.request(options, (proxyRes) => {
      res.writeHead(proxyRes.statusCode, proxyRes.headers)
      proxyRes.pipe(res)
    })

    proxyReq.on('error', () => {
      if (!res.headersSent) res.writeHead(502)
      res.end('Upstream unavailable')
    })

    req.pipe(proxyReq)
  }
}

function add({ name, listenPort, target }) {
  const id = `${listenPort}`
  if (proxies.has(id)) return { ok: false, error: `Port ${listenPort} already in use` }

  const parsed = parseTarget(target)
  if (parsed.error) return { ok: false, error: parsed.error }

  const app = express()
  const stats = { requests: 0, blocked: 0 }

  app.use((req, res, next) => {
    stats.requests++
    const orig = res.status.bind(res)
    res.status = (code) => {
      if (code === 429 || code === 403) stats.blocked++
      return orig(code)
    }
    next()
  })

  app.use(botProtection.all())
  app.use(createProxy(parsed.url))

  const server = http.createServer(app)
  server.on('error', (err) => {
    console.error(`[Proxy:${listenPort}]`, err.message)
    proxies.delete(id)
    saveProxyConfigs()
  })

  server.listen(listenPort, () => {
    console.log(`[Proxy] "${name}" :${listenPort} -> ${target}`)
  })

  proxies.set(id, { config: { id, name, listenPort, target }, server, stats })
  saveProxyConfigs()
  return { ok: true, id }
}

function remove(id) {
  const entry = proxies.get(id)
  if (!entry) return { ok: false, error: 'Not found' }
  entry.server.close()
  proxies.delete(id)
  saveProxyConfigs()
  return { ok: true }
}

function list() {
  return Array.from(proxies.values()).map(({ config, stats }) => ({ ...config, stats }))
}

function globalStats() {
  return store.stats()
}

function restore() {
  const saved = readPersistedProxies()
  const restored = []

  for (const proxy of saved) {
    const result = add(proxy)
    if (result.ok) restored.push(proxy.id || `${proxy.listenPort}`)
  }

  return restored
}

module.exports = { add, remove, list, restore, globalStats }
