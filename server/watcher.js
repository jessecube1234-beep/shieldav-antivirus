const chokidar = require('chokidar')
const path = require('path')
const fs = require('fs')
const { scanFile } = require('./scanner')
const { QUARANTINE_DIR, moveToQuarantine } = require('./quarantine')

const watchers = new Map()
const fsAsync = fs.promises
const DATA_DIR = path.join(__dirname, 'data')
const WATCH_PATHS_FILE = path.join(DATA_DIR, 'watch-paths.json')

const MAX_CONCURRENT_SCANS = Number(process.env.WATCHER_SCAN_CONCURRENCY || 1)
const MAX_QUEUE_SIZE = Number(process.env.WATCHER_MAX_QUEUE || 300)
const RESCAN_COOLDOWN_MS = Number(process.env.WATCHER_RESCAN_COOLDOWN_MS || 5000)
const RECENT_SCAN_WINDOW_MS = Number(process.env.WATCHER_RECENT_SCAN_WINDOW_MS || 10 * 60 * 1000)

// Exposed so the Express server can also read threat events
const threatLog = []
const queue = []
const queuedSet = new Set()
const recentScans = new Map()
let activeScans = 0

function normalizePath(inputPath) {
  const resolved = path.resolve(inputPath)
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function readPersistedWatchPaths() {
  try {
    if (!fs.existsSync(WATCH_PATHS_FILE)) return []
    const raw = fs.readFileSync(WATCH_PATHS_FILE, 'utf8')
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter(p => typeof p === 'string' && p.trim()) : []
  } catch {
    return []
  }
}

function saveWatchPaths() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true })
    fs.writeFileSync(WATCH_PATHS_FILE, JSON.stringify(list(), null, 2))
  } catch (err) {
    console.error('[Watcher] Failed to save watch paths:', err.message)
  }
}

function isQuarantineFile(filePath) {
  const candidate = normalizePath(filePath)
  const quarantine = normalizePath(QUARANTINE_DIR)
  return candidate === quarantine || candidate.startsWith(`${quarantine}${path.sep}`)
}

async function processFile(filePath) {
  let result
  try {
    result = await scanFile(filePath)
  } catch (err) {
    return
  }

  if (result.status === 'threat') {
    const entry = { filePath, ...result, timestamp: new Date().toISOString() }
    threatLog.unshift(entry)
    if (threatLog.length > 100) threatLog.pop()
    await autoQuarantine(filePath)
  }
}

async function autoQuarantine(filePath) {
  try {
    const dest = await moveToQuarantine(filePath)
    console.log(`[Watcher] Auto-quarantined: ${filePath} -> ${dest}`)
  } catch (err) {
    console.error(`[Watcher] Quarantine failed for ${filePath}:`, err.message)
  }
}

function trimRecentScans(now) {
  for (const [filePath, ts] of recentScans.entries()) {
    if (now - ts > RECENT_SCAN_WINDOW_MS) recentScans.delete(filePath)
  }
}

function runQueue() {
  while (activeScans < MAX_CONCURRENT_SCANS && queue.length > 0) {
    const filePath = queue.shift()
    queuedSet.delete(filePath)
    activeScans++

    processFile(filePath)
      .catch(() => null)
      .finally(() => {
        activeScans--
        runQueue()
      })
  }
}

async function handleFile(filePath) {
  if (!filePath || isQuarantineFile(filePath)) return

  const normalizedFilePath = normalizePath(filePath)
  const now = Date.now()
  trimRecentScans(now)

  const lastScanTs = recentScans.get(normalizedFilePath)
  if (lastScanTs && now - lastScanTs < RESCAN_COOLDOWN_MS) return

  try {
    const stat = await fsAsync.stat(normalizedFilePath)
    if (!stat.isFile()) return
  } catch {
    return
  }

  if (queuedSet.has(normalizedFilePath)) return
  if (queue.length >= MAX_QUEUE_SIZE) {
    console.warn(`[Watcher] Queue full (${MAX_QUEUE_SIZE}), dropping: ${normalizedFilePath}`)
    return
  }

  queuedSet.add(normalizedFilePath)
  queue.push(normalizedFilePath)
  recentScans.set(normalizedFilePath, now)
  runQueue()
}

function start(dirPath) {
  const resolvedPath = path.resolve(dirPath)
  const normalizedPath = normalizePath(resolvedPath)
  if (watchers.has(normalizedPath)) return { ok: false, message: 'Already watching' }
  if (!fs.existsSync(resolvedPath)) return { ok: false, message: 'Directory does not exist' }
  try {
    if (!fs.statSync(resolvedPath).isDirectory()) return { ok: false, message: 'Path is not a directory' }
  } catch (err) {
    return { ok: false, message: `Unable to access path: ${err.message}` }
  }

  const watcher = chokidar.watch(resolvedPath, {
    ignored: /(^|[\/\\])\../,  // ignore dotfiles
    persistent: true,
    ignorePermissionErrors: true,
    ignoreInitial: true,
    // Wait for file writes to finish before scanning
    awaitWriteFinish: { stabilityThreshold: 500, pollInterval: 100 }
  })

  watcher.on('add', handleFile)
  watcher.on('change', handleFile)
  watcher.on('error', (err) => {
    console.warn(`[Watcher] Error for ${resolvedPath}: ${err.message}`)
    // Keep the server alive even if a watched path contains protected files.
    if (err && (err.code === 'EPERM' || err.code === 'ENOENT')) return
  })

  watchers.set(normalizedPath, { watcher, path: resolvedPath })
  saveWatchPaths()
  console.log(`[Watcher] Watching: ${resolvedPath}`)
  return { ok: true }
}

function stop(dirPath) {
  const normalizedPath = normalizePath(dirPath)
  const entry = watchers.get(normalizedPath)
  if (!entry) return { ok: false, message: 'Not watching' }
  entry.watcher.close()
  watchers.delete(normalizedPath)
  saveWatchPaths()
  return { ok: true }
}

function list() {
  return Array.from(watchers.values()).map((entry) => entry.path)
}

function restore() {
  const paths = readPersistedWatchPaths()
  const restored = []

  for (const dirPath of paths) {
    if (!fs.existsSync(dirPath)) continue
    const result = start(dirPath)
    if (result.ok) restored.push(dirPath)
  }

  return restored
}

module.exports = { start, stop, list, restore, threatLog }
