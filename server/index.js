const express = require('express')
const cors = require('cors')
const path = require('path')
const fs = require('fs')
const { execFile, spawn } = require('child_process')
const { promisify } = require('util')

const { scanFile } = require('./scanner')
const watcher = require('./watcher')
const scheduler = require('./scheduler')
const proxyManager = require('./proxy-manager')
const {
  QUARANTINE_DIR,
  moveToQuarantine,
  listQuarantineEntries,
  restoreFromQuarantine,
  deleteFromQuarantine
} = require('./quarantine')
const scanJobs = require('./scan-jobs')
const { getScanPolicy, updateScanPolicy } = require('./settings')

const execFileAsync = promisify(execFile)
const app = express()
const PORT = 3001
const PROJECT_ROOT = path.join(__dirname, '..')

app.use(cors())
app.use(express.json())

// --- Scan ---
app.post('/api/scan', async (req, res) => {
  const { path: filePath } = req.body
  if (!filePath) return res.status(400).json({ error: 'path required' })

  try {
    const result = await scanFile(filePath)
    if (result.status !== 'threat') {
      res.json(result)
      return
    }

    const threatPath = result.threatPath || filePath
    try {
      const quarantinePath = await moveToQuarantine(threatPath)
      res.json({
        ...result,
        quarantined: true,
        quarantinePath,
        detail: `${result.detail} | Auto-quarantined to: ${quarantinePath}`
      })
    } catch (quarantineErr) {
      res.json({
        ...result,
        quarantined: false,
        quarantineError: quarantineErr.message,
        detail: `${result.detail} | Auto-quarantine failed: ${quarantineErr.message}`
      })
    }
  } catch (err) {
    res.status(500).json({ status: 'error', detail: err.message })
  }
})

// --- Scan Jobs (progress) ---
app.post('/api/scan/start', (req, res) => {
  const { path: filePath } = req.body
  if (!filePath) return res.status(400).json({ error: 'path required' })

  const id = scanJobs.createJob(filePath)
  res.json({ ok: true, id })
})

app.get('/api/scan/:id', (req, res) => {
  const job = scanJobs.getJob(req.params.id)
  if (!job) return res.status(404).json({ error: 'Scan job not found' })
  res.json(job)
})

app.post('/api/scan/:id/stop', (req, res) => {
  const result = scanJobs.cancelJob(req.params.id)
  if (!result.ok) return res.status(400).json(result)
  res.json(result)
})

// --- Quarantine ---
app.post('/api/quarantine', async (req, res) => {
  const { path: filePath } = req.body
  if (!filePath) return res.status(400).json({ error: 'path required' })

  try {
    const dest = await moveToQuarantine(filePath)
    res.json({ ok: true, dest })
  } catch (err) {
    res.json({ ok: false, error: err.message })
  }
})

app.get('/api/quarantine', async (req, res) => {
  try {
    const entries = await listQuarantineEntries()
    res.json(entries)
  } catch (err) {
    res.json({ ok: false, error: err.message })
  }
})

app.post('/api/quarantine/restore', async (req, res) => {
  const { path: quarantinePath, destinationPath } = req.body
  if (!quarantinePath) return res.status(400).json({ error: 'path required' })

  try {
    const result = await restoreFromQuarantine(quarantinePath, destinationPath)
    res.json({ ok: true, ...result })
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message })
  }
})

app.delete('/api/quarantine', async (req, res) => {
  const { path: quarantinePath } = req.body || {}
  if (!quarantinePath) return res.status(400).json({ error: 'path required' })

  try {
    const result = await deleteFromQuarantine(quarantinePath)
    res.json({ ok: true, ...result })
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message })
  }
})

// --- Real-time watcher ---
app.post('/api/watch', (req, res) => {
  const { path: dirPath, active } = req.body
  if (!dirPath) return res.status(400).json({ error: 'path required' })
  const result = active ? watcher.start(dirPath) : watcher.stop(dirPath)
  res.json(result)
})

app.get('/api/watch', (req, res) => {
  res.json(watcher.list())
})

app.get('/api/watch/threats', (req, res) => {
  res.json(watcher.threatLog)
})

// --- Scheduled scans ---
app.post('/api/schedule', (req, res) => {
  const { cron, path: dirPath } = req.body
  try {
    const id = scheduler.add(cron, dirPath)
    res.json({ ok: true, id })
  } catch (err) {
    res.json({ ok: false, error: err.message })
  }
})

app.get('/api/schedule', (req, res) => {
  res.json(scheduler.list())
})

// --- Scan policy ---
app.get('/api/settings/scan-policy', (req, res) => {
  res.json(getScanPolicy())
})

app.post('/api/settings/scan-policy', (req, res) => {
  try {
    const next = updateScanPolicy(req.body || {})
    res.json({ ok: true, policy: next })
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message })
  }
})

// --- Bot protection proxy ---
app.post('/api/proxy', (req, res) => {
  const { name, listenPort, target } = req.body
  const parsedPort = Number.parseInt(listenPort, 10)

  if (!name || Number.isNaN(parsedPort) || !target) {
    return res.status(400).json({ error: 'name, listenPort, target required' })
  }

  if (parsedPort < 1 || parsedPort > 65535) {
    return res.status(400).json({ error: 'listenPort must be between 1 and 65535' })
  }

  res.json(proxyManager.add({ name, listenPort: parsedPort, target }))
})

app.delete('/api/proxy/:id', (req, res) => {
  res.json(proxyManager.remove(req.params.id))
})

app.get('/api/proxy', (req, res) => {
  res.json(proxyManager.list())
})

app.get('/api/proxy/stats', (req, res) => {
  res.json(proxyManager.globalStats())
})

// --- Signature update ---
const FRESHCLAM = 'C:\\Program Files\\ClamAV\\freshclam.exe'
const FRESHCLAM_CONF = path.join(__dirname, '../freshclam.conf')

async function updateSignaturesNow() {
  try {
    const { stdout } = await execFileAsync(FRESHCLAM, [`--config-file=${FRESHCLAM_CONF}`])
    return { ok: true, message: 'Signatures updated successfully', detail: stdout.trim() }
  } catch (err) {
    // freshclam exits 1 when already up to date - that is expected.
    if (err.code === 1) {
      return { ok: true, message: 'Signatures already up to date' }
    }
    if (err.code === 'ENOENT') {
      return { ok: false, message: 'Error: freshclam not found - is ClamAV installed?' }
    }
    return { ok: false, message: `Error: ${err.message}` }
  }
}

app.post('/api/update-signatures', async (req, res) => {
  const result = await updateSignaturesNow()
  res.json(result)
})

// --- Stop server ---
app.post('/api/stop-server', (req, res) => {
  res.json({ ok: true, message: 'Stopping ShieldAV...' })
  setTimeout(() => process.exit(0), 300)
})

// --- Restart server ---
app.post('/api/restart-server', (req, res) => {
  try {
    const command = `timeout /t 1 /nobreak > nul & cd /d "${PROJECT_ROOT}" & node server/index.js`
    const child = spawn('cmd.exe', ['/c', command], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true
    })
    child.unref()
    res.json({ ok: true, message: 'Restarting ShieldAV...' })
    setTimeout(() => process.exit(0), 500)
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message })
  }
})

// --- Launch server ---
app.post('/api/launch-server', (req, res) => {
  // If this endpoint is reachable, the server is already running.
  res.json({ ok: true, message: 'ShieldAV is already running on :3001.' })
})

// Serve built React app
const distPath = path.join(__dirname, '../dist')
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath))
  app.get('*', (req, res) => {
    if (!req.path.startsWith('/api')) {
      res.sendFile(path.join(distPath, 'index.html'))
    }
  })
}

app.listen(PORT, () => {
  console.log(`AV server running on :${PORT}`)

  // Keep signatures current on startup without blocking server availability.
  if (process.env.AUTO_UPDATE_SIGNATURES_ON_START !== '0') {
    console.log('[Signatures] Auto-update on startup is enabled')
    setTimeout(async () => {
      const result = await updateSignaturesNow()
      if (result.ok) {
        console.log(`[Signatures] ${result.message}`)
      } else {
        console.warn(`[Signatures] ${result.message}`)
      }
    }, 500)
  } else {
    console.log('[Signatures] Auto-update on startup is disabled (AUTO_UPDATE_SIGNATURES_ON_START=0)')
  }

  const restoredWatchers = watcher.restore()
  if (restoredWatchers.length > 0) {
    console.log(`[Watcher] Restored ${restoredWatchers.length} path(s)`)
  }

  const restoredProxies = proxyManager.restore()
  if (restoredProxies.length > 0) {
    console.log(`[Proxy] Restored ${restoredProxies.length} protected server(s)`)
  }

  if (process.env.AUTO_WATCH_DEFAULTS !== '1') {
    console.log('[Auto-watch] Disabled. Enable with AUTO_WATCH_DEFAULTS=1')
    return
  }

  const USERNAME = process.env.USERNAME || process.env.USER || 'jesse'
  const defaultDirs = [
    `C:\\Users\\${USERNAME}\\Downloads`,
    `C:\\Users\\${USERNAME}\\Desktop`,
    `C:\\Users\\${USERNAME}\\AppData\\Local\\Temp`
  ]

  for (const dir of defaultDirs) {
    if (fs.existsSync(dir)) {
      watcher.start(dir)
      console.log(`[Auto-watch] ${dir}`)
    }
  }
})
