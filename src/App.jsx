import { useState, useEffect, useCallback, useRef, memo } from 'react'
import './App.css'

const ProxyForm = memo(function ProxyForm({ onAdd }) {
  const [name, setName] = useState('')
  const [port, setPort] = useState('')
  const [target, setTarget] = useState('')

  function submit() {
    if (!name.trim() || !port.trim() || !target.trim()) return
    onAdd({ name, listenPort: port, target })
    setName('')
    setPort('')
    setTarget('')
  }

  return (
    <div className="proxy-form">
      <div className="input-row">
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name (e.g. Video Site)" style={{ flexBasis: '160px', flexGrow: 0 }} />
        <input value={port} onChange={(e) => setPort(e.target.value)} placeholder="Listen port (e.g. 5000)" style={{ flexBasis: '175px', flexGrow: 0 }} type="number" />
        <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="Your server (e.g. http://127.0.0.1:5001)" onKeyDown={(e) => e.key === 'Enter' && submit()} />
        <button onClick={submit} disabled={!name || !port || !target}>Add</button>
      </div>
    </div>
  )
})

const API = 'http://localhost:3001/api'

async function api(endpoint, options = {}) {
  try {
    const res = await fetch(`${API}${endpoint}`, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
      body: options.body ? JSON.stringify(options.body) : undefined
    })
    return res.json()
  } catch (err) {
    return { status: 'error', detail: `Server unreachable - is the app running? (${err.message})` }
  }
}

export default function App() {
  const [scanPath, setScanPath] = useState('')
  const [scanResult, setScanResult] = useState(null)
  const [scanning, setScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(0)
  const [scanPhase, setScanPhase] = useState('')
  const [scanMetrics, setScanMetrics] = useState({
    indexedFiles: 0,
    scannedFiles: 0,
    totalFiles: null,
    pendingDirs: 0
  })
  const [activeScanJobId, setActiveScanJobId] = useState(null)
  const stopPollingRef = useRef(false)

  const [watchPath, setWatchPath] = useState('')
  const [watchedDirs, setWatchedDirs] = useState([])
  const [threats, setThreats] = useState([])

  const [cronExpr, setCronExpr] = useState('0 2 * * *')
  const [cronPath, setCronPath] = useState('')
  const [schedules, setSchedules] = useState([])

  const [quarantine, setQuarantine] = useState([])

  const [sigsStatus, setSigsStatus] = useState('')
  const [updatingSigs, setUpdatingSigs] = useState(false)
  const [launchingServer, setLaunchingServer] = useState(false)
  const [stoppingServer, setStoppingServer] = useState(false)
  const [restartingServer, setRestartingServer] = useState(false)
  const [stopStatus, setStopStatus] = useState('')

  const [proxies, setProxies] = useState([])
  const [proxyStats, setProxyStats] = useState(null)
  const [scanPolicy, setScanPolicy] = useState({
    scanConcurrency: 2,
    scanFileTimeoutMs: 60000,
    yaraScanTimeoutMs: 20000,
    scanMaxFileBytes: 0,
    scanExcludeExtensions: ''
  })
  const [savingScanPolicy, setSavingScanPolicy] = useState(false)
  const [scanPolicyStatus, setScanPolicyStatus] = useState('')

  const normalizeQuarantineEntries = useCallback((quarantined) => {
    if (!Array.isArray(quarantined)) return null
    return quarantined.map((item) => {
      if (typeof item === 'string') {
        return {
          quarantinePath: item,
          name: item.split(/[/\\]/).pop(),
          size: null,
          quarantinedAt: null,
          originalPath: null,
          canRestoreToOriginal: false
        }
      }
      return item
    })
  }, [])

  const refresh = useCallback(async () => {
    const [watched, sched, quarantined, threatLog] = await Promise.all([
      api('/watch'),
      api('/schedule'),
      api('/quarantine'),
      api('/watch/threats')
    ])

    if (Array.isArray(watched)) setWatchedDirs(watched)

    if (Array.isArray(sched)) {
      const normalized = sched.map((item) =>
        typeof item === 'string'
          ? { id: item, running: false, lastRun: null, lastError: null }
          : item
      )
      setSchedules(normalized)
    }

    const normalized = normalizeQuarantineEntries(quarantined)
    if (normalized) {
      setQuarantine(normalized)
    }
    if (Array.isArray(threatLog)) setThreats(threatLog)
  }, [normalizeQuarantineEntries])

  const refreshProxy = useCallback(async () => {
    const [list, stats] = await Promise.all([api('/proxy'), api('/proxy/stats')])
    if (Array.isArray(list)) setProxies(list)
    if (stats && !stats.status) setProxyStats(stats)
  }, [])

  const loadScanPolicy = useCallback(async () => {
    const result = await api('/settings/scan-policy')
    if (!result || result.status === 'error') return
    setScanPolicy({
      scanConcurrency: Number(result.scanConcurrency ?? 2),
      scanFileTimeoutMs: Number(result.scanFileTimeoutMs ?? 60000),
      yaraScanTimeoutMs: Number(result.yaraScanTimeoutMs ?? 20000),
      scanMaxFileBytes: Number(result.scanMaxFileBytes ?? 0),
      scanExcludeExtensions: String(result.scanExcludeExtensions ?? '')
    })
  }, [])

  useEffect(() => {
    refresh()
    refreshProxy()
    loadScanPolicy()

    const interval = setInterval(() => {
      api('/watch/threats').then((r) => {
        if (Array.isArray(r)) setThreats(r)
      })
      api('/quarantine').then((r) => {
        const normalized = normalizeQuarantineEntries(r)
        if (normalized) setQuarantine(normalized)
      })
      refreshProxy()
    }, 5000)

    return () => clearInterval(interval)
  }, [refresh, refreshProxy, normalizeQuarantineEntries, loadScanPolicy])

  const handleAddProxy = useCallback(async ({ name, listenPort, target }) => {
    const result = await api('/proxy', { method: 'POST', body: { name, listenPort, target } })
    if (result.ok) {
      refreshProxy()
    } else {
      alert(result.error)
    }
  }, [refreshProxy])

  async function handleRemoveProxy(id) {
    await api(`/proxy/${id}`, { method: 'DELETE' })
    refreshProxy()
  }

  async function handleRestoreQuarantine(entry) {
    const firstAttempt = await api('/quarantine/restore', {
      method: 'POST',
      body: { path: entry.quarantinePath }
    })

    if (firstAttempt.ok) {
      await refresh()
      return
    }

    if (String(firstAttempt.error || '').includes('Provide a restore destination path')) {
      const destination = window.prompt('Original path is unknown. Enter restore destination path:')
      if (!destination?.trim()) return

      const retry = await api('/quarantine/restore', {
        method: 'POST',
        body: { path: entry.quarantinePath, destinationPath: destination.trim() }
      })

      if (!retry.ok) {
        alert(retry.error || 'Failed to restore file')
        return
      }

      await refresh()
      return
    }

    alert(firstAttempt.error || 'Failed to restore file')
  }

  async function handleDeleteQuarantine(entry) {
    const confirmed = window.confirm(`Delete quarantined file permanently?\n\n${entry.name || entry.quarantinePath}`)
    if (!confirmed) return

    const result = await api('/quarantine', {
      method: 'DELETE',
      body: { path: entry.quarantinePath }
    })
    if (!result.ok) {
      alert(result.error || 'Failed to delete file')
      return
    }
    await refresh()
  }

  async function handleScan() {
    if (!scanPath.trim()) return
    stopPollingRef.current = false
    setScanning(true)
    setScanProgress(0)
    setScanPhase('Starting...')
    setScanMetrics({ indexedFiles: 0, scannedFiles: 0, totalFiles: null, pendingDirs: 0 })
    setScanResult(null)

    try {
      const start = await api('/scan/start', { method: 'POST', body: { path: scanPath } })
      if (!start.ok || !start.id) {
        setScanResult({ status: 'error', detail: start.error || 'Failed to start scan' })
        return
      }
      setActiveScanJobId(start.id)

      let complete = false
      while (!complete && !stopPollingRef.current) {
        await new Promise((resolve) => setTimeout(resolve, 300))
        const job = await api(`/scan/${start.id}`)

        if (typeof job.progress === 'number') {
          setScanProgress(job.progress)
        }
        if (job.metrics && typeof job.metrics === 'object') {
          setScanMetrics((prev) => ({ ...prev, ...job.metrics }))
        }
        if (typeof job.phase === 'string' && job.phase) {
          if (job.phase === 'indexing') setScanPhase('Indexing files...')
          else if (job.phase === 'scanning') setScanPhase('Scanning files...')
          else if (job.phase === 'done') setScanPhase('Finishing...')
        }

        if (job.status === 'done') {
          setScanResult(job.result || { status: 'error', detail: 'No scan result returned' })
          if (job.result?.status === 'threat') {
            await refresh()
          }
          complete = true
        } else if (job.status === 'canceled') {
          setScanResult(job.result || { status: 'stopped', detail: 'Scan stopped by user' })
          complete = true
        } else if (job.status === 'error') {
          setScanResult({ status: 'error', detail: job.error || 'Scan failed' })
          complete = true
        } else if (job.error) {
          setScanResult({ status: 'error', detail: job.error || 'Scan failed' })
          complete = true
        }
      }
    } finally {
      setScanning(false)
      setScanPhase('')
      setActiveScanJobId(null)
    }
  }

  async function handleStopScan() {
    if (!activeScanJobId) return
    stopPollingRef.current = true
    setScanPhase('Stopping scan...')
    const result = await api(`/scan/${activeScanJobId}/stop`, { method: 'POST' })
    if (result.ok) {
      setScanResult({ status: 'stopped', detail: 'Scan stopped by user' })
    } else {
      setScanResult({ status: 'error', detail: result.error || 'Failed to stop scan' })
    }
    setScanning(false)
    setScanPhase('')
    setActiveScanJobId(null)
  }

  async function handleWatch(dirPath, active) {
    await api('/watch', { method: 'POST', body: { path: dirPath, active } })
    setWatchPath('')
    const dirs = await api('/watch')
    if (Array.isArray(dirs)) setWatchedDirs(dirs)
  }

  async function handleSchedule() {
    if (!cronExpr.trim() || !cronPath.trim()) return

    const result = await api('/schedule', { method: 'POST', body: { cron: cronExpr, path: cronPath } })
    if (result.ok) {
      setCronPath('')
      const sched = await api('/schedule')
      if (Array.isArray(sched)) {
        const normalized = sched.map((item) =>
          typeof item === 'string'
            ? { id: item, running: false, lastRun: null, lastError: null }
            : item
        )
        setSchedules(normalized)
      }
    } else {
      alert(result.error)
    }
  }

  async function handleUpdateSigs() {
    setUpdatingSigs(true)
    setSigsStatus('Running freshclam...')
    const result = await api('/update-signatures', { method: 'POST' })
    setSigsStatus(result.message || result.detail)
    setUpdatingSigs(false)
  }

  async function handleStopServer() {
    setStoppingServer(true)
    const result = await api('/stop-server', { method: 'POST' })
    setStopStatus(result.message || result.error || result.detail || 'Stop command sent.')
    setStoppingServer(false)
  }

  async function handleLaunchServer() {
    setLaunchingServer(true)
    const result = await api('/launch-server', { method: 'POST' })
    if (result?.status === 'error') {
      setStopStatus('Backend is offline. Start ShieldAV with launch.bat or your desktop shortcut.')
    } else {
      setStopStatus(result.message || result.error || result.detail || 'Launch command sent.')
    }
    setLaunchingServer(false)
  }

  async function handleRestartServer() {
    setRestartingServer(true)
    const result = await api('/restart-server', { method: 'POST' })
    setStopStatus(result.message || result.error || result.detail || 'Restart command sent.')
    setRestartingServer(false)
  }

  async function handleSaveScanPolicy() {
    setSavingScanPolicy(true)
    setScanPolicyStatus('')
    try {
      const payload = {
        scanConcurrency: Number(scanPolicy.scanConcurrency),
        scanFileTimeoutMs: Number(scanPolicy.scanFileTimeoutMs),
        yaraScanTimeoutMs: Number(scanPolicy.yaraScanTimeoutMs),
        scanMaxFileBytes: Number(scanPolicy.scanMaxFileBytes),
        scanExcludeExtensions: String(scanPolicy.scanExcludeExtensions || '')
      }
      const result = await api('/settings/scan-policy', { method: 'POST', body: payload })
      if (!result.ok) {
        setScanPolicyStatus(result.error || 'Failed to save scan policy')
        return
      }
      if (result.policy) {
        setScanPolicy({
          scanConcurrency: Number(result.policy.scanConcurrency),
          scanFileTimeoutMs: Number(result.policy.scanFileTimeoutMs),
          yaraScanTimeoutMs: Number(result.policy.yaraScanTimeoutMs),
          scanMaxFileBytes: Number(result.policy.scanMaxFileBytes),
          scanExcludeExtensions: String(result.policy.scanExcludeExtensions || '')
        })
      }
      setScanPolicyStatus('Scan policy saved. New values apply to new scans immediately.')
    } finally {
      setSavingScanPolicy(false)
    }
  }

  const scanResultClass = scanResult ? `result ${scanResult.status}` : ''
  const concurrencyValue = Math.min(16, Math.max(1, Number(scanPolicy.scanConcurrency) || 1))
  const clamTimeoutSec = Math.min(180, Math.max(5, Math.round((Number(scanPolicy.scanFileTimeoutMs) || 60000) / 1000)))
  const yaraTimeoutSec = Math.min(180, Math.max(5, Math.round((Number(scanPolicy.yaraScanTimeoutMs) || 20000) / 1000)))
  const maxFileSizeMb = Math.min(2048, Math.max(0, Math.round((Number(scanPolicy.scanMaxFileBytes) || 0) / (1024 * 1024))))

  return (
    <div className="app">
      <div className="header">
        <div className="logo">[ ]</div>
        <h1>ShieldAV</h1>
        <p className="tagline">ClamAV | YARA | Real-Time</p>
      </div>

      <section className="card">
        <h2>Server Control</h2>
        <p className="hint">Launch, restart, or stop the local ShieldAV backend process.</p>
        <div className="server-actions">
          <button onClick={handleLaunchServer} disabled={launchingServer || restartingServer || stoppingServer}>
            {launchingServer ? 'Launching...' : 'Launch ShieldAV'}
          </button>
          <button onClick={handleRestartServer} disabled={launchingServer || restartingServer || stoppingServer}>
            {restartingServer ? 'Restarting...' : 'Restart ShieldAV'}
          </button>
          <button className="btn-danger" onClick={handleStopServer} disabled={launchingServer || stoppingServer || restartingServer}>
            {stoppingServer ? 'Stopping...' : 'Stop ShieldAV'}
          </button>
        </div>
        {stopStatus && <div className="result">{stopStatus}</div>}
      </section>

      <section className="card">
        <h2>Scan File or Directory</h2>
        {scanning && (
          <div className="scan-progress-wrap">
            <div className="scan-progress-stack">
              <div
                className="scan-progress-wheel"
                style={{ '--scan-progress': `${scanProgress}%` }}
              >
                <span>{scanProgress}%</span>
              </div>
              {scanPhase && <div className="scan-progress-label">{scanPhase}</div>}
              {scanning && (
                <div className="scan-progress-label">
                  {scanPhase.includes('Indexing')
                    ? `Indexing in progress | Indexed files: ${scanMetrics.indexedFiles} | Pending folders: ${scanMetrics.pendingDirs}`
                    : `Scanned files: ${scanMetrics.scannedFiles}${scanMetrics.totalFiles !== null ? ` / ${scanMetrics.totalFiles}` : ''}`}
                </div>
              )}
            </div>
          </div>
        )}
        <div className="input-row">
          <input
            value={scanPath}
            onChange={(e) => setScanPath(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleScan()}
            placeholder="C:\\path\\to\\file.exe"
          />
          <button onClick={handleScan} disabled={scanning}>
            {scanning ? 'Scanning...' : 'Scan'}
          </button>
          {scanning && (
            <button className="btn-danger" onClick={handleStopScan}>
              Stop Scan
            </button>
          )}
        </div>
        {scanResult && (
          <div className={scanResultClass}>
            {scanResult.status === 'clean' && (
              <>Clean - no threats found{scanResult.warning && <><br /><span className="warn-text">Warning: {scanResult.warning}</span></>}</>
            )}
            {scanResult.status === 'threat' && (
              <><span className="badge threat">THREAT</span> [{scanResult.engine}] {scanResult.detail}</>
            )}
            {scanResult.status === 'error' && (
              <><span className="badge error">ERROR</span> {scanResult.detail}</>
            )}
            {scanResult.status === 'stopped' && (
              <><span className="badge error">STOPPED</span> {scanResult.detail}</>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <h2>
          Real-Time Protection
          <span className={`pill ${watchedDirs.length > 0 ? 'on' : 'off'}`}>
            {watchedDirs.length > 0 ? `ACTIVE (${watchedDirs.length})` : 'OFF'}
          </span>
        </h2>
        <p className="hint">Watches directories - scans and auto-quarantines files as they appear.</p>
        <div className="input-row">
          <input
            value={watchPath}
            onChange={(e) => setWatchPath(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleWatch(watchPath, true)}
            placeholder="C:\\Users\\YourName\\Downloads"
          />
          <button onClick={() => handleWatch(watchPath, true)} disabled={!watchPath.trim()}>
            Watch
          </button>
        </div>
        {watchedDirs.length > 0 ? (
          <ul className="list">
            {watchedDirs.map((dir) => (
              <li key={dir}>
                <span className="list-icon">*</span>
                <span className="list-text">{dir}</span>
                <button className="btn-sm btn-danger" onClick={() => handleWatch(dir, false)}>Stop</button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No directories being watched.</p>
        )}
        {threats.length > 0 && (
          <div className="threat-log">
            <div className="threat-log-title">Recent Auto-Quarantined Threats</div>
            {threats.slice(0, 5).map((t, i) => (
              <div key={i} className="threat-item">
                <div className="threat-path">{t.filePath}</div>
                <div className="threat-meta">{t.engine} | {t.timestamp}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <h2>Scheduled Scans</h2>
        <div className="input-row">
          <input
            value={cronExpr}
            onChange={(e) => setCronExpr(e.target.value)}
            placeholder="Cron (e.g. 0 2 * * *)"
            style={{ flexBasis: '190px', flexGrow: 0 }}
          />
          <input
            value={cronPath}
            onChange={(e) => setCronPath(e.target.value)}
            placeholder="Directory to scan"
          />
          <button onClick={handleSchedule}>Add</button>
        </div>
        {schedules.length > 0 ? (
          <ul className="list">
            {schedules.map((s) => (
              <li key={s.id}>
                <span className="list-icon">-</span>
                <span className="list-text">{s.id}</span>
                <span className="proxy-stats">{s.running ? 'running' : 'idle'}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No scheduled scans.</p>
        )}
      </section>

      <section className="card">
        <h2>Quarantine</h2>
        {quarantine.length > 0 ? (
          <ul className="list">
            {quarantine.map((entry) => (
              <li key={entry.quarantinePath}>
                <span className="list-icon">x</span>
                <span className="list-text">
                  {entry.name || entry.quarantinePath}
                  {entry.originalPath ? <span className="threat-meta"> | from {entry.originalPath}</span> : null}
                </span>
                <button className="btn-sm" onClick={() => handleRestoreQuarantine(entry)}>Restore</button>
                <button className="btn-sm btn-danger" onClick={() => handleDeleteQuarantine(entry)}>Delete</button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">Quarantine is empty.</p>
        )}
      </section>

      <section className="card">
        <h2>
          Server Bot Protection
          <span className={`pill ${proxies.length > 0 ? 'on' : 'off'}`}>
            {proxies.length > 0 ? `${proxies.length} ACTIVE` : 'OFF'}
          </span>
        </h2>
        <p className="hint">
          Add your server below. Point your Cloudflare tunnel at the listen port - traffic gets filtered before reaching your app.
        </p>

        <ProxyForm onAdd={handleAddProxy} />

        {proxies.length > 0 && (
          <ul className="list" style={{ marginTop: 14 }}>
            {proxies.map((p) => (
              <li key={p.id}>
                <span className="list-icon">[ ]</span>
                <span className="list-text">
                  <strong>{p.name}</strong>
                  <span className="proxy-route"> :{p.listenPort} -&gt; {p.target}</span>
                </span>
                <span className="proxy-stats">{p.stats.requests} req | {p.stats.blocked} blocked</span>
                <button className="btn-sm btn-danger" onClick={() => handleRemoveProxy(p.id)}>Remove</button>
              </li>
            ))}
          </ul>
        )}

        {proxyStats && (proxyStats.blocked > 0 || (proxyStats.recentEvents?.length > 0)) && (
          <div className="threat-log" style={{ marginTop: 16 }}>
            <div className="proxy-stat-row">
              <span>IPs currently blocked: <strong>{proxyStats.blocked}</strong></span>
              <span>IPs tracked: <strong>{proxyStats.tracked}</strong></span>
            </div>
            {proxyStats.recentEvents?.length > 0 && (
              <>
                <div className="threat-log-title" style={{ marginTop: 12 }}>Recent Events</div>
                {proxyStats.recentEvents.slice(0, 8).map((e, i) => (
                  <div key={i} className="threat-item">
                    <div className="threat-path">
                      <span className={`event-badge ${e.type}`}>{e.type.replace('_', ' ')}</span>
                      {' '}{e.ip}
                      {e.path && <span className="threat-meta"> | {e.path}</span>}
                      {e.ua && <span className="threat-meta"> | {e.ua}</span>}
                    </div>
                    <div className="threat-meta">{e.timestamp}</div>
                  </div>
                ))}
              </>
            )}
          </div>
        )}

        {proxies.length === 0 && !proxyStats?.recentEvents?.length && (
          <p className="muted">No protected servers. Add one above.</p>
        )}
      </section>

      <section className="card">
        <h2>Virus Signatures</h2>
        <p className="hint">Runs freshclam locally. GitHub Actions keeps YARA rules updated daily.</p>
        <button onClick={handleUpdateSigs} disabled={updatingSigs}>
          {updatingSigs ? 'Updating...' : 'Update Signatures'}
        </button>
        {sigsStatus && <div className="result">{sigsStatus}</div>}
      </section>

      <section className="card">
        <h2>Scan Policy</h2>
        <p className="hint">Tune speed vs resource use. Dials update live and apply to new scans right away.</p>
        <div className="dial-grid">
          <div className="dial-control">
            <label className="dial-title" htmlFor="dial-concurrency">Scan Workers</label>
            <div
              className="dial-wheel"
              style={{ '--dial-progress': `${((concurrencyValue - 1) / 15) * 100}%` }}
            >
              <div className="dial-wheel-inner">
                <strong>{concurrencyValue}</strong>
                <span>workers</span>
              </div>
            </div>
            <input
              id="dial-concurrency"
              className="dial-range"
              type="range"
              min="1"
              max="16"
              step="1"
              value={concurrencyValue}
              onChange={(e) => setScanPolicy((prev) => ({ ...prev, scanConcurrency: Number(e.target.value) }))}
            />
            <p className="dial-help">How many files scan in parallel. Higher is faster, but uses more CPU and disk.</p>
          </div>

          <div className="dial-control">
            <label className="dial-title" htmlFor="dial-clam-timeout">ClamAV Timeout</label>
            <div
              className="dial-wheel"
              style={{ '--dial-progress': `${((clamTimeoutSec - 5) / 175) * 100}%` }}
            >
              <div className="dial-wheel-inner">
                <strong>{clamTimeoutSec}s</strong>
                <span>per file</span>
              </div>
            </div>
            <input
              id="dial-clam-timeout"
              className="dial-range"
              type="range"
              min="5"
              max="180"
              step="5"
              value={clamTimeoutSec}
              onChange={(e) => {
                const sec = Number(e.target.value)
                setScanPolicy((prev) => ({ ...prev, scanFileTimeoutMs: sec * 1000 }))
              }}
            />
            <p className="dial-help">Maximum time ClamAV can spend on one file before that file is skipped.</p>
          </div>

          <div className="dial-control">
            <label className="dial-title" htmlFor="dial-yara-timeout">YARA Timeout</label>
            <div
              className="dial-wheel"
              style={{ '--dial-progress': `${((yaraTimeoutSec - 5) / 175) * 100}%` }}
            >
              <div className="dial-wheel-inner">
                <strong>{yaraTimeoutSec}s</strong>
                <span>per file</span>
              </div>
            </div>
            <input
              id="dial-yara-timeout"
              className="dial-range"
              type="range"
              min="5"
              max="180"
              step="5"
              value={yaraTimeoutSec}
              onChange={(e) => {
                const sec = Number(e.target.value)
                setScanPolicy((prev) => ({ ...prev, yaraScanTimeoutMs: sec * 1000 }))
              }}
            />
            <p className="dial-help">Maximum time YARA rules can evaluate one file before timing out.</p>
          </div>

          <div className="dial-control">
            <label className="dial-title" htmlFor="dial-max-size">Max File Size</label>
            <div
              className="dial-wheel"
              style={{ '--dial-progress': `${(maxFileSizeMb / 2048) * 100}%` }}
            >
              <div className="dial-wheel-inner">
                <strong>{maxFileSizeMb === 0 ? 'Off' : `${maxFileSizeMb}MB`}</strong>
                <span>scan cap</span>
              </div>
            </div>
            <input
              id="dial-max-size"
              className="dial-range"
              type="range"
              min="0"
              max="2048"
              step="64"
              value={maxFileSizeMb}
              onChange={(e) => {
                const mb = Number(e.target.value)
                setScanPolicy((prev) => ({ ...prev, scanMaxFileBytes: mb * 1024 * 1024 }))
              }}
            />
            <p className="dial-help">Skips files larger than this size. Set to Off to allow any size.</p>
          </div>
        </div>
        <div className="input-row" style={{ marginTop: 8 }}>
          <input
            value={scanPolicy.scanExcludeExtensions}
            onChange={(e) => setScanPolicy((prev) => ({ ...prev, scanExcludeExtensions: e.target.value }))}
            placeholder=".mp4,.mkv,.iso (optional)"
          />
          <button onClick={handleSaveScanPolicy} disabled={savingScanPolicy}>
            {savingScanPolicy ? 'Saving...' : 'Save Policy'}
          </button>
        </div>
        {scanPolicyStatus && <div className="result">{scanPolicyStatus}</div>}
      </section>
    </div>
  )
}
