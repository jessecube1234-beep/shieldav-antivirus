const { spawn } = require('child_process')
const path = require('path')
const fs = require('fs')
const { isPathInQuarantine } = require('./quarantine')
const { getScanPolicy } = require('./settings')

const RULES_PATH = path.join(__dirname, '../rules.yar')
const CLAMSCAN = 'C:\\Program Files\\ClamAV\\clamscan.exe'
const DB_DIR = path.join(__dirname, '../clamav-db')

function exclusionSetFromPolicy(policy) {
  return new Set(
    String(policy?.scanExcludeExtensions || '')
      .split(',')
      .map((ext) => ext.trim().toLowerCase())
      .filter(Boolean)
  )
}

function runCommand(command, args, { shouldAbort = null, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { windowsHide: true })
    let stdout = ''
    let stderr = ''
    let finished = false
    let aborted = false
    let timedOut = false

    const finish = (result) => {
      if (finished) return
      finished = true
      clearTimeout(timeoutId)
      clearInterval(abortPollId)
      resolve(result)
    }

    const killChild = () => {
      try {
        child.kill('SIGTERM')
      } catch {
        // ignore kill errors
      }
    }

    const timeoutId = setTimeout(() => {
      timedOut = true
      killChild()
    }, timeoutMs)

    const abortPollId = setInterval(() => {
      if (!shouldAbort || !shouldAbort()) return
      aborted = true
      killChild()
    }, 100)

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString()
      if (stdout.length > 1024 * 1024) stdout = stdout.slice(-1024 * 1024)
    })

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString()
      if (stderr.length > 1024 * 1024) stderr = stderr.slice(-1024 * 1024)
    })

    child.on('error', (err) => {
      if (finished) return
      finished = true
      clearTimeout(timeoutId)
      clearInterval(abortPollId)
      reject(err)
    })

    child.on('close', (code, signal) => {
      finish({ code: code ?? null, signal, stdout, stderr, aborted, timedOut })
    })
  })
}

function summarizeAccessWarnings(output = '') {
  const denied = (output.match(/Permission denied/g) || []).length
  const missing = (output.match(/No such file or directory/g) || []).length
  const inaccessible = (output.match(/Can't access file/g) || []).length
  const descriptor = (output.match(/Can't fstat descriptor/gi) || []).length
  const scanDesc = (output.match(/cl_scandesc_callback/gi) || []).length
  const skipped = denied + missing + inaccessible + Math.max(descriptor, scanDesc)
  if (skipped === 0) return null
  return `${skipped} file(s) skipped (unreadable, missing, or locked during scan)`
}

function skipWarning(reason) {
  return `1 file(s) skipped (${reason})`
}

async function scanFile(filePath, shouldAbort = null, policy = null) {
  const activePolicy = policy || getScanPolicy()
  const exclusionSet = exclusionSetFromPolicy(activePolicy)

  let isDirectory = false
  let stat = null

  try {
    stat = await fs.promises.stat(filePath)
    isDirectory = stat.isDirectory()
  } catch {
    // Let clamscan handle invalid paths so response format stays consistent.
  }

  if (shouldAbort && shouldAbort()) {
    return { status: 'stopped', detail: 'Scan stopped by user' }
  }

  if (stat && stat.isFile()) {
    const ext = path.extname(filePath).toLowerCase()
    if (exclusionSet.has(ext)) {
      return { status: 'clean', warning: skipWarning(`excluded extension: ${ext}`) }
    }
    if (activePolicy.scanMaxFileBytes > 0 && stat.size > activePolicy.scanMaxFileBytes) {
      return { status: 'clean', warning: skipWarning(`larger than max size policy (${activePolicy.scanMaxFileBytes} bytes)`) }
    }
  }

  const clamArgs = ['--no-summary', `--database=${DB_DIR}`]
  if (isDirectory) clamArgs.push('-r')
  clamArgs.push(filePath)

  try {
    const { code, stdout, stderr, aborted, timedOut } = await runCommand(CLAMSCAN, clamArgs, {
      shouldAbort,
      timeoutMs: activePolicy.scanFileTimeoutMs
    })
    if (aborted) return { status: 'stopped', detail: 'Scan stopped by user' }
    if (timedOut) return { status: 'clean', warning: skipWarning(`clamav timeout after ${activePolicy.scanFileTimeoutMs}ms`) }
    if (code !== 0) throw { stdout, stderr, message: `clamscan exited with code ${code}` }
    const warning = summarizeAccessWarnings(`${stderr}\n${stdout}`)
    return warning ? { status: 'clean', warning } : { status: 'clean' }
  } catch (err) {
    const stdout = err.stdout || ''
    const stderr = err.stderr || ''

    if (stdout.includes('FOUND')) {
      return { status: 'threat', engine: 'clamav', detail: stdout.trim() }
    }

    // ClamAV can still emit non-zero when only permission issues occurred.
    const accessWarning = summarizeAccessWarnings(`${stderr}\n${stdout}`)
    if (accessWarning) {
      return { status: 'clean', warning: accessWarning }
    }

    return { status: 'error', detail: `ClamAV: ${stderr || err.message}` }
  }
}

async function runYara(filePath, shouldAbort = null, policy = null) {
  const activePolicy = policy || getScanPolicy()
  try {
    if (shouldAbort && shouldAbort()) return { status: 'stopped', detail: 'Scan stopped by user' }

    const { code, stdout, aborted, timedOut } = await runCommand('yara', [RULES_PATH, filePath], {
      shouldAbort,
      timeoutMs: activePolicy.yaraScanTimeoutMs
    })
    if (aborted) return { status: 'stopped', detail: 'Scan stopped by user' }
    if (timedOut) return { status: 'clean', warning: skipWarning(`yara timeout after ${activePolicy.yaraScanTimeoutMs}ms`) }
    if (code !== 0 && code !== 1) throw { stdout }
    if (stdout.trim()) {
      return { status: 'threat', engine: 'yara', detail: stdout.trim() }
    }
  } catch (err) {
    if (err.stdout && err.stdout.trim()) {
      return { status: 'threat', engine: 'yara', detail: err.stdout.trim() }
    }
    // YARA not installed - skip silently.
  }
  return null
}

async function scanSinglePath(filePath, shouldAbort = null, policy = null) {
  const activePolicy = policy || getScanPolicy()
  const clam = await scanFile(filePath, shouldAbort, activePolicy)
  if (clam.status === 'threat' || clam.status === 'error' || clam.status === 'stopped') return clam

  const yaraResult = await runYara(filePath, shouldAbort, activePolicy)
  if (yaraResult) return yaraResult

  return clam
}

async function collectFiles(rootPath, maxFiles = 50000, onDiscover = null, shouldAbort = null) {
  const queue = [rootPath]
  const files = []
  let processedEntries = 0
  let processedDirs = 0

  while (queue.length > 0 && files.length < maxFiles) {
    if (shouldAbort && shouldAbort()) return null

    const current = queue.pop()
    processedDirs += 1
    let stat

    if (onDiscover) {
      onDiscover({
        processedEntries,
        processedDirs,
        discoveredFiles: files.length,
        pendingDirs: queue.length + 1
      })
    }

    try {
      stat = await fs.promises.stat(current)
    } catch {
      continue
    }

    if (stat.isFile()) {
      files.push(current)
      continue
    }

    if (!stat.isDirectory()) continue
    if (isPathInQuarantine(current)) continue

    let entries = []
    try {
      entries = await fs.promises.readdir(current, { withFileTypes: true })
    } catch {
      continue
    }

    for (const entry of entries) {
      if (shouldAbort && shouldAbort()) return null

      const fullPath = path.join(current, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isFile()) files.push(fullPath)
      else if (entry.isDirectory() && !isPathInQuarantine(fullPath)) queue.push(fullPath)
      processedEntries += 1

      if (onDiscover && processedEntries % 25 === 0) {
        onDiscover({
          processedEntries,
          processedDirs,
          discoveredFiles: files.length,
          pendingDirs: queue.length
        })
      }

      if (files.length >= maxFiles) break
    }
  }

  return files
}

async function scanPath(filePath, onProgress = null, shouldAbort = null) {
  const policy = getScanPolicy()
  let stat
  try {
    stat = await fs.promises.stat(filePath)
  } catch {
    return { status: 'error', detail: 'Path does not exist or cannot be accessed' }
  }

  if (stat.isFile()) {
    if (onProgress) {
      onProgress({
        progress: 10,
        phase: 'scanning',
        stats: { indexedFiles: 1, totalFiles: 1, scannedFiles: 0, pendingDirs: 0 }
      })
    }
    const result = await scanSinglePath(filePath, shouldAbort, policy)
    if (onProgress) {
      onProgress({
        progress: 100,
        phase: 'done',
        stats: { indexedFiles: 1, totalFiles: 1, scannedFiles: 1, pendingDirs: 0 }
      })
    }
    if (result.status === 'threat') {
      return { ...result, threatPath: filePath }
    }
    return result
  }

  if (!stat.isDirectory()) {
    return { status: 'error', detail: 'Path must be a file or directory' }
  }

  if (onProgress) {
    onProgress({
      progress: 1,
      phase: 'indexing',
      stats: { indexedFiles: 0, totalFiles: null, scannedFiles: 0, pendingDirs: 1 }
    })
  }
  const files = await collectFiles(filePath, 50000, ({ processedEntries, discoveredFiles, pendingDirs }) => {
    if (!onProgress) return
    // Indexing uses a live queue, so base progress on processed work vs pending work.
    const processedWork = processedEntries + discoveredFiles
    const totalWork = processedWork + pendingDirs
    const indexingProgress = Math.min(25, Math.max(1, Math.round((processedWork / Math.max(1, totalWork)) * 25)))
    onProgress({
      progress: indexingProgress,
      phase: 'indexing',
      stats: { indexedFiles: discoveredFiles, totalFiles: null, scannedFiles: 0, pendingDirs }
    })
  }, shouldAbort)
  if (files === null) {
    return { status: 'stopped', detail: 'Scan stopped by user' }
  }
  if (files.length === 0) {
    if (onProgress) {
      onProgress({
        progress: 100,
        phase: 'done',
        stats: { indexedFiles: 0, totalFiles: 0, scannedFiles: 0, pendingDirs: 0 }
      })
    }
    return { status: 'clean', warning: 'No readable files found in directory' }
  }

  const warnings = []
  if (onProgress) {
    onProgress({
      progress: 25,
      phase: 'scanning',
      stats: { indexedFiles: files.length, totalFiles: files.length, scannedFiles: 0, pendingDirs: 0 }
    })
  }

  const workerCount = Math.min(policy.scanConcurrency, files.length)
  let nextIndex = 0
  let scannedCount = 0
  let terminalResult = null
  let lastProgressEmit = 0

  const emitProgress = (force = false) => {
    if (!onProgress) return
    const now = Date.now()
    if (!force && now - lastProgressEmit < 120) return
    lastProgressEmit = now
    const pct = 25 + Math.min(75, Math.round((scannedCount / files.length) * 75))
    onProgress({
      progress: pct,
      phase: 'scanning',
      stats: { indexedFiles: files.length, totalFiles: files.length, scannedFiles: scannedCount, pendingDirs: 0 }
    })
  }

  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      if (terminalResult) return
      if (shouldAbort && shouldAbort()) {
        if (!terminalResult) terminalResult = { status: 'stopped', detail: 'Scan stopped by user' }
        return
      }

      const index = nextIndex
      nextIndex += 1
      if (index >= files.length) return

      const target = files[index]
      const result = await scanSinglePath(target, shouldAbort, policy)
      scannedCount += 1

      if (result.status === 'threat') {
        if (!terminalResult) {
          terminalResult = {
            ...result,
            detail: `${target}: ${result.detail}`
          }
          if (!terminalResult.threatPath) terminalResult.threatPath = target
        }
        emitProgress(true)
        return
      }

      if (result.status === 'error') {
        if (!terminalResult) {
          terminalResult = {
            status: 'error',
            detail: `${target}: ${result.detail}`
          }
        }
        emitProgress(true)
        return
      }

      if (result.status === 'stopped') {
        if (!terminalResult) terminalResult = result
        emitProgress(true)
        return
      }

      if (result.warning) warnings.push(result.warning)
      emitProgress(false)
    }
  })

  await Promise.all(workers)

  if (terminalResult) {
    if (onProgress) {
      onProgress({
        progress: 100,
        phase: 'done',
        stats: { indexedFiles: files.length, totalFiles: files.length, scannedFiles: scannedCount, pendingDirs: 0 }
      })
    }
    return terminalResult
  }

  if (warnings.length > 0) {
    if (onProgress) {
      onProgress({
        progress: 100,
        phase: 'done',
        stats: { indexedFiles: files.length, totalFiles: files.length, scannedFiles: files.length, pendingDirs: 0 }
      })
    }
    const uniqueWarnings = Array.from(new Set(warnings))
    return { status: 'clean', warning: uniqueWarnings.join(' | ') }
  }

  if (onProgress) {
    onProgress({
      progress: 100,
      phase: 'done',
      stats: { indexedFiles: files.length, totalFiles: files.length, scannedFiles: files.length, pendingDirs: 0 }
    })
  }
  return { status: 'clean' }
}

module.exports = { scanFile: scanSinglePath, scanPath }
