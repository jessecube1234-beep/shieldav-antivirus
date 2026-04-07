const cron = require('node-cron')
const path = require('path')
const fs = require('fs')
const { scanFile } = require('./scanner')
const { moveToQuarantine, isPathInQuarantine } = require('./quarantine')

const jobs = new Map()
const fsAsync = fs.promises
const SCHEDULE_SCAN_CONCURRENCY = Number(process.env.SCHEDULER_SCAN_CONCURRENCY || 2)
const SCHEDULE_MAX_FILES = Number(process.env.SCHEDULER_MAX_FILES_PER_RUN || 5000)

function add(cronExpr, dirPath) {
  if (!cron.validate(cronExpr)) {
    throw new Error(`Invalid cron expression: "${cronExpr}"`)
  }

  const id = `${cronExpr}::${dirPath}`
  if (jobs.has(id)) return id

  const state = { running: false, lastRun: null, lastError: null }
  const job = cron.schedule(cronExpr, async () => {
    if (state.running) {
      console.log(`[Scheduler] Skipping ${dirPath}; previous run still active`)
      return
    }
    state.running = true
    state.lastRun = new Date().toISOString()
    state.lastError = null
    console.log(`[Scheduler] Scanning ${dirPath}`)
    try {
      await walkAndScan(dirPath)
    } catch (err) {
      state.lastError = err.message
      console.error(`[Scheduler] Error scanning ${dirPath}:`, err.message)
    } finally {
      state.running = false
    }
  })

  jobs.set(id, { id, dirPath, cronExpr, job, state })
  return id
}

async function walkAndScan(rootPath) {
  const dirs = [rootPath]
  const files = []

  while (dirs.length > 0 && files.length < SCHEDULE_MAX_FILES) {
    const dirPath = dirs.pop()
    if (isPathInQuarantine(dirPath)) continue
    let entries
    try {
      entries = await fsAsync.readdir(dirPath, { withFileTypes: true })
    } catch {
      continue
    }

    for (const entry of entries) {
      const full = path.join(dirPath, entry.name)
      if (entry.isSymbolicLink()) {
        continue
      }
      if (entry.isDirectory() && !isPathInQuarantine(full)) {
        dirs.push(full)
      } else if (entry.isFile()) {
        files.push(full)
      }

      if (files.length >= SCHEDULE_MAX_FILES) break
    }
  }

  let index = 0
  const workers = Array.from({ length: SCHEDULE_SCAN_CONCURRENCY }, async () => {
    while (index < files.length) {
      const filePath = files[index++]
      try {
        const result = await scanFile(filePath)
        if (result.status === 'threat') {
          try {
            const quarantinePath = await moveToQuarantine(filePath)
            console.log(`[Scheduler] Threat in ${filePath}; auto-quarantined to ${quarantinePath}`)
          } catch (quarantineErr) {
            console.error(`[Scheduler] Threat in ${filePath}; quarantine failed: ${quarantineErr.message}`)
          }
        }
      } catch {
        // continue
      }
    }
  })

  await Promise.all(workers)
}

function list() {
  return Array.from(jobs.values()).map(({ id, state }) => ({
    id,
    running: state.running,
    lastRun: state.lastRun,
    lastError: state.lastError
  }))
}

module.exports = { add, list }
