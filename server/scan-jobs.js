const { scanPath } = require('./scanner')
const { moveToQuarantine, isPathInQuarantine } = require('./quarantine')

const jobs = new Map()
const MAX_AGE_MS = 60 * 60 * 1000

function cleanupOldJobs() {
  const now = Date.now()
  for (const [id, job] of jobs.entries()) {
    if (now - job.updatedAt > MAX_AGE_MS) {
      jobs.delete(id)
    }
  }
}

function createJob(scanPathInput) {
  cleanupOldJobs()

  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`
  const job = {
    id,
    path: scanPathInput,
    status: 'queued',
    phase: 'queued',
    cancelRequested: false,
    progress: 0,
    metrics: {
      indexedFiles: 0,
      scannedFiles: 0,
      totalFiles: null,
      pendingDirs: 0
    },
    result: null,
    error: null,
    createdAt: Date.now(),
    updatedAt: Date.now()
  }

  jobs.set(id, job)

  ;(async () => {
    try {
      job.status = 'running'
      job.phase = 'starting'
      job.updatedAt = Date.now()

      const result = await scanPath(scanPathInput, (update) => {
        if (typeof update === 'number') {
          job.progress = update
        } else if (update && typeof update === 'object') {
          if (typeof update.progress === 'number') job.progress = update.progress
          if (typeof update.phase === 'string' && update.phase) job.phase = update.phase
          if (update.stats && typeof update.stats === 'object') {
            job.metrics = {
              ...job.metrics,
              ...update.stats
            }
          }
        }
        job.updatedAt = Date.now()
      }, () => job.cancelRequested)

      if (job.cancelRequested || result?.status === 'stopped') {
        job.result = result || { status: 'stopped', detail: 'Scan stopped by user' }
        job.status = 'canceled'
        job.phase = 'canceled'
        job.updatedAt = Date.now()
        return
      }

      job.result = await applyAutoQuarantineIfThreat(result)
      job.progress = 100
      job.status = 'done'
      job.phase = 'done'
      job.updatedAt = Date.now()
    } catch (err) {
      job.status = 'error'
      job.phase = 'error'
      job.error = err.message
      job.updatedAt = Date.now()
    }
  })()

  return id
}

async function applyAutoQuarantineIfThreat(result) {
  if (!result || result.status !== 'threat') return result

  const targetPath = result.threatPath
  if (!targetPath) {
    return {
      ...result,
      quarantined: false,
      quarantineError: 'Threat path unavailable, auto-quarantine skipped'
    }
  }

  if (isPathInQuarantine(targetPath)) {
    return {
      ...result,
      quarantined: true,
      quarantinePath: targetPath,
      detail: `${result.detail} | Already in quarantine`
    }
  }

  try {
    const quarantinePath = await moveToQuarantine(targetPath)
    return {
      ...result,
      quarantined: true,
      quarantinePath,
      detail: `${result.detail} | Auto-quarantined to: ${quarantinePath}`
    }
  } catch (err) {
    return {
      ...result,
      quarantined: false,
      quarantineError: err.message,
      detail: `${result.detail} | Auto-quarantine failed: ${err.message}`
    }
  }
}

function cancelJob(id) {
  const job = jobs.get(id)
  if (!job) return { ok: false, error: 'Scan job not found' }
  if (job.status !== 'queued' && job.status !== 'running') {
    return { ok: false, error: `Cannot stop scan in status: ${job.status}` }
  }

  job.cancelRequested = true
  job.phase = 'canceling'
  job.updatedAt = Date.now()
  return { ok: true, id }
}

function getJob(id) {
  const job = jobs.get(id)
  if (!job) return null

  return {
    id: job.id,
    path: job.path,
    status: job.status,
    phase: job.phase,
    cancelRequested: job.cancelRequested,
    progress: job.progress,
    metrics: job.metrics,
    result: job.result,
    error: job.error,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt
  }
}

module.exports = {
  createJob,
  getJob,
  cancelJob
}
