const fs = require('fs')
const path = require('path')

const fsAsync = fs.promises
const QUARANTINE_DIR = path.join(__dirname, '../quarantine')
const DATA_DIR = path.join(__dirname, 'data')
const QUARANTINE_META_FILE = path.join(DATA_DIR, 'quarantine-map.json')

function normalizePath(inputPath) {
  const resolved = path.resolve(inputPath)
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function isPathInQuarantine(candidatePath) {
  const candidate = normalizePath(candidatePath)
  const quarantine = normalizePath(QUARANTINE_DIR)
  return candidate === quarantine || candidate.startsWith(`${quarantine}${path.sep}`)
}

async function ensureQuarantineDir() {
  await fsAsync.mkdir(QUARANTINE_DIR, { recursive: true })
  await fsAsync.mkdir(DATA_DIR, { recursive: true })
}

function readMetadata() {
  try {
    if (!fs.existsSync(QUARANTINE_META_FILE)) return {}
    const raw = fs.readFileSync(QUARANTINE_META_FILE, 'utf8')
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function saveMetadata(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true })
  fs.writeFileSync(QUARANTINE_META_FILE, JSON.stringify(data, null, 2))
}

function metadataKey(filePath) {
  return normalizePath(filePath)
}

function getMetadata(filePath) {
  const data = readMetadata()
  return data[metadataKey(filePath)] || null
}

function setMetadata(filePath, value) {
  const data = readMetadata()
  data[metadataKey(filePath)] = value
  saveMetadata(data)
}

function removeMetadata(filePath) {
  const key = metadataKey(filePath)
  const data = readMetadata()
  if (data[key]) {
    delete data[key]
    saveMetadata(data)
  }
}

async function uniqueDestinationInDir(baseDir, desiredPath) {
  const parsed = path.parse(desiredPath)
  let dest = path.join(baseDir, parsed.base)

  if (!fs.existsSync(dest)) return dest

  return path.join(baseDir, `${parsed.name}-${Date.now()}${parsed.ext}`)
}

async function moveFile(src, dest) {
  try {
    await fsAsync.rename(src, dest)
  } catch (err) {
    if (err.code !== 'EXDEV') throw err
    await fsAsync.copyFile(src, dest)
    await fsAsync.unlink(src)
  }
}

async function moveToQuarantine(filePath) {
  await ensureQuarantineDir()

  const originalPath = path.resolve(filePath)
  const dest = await uniqueDestinationInDir(QUARANTINE_DIR, originalPath)

  await moveFile(originalPath, dest)
  setMetadata(dest, {
    originalPath,
    quarantinedAt: new Date().toISOString()
  })

  return dest
}

async function listQuarantineEntries() {
  await ensureQuarantineDir()

  const entries = await fsAsync.readdir(QUARANTINE_DIR, { withFileTypes: true })
  const files = []

  for (const entry of entries) {
    if (!entry.isFile()) continue

    const quarantinePath = path.join(QUARANTINE_DIR, entry.name)
    let stat
    try {
      stat = await fsAsync.stat(quarantinePath)
    } catch {
      continue
    }

    const meta = getMetadata(quarantinePath)
    files.push({
      quarantinePath,
      name: entry.name,
      size: stat.size,
      quarantinedAt: meta?.quarantinedAt || null,
      originalPath: meta?.originalPath || null,
      canRestoreToOriginal: Boolean(meta?.originalPath)
    })
  }

  files.sort((a, b) => {
    const ta = a.quarantinedAt ? Date.parse(a.quarantinedAt) : 0
    const tb = b.quarantinedAt ? Date.parse(b.quarantinedAt) : 0
    return tb - ta
  })

  return files
}

async function restoreFromQuarantine(quarantinePath, destinationPath = null) {
  const resolvedQuarantinePath = path.resolve(quarantinePath)

  if (!isPathInQuarantine(resolvedQuarantinePath)) {
    throw new Error('Invalid quarantine path')
  }

  if (!fs.existsSync(resolvedQuarantinePath)) {
    throw new Error('Quarantined file not found')
  }

  const meta = getMetadata(resolvedQuarantinePath)
  const requestedDest = destinationPath?.trim() ? path.resolve(destinationPath) : null
  const targetBasePath = requestedDest || meta?.originalPath

  if (!targetBasePath) {
    throw new Error('No original path recorded. Provide a restore destination path.')
  }

  await fsAsync.mkdir(path.dirname(targetBasePath), { recursive: true })
  const finalDest = await uniqueDestinationInDir(path.dirname(targetBasePath), targetBasePath)

  await moveFile(resolvedQuarantinePath, finalDest)
  removeMetadata(resolvedQuarantinePath)

  return { restoredTo: finalDest }
}

async function deleteFromQuarantine(quarantinePath) {
  const resolvedQuarantinePath = path.resolve(quarantinePath)

  if (!isPathInQuarantine(resolvedQuarantinePath)) {
    throw new Error('Invalid quarantine path')
  }

  if (!fs.existsSync(resolvedQuarantinePath)) {
    throw new Error('Quarantined file not found')
  }

  await fsAsync.unlink(resolvedQuarantinePath)
  removeMetadata(resolvedQuarantinePath)
  return { deleted: true }
}

module.exports = {
  QUARANTINE_DIR,
  isPathInQuarantine,
  moveToQuarantine,
  listQuarantineEntries,
  restoreFromQuarantine,
  deleteFromQuarantine
}
