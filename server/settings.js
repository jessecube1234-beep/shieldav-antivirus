const fs = require('fs')
const path = require('path')

const DATA_DIR = path.join(__dirname, 'data')
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json')

function asInt(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return fallback
  const rounded = Math.trunc(parsed)
  if (rounded < min) return min
  if (rounded > max) return max
  return rounded
}

function normalizeExtensions(value) {
  return String(value || '')
    .split(',')
    .map((ext) => ext.trim().toLowerCase())
    .filter(Boolean)
    .map((ext) => (ext.startsWith('.') ? ext : `.${ext}`))
    .join(',')
}

function defaultScanPolicy() {
  return {
    scanConcurrency: asInt(process.env.SCAN_CONCURRENCY || 4, 4, { min: 1, max: 64 }),
    scanFileTimeoutMs: asInt(process.env.SCAN_FILE_TIMEOUT_MS || 120000, 120000, { min: 5000, max: 10 * 60 * 1000 }),
    yaraScanTimeoutMs: asInt(process.env.YARA_SCAN_TIMEOUT_MS || 30000, 30000, { min: 5000, max: 10 * 60 * 1000 }),
    scanMaxFileBytes: asInt(process.env.SCAN_MAX_FILE_BYTES || 0, 0, { min: 0, max: Number.MAX_SAFE_INTEGER }),
    scanExcludeExtensions: normalizeExtensions(process.env.SCAN_EXCLUDE_EXTENSIONS || '')
  }
}

function readSettingsFile() {
  try {
    if (!fs.existsSync(SETTINGS_FILE)) return {}
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8')
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function writeSettingsFile(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true })
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(data, null, 2))
}

function sanitizeScanPolicy(input) {
  const base = defaultScanPolicy()
  const source = input && typeof input === 'object' ? input : {}
  return {
    scanConcurrency: asInt(source.scanConcurrency, base.scanConcurrency, { min: 1, max: 64 }),
    scanFileTimeoutMs: asInt(source.scanFileTimeoutMs, base.scanFileTimeoutMs, { min: 5000, max: 10 * 60 * 1000 }),
    yaraScanTimeoutMs: asInt(source.yaraScanTimeoutMs, base.yaraScanTimeoutMs, { min: 5000, max: 10 * 60 * 1000 }),
    scanMaxFileBytes: asInt(source.scanMaxFileBytes, base.scanMaxFileBytes, { min: 0, max: Number.MAX_SAFE_INTEGER }),
    scanExcludeExtensions: normalizeExtensions(source.scanExcludeExtensions)
  }
}

function getScanPolicy() {
  const settings = readSettingsFile()
  return sanitizeScanPolicy(settings.scanPolicy)
}

function updateScanPolicy(partialPolicy) {
  const settings = readSettingsFile()
  const current = sanitizeScanPolicy(settings.scanPolicy)
  const next = sanitizeScanPolicy({ ...current, ...(partialPolicy || {}) })
  settings.scanPolicy = next
  writeSettingsFile(settings)
  return next
}

module.exports = {
  getScanPolicy,
  updateScanPolicy
}
