const { rateLimit, strictRateLimit } = require('./rate-limit')
const { honeypot }                   = require('./honeypot')
const { botUaBlocker }               = require('./bot-ua')
const { slowDown }                   = require('./slow-down')
const store                          = require('./ip-store')

// ─────────────────────────────────────────────────────────────────
//  Drop-in usage:
//
//    const botProtection = require('./bot-protection')
//    app.use(botProtection.all())               // apply everything
//    app.post('/login', botProtection.strict())  // tighter on auth routes
//    app.get('/api/status', (req, res) => res.json(botProtection.stats()))
// ─────────────────────────────────────────────────────────────────

function all() {
  return [
    honeypot(),      // Must be first — immediately blocks probe attempts
    botUaBlocker(),  // Block known scanner/bot tools before spending any compute
    slowDown(),      // Slow down high-frequency IPs before hard blocking
    rateLimit(),     // Hard limit: 120 req/min, auto-block after 3 strikes
  ]
}

// For login, register, password-reset, API key endpoints
function strict() {
  return [
    honeypot(),
    botUaBlocker(),
    strictRateLimit(),  // 10 req/min, block after 2 strikes
  ]
}

function stats() {
  return store.stats()
}

module.exports = { all, strict, stats, rateLimit, strictRateLimit, honeypot, botUaBlocker, slowDown }
