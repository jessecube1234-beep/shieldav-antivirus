const store = require('./ip-store')

// General rate limit: 120 req/min
// After 3 violations the IP gets auto-blocked for 1 hour
function rateLimit({ max = 120, windowMs = 60_000, blockAfterStrikes = 3 } = {}) {
  return (req, res, next) => {
    const ip = store.getRealIp(req)

    if (store.isBlocked(ip)) {
      store.log({
        type: 'blocked_request',
        ip,
        path: req.path,
        ua: (req.headers['user-agent'] || '').slice(0, 80)
      })
      return res.status(429).json({ error: 'Too many requests — try again later' })
    }

    const count = store.track(ip, windowMs)

    if (count > max) {
      const strikes = store.addStrike(ip)
      if (strikes >= blockAfterStrikes) {
        store.block(ip, 60 * 60 * 1000)
        store.log({ type: 'rate_block', ip, count })
        return res.status(429).json({ error: 'Blocked due to repeated abuse' })
      }
      store.log({ type: 'rate_limit', ip, count })

      res.set('Retry-After', Math.ceil(windowMs / 1000))
      return res.status(429).json({ error: 'Rate limit exceeded' })
    }

    next()
  }
}

// Stricter limit for sensitive endpoints (login, register, password reset etc.)
function strictRateLimit() {
  return rateLimit({ max: 10, windowMs: 60_000, blockAfterStrikes: 2 })
}

module.exports = { rateLimit, strictRateLimit }
