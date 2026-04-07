// In-memory store: tracks request counts and blocked IPs
// Zero dependencies — runs entirely local

class IpStore {
  constructor() {
    this.requests = new Map()  // ip -> [timestamp, ...]
    this.blocked  = new Map()  // ip -> expiry ms
    this.strikes  = new Map()  // ip -> count of limit violations
    setInterval(() => this.cleanup(), 60_000)
  }

  // Cloudflare puts the real client IP here — must use this, not req.ip
  getRealIp(req) {
    return (
      req.headers['cf-connecting-ip'] ||
      req.headers['x-forwarded-for']?.split(',')[0].trim() ||
      req.socket?.remoteAddress ||
      'unknown'
    )
  }

  isBlocked(ip) {
    const expiry = this.blocked.get(ip)
    if (!expiry) return false
    if (Date.now() > expiry) {
      this.blocked.delete(ip)
      return false
    }
    return true
  }

  block(ip, durationMs = 60 * 60 * 1000) {  // default: 1 hour
    this.blocked.set(ip, Date.now() + durationMs)
    this.requests.delete(ip)
    console.log(`[BotProtection] Blocked ${ip} for ${durationMs / 60000} min`)
  }

  // Sliding window counter — returns request count in the last windowMs
  track(ip, windowMs = 60_000) {
    const now    = Date.now()
    const cutoff = now - windowMs
    const reqs   = (this.requests.get(ip) || []).filter(t => t > cutoff)
    reqs.push(now)
    this.requests.set(ip, reqs)
    return reqs.length
  }

  addStrike(ip) {
    const count = (this.strikes.get(ip) || 0) + 1
    this.strikes.set(ip, count)
    return count
  }

  cleanup() {
    const now = Date.now()
    for (const [ip, expiry] of this.blocked) {
      if (now > expiry) this.blocked.delete(ip)
    }
    for (const [ip, reqs] of this.requests) {
      const fresh = reqs.filter(t => now - t < 300_000)
      if (fresh.length === 0) this.requests.delete(ip)
      else this.requests.set(ip, fresh)
    }
  }

  log(event) {
    this.eventLog = this.eventLog || []
    this.eventLog.unshift({ ...event, timestamp: new Date().toISOString() })
    if (this.eventLog.length > 200) this.eventLog.pop()
  }

  stats() {
    return {
      tracked:    this.requests.size,
      blocked:    this.blocked.size,
      blockedIps: Array.from(this.blocked.entries()).map(([ip, expiry]) => ({
        ip,
        expiresIn: Math.round((expiry - Date.now()) / 1000) + 's'
      })),
      recentEvents: (this.eventLog || []).slice(0, 50)
    }
  }
}

module.exports = new IpStore()
