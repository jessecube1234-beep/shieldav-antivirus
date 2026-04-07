const store = require('./ip-store')

// Known bad/bot user-agent patterns
// These are tools that have no legitimate reason to hit your server
const BAD_UA_PATTERNS = [
  /python-urllib/i,
  /python-requests/i,
  /go-http-client\/1\./i,   // Generic Go HTTP (specific apps set better UAs)
  /scrapy/i,
  /masscan/i,
  /zgrab/i,
  /nmap/i,
  /nikto/i,
  /sqlmap/i,
  /dirbuster/i,
  /gobuster/i,
  /wfuzz/i,
  /nuclei/i,
  /hydra/i,
  /curl\/[0-9]/i,            // raw curl (legitimate apps usually set custom UA)
  /libwww-perl/i,
  /lwp-trivial/i,
  /wget\//i,
  /java\/[0-9]/i,            // raw Java HTTP client
  /\(hydra\)/i,
  /zgrab2/i,
  /censys/i,
  /shodan/i,
]

function botUaBlocker() {
  return (req, res, next) => {
    const ua = req.headers['user-agent'] || ''

    // Block empty user agents outright
    if (!ua.trim()) {
      const ip = store.getRealIp(req)
      store.block(ip, 60 * 60 * 1000)
      store.log({ type: 'bad_ua', ip, ua: 'empty' })
      return res.status(403).json({ error: 'Forbidden' })
    }

    if (BAD_UA_PATTERNS.some(pattern => pattern.test(ua))) {
      const ip = store.getRealIp(req)
      store.block(ip, 60 * 60 * 1000)
      store.log({ type: 'bad_ua', ip, ua: ua.slice(0, 80) })
      return res.status(403).json({ error: 'Forbidden' })
    }

    next()
  }
}

module.exports = { botUaBlocker }
