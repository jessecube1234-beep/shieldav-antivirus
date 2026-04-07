const store = require('./ip-store')

// Paths that only bots probe — any real user will never hit these
// Block immediately, no strikes needed
const HONEYPOT_PATHS = new Set([
  // WordPress
  '/wp-login.php', '/wp-admin', '/wp-admin/', '/xmlrpc.php',
  '/wp-config.php', '/wp-includes/', '/wordpress/',
  // PHP apps
  '/phpmyadmin', '/phpmyadmin/', '/phpMyAdmin', '/phpMyAdmin/',
  '/pma', '/mysql', '/adminer', '/adminer.php',
  // Config/secret files bots probe for
  '/.env', '/.env.local', '/.env.production', '/.git/config',
  '/config.php', '/configuration.php', '/config.yml', '/config.json',
  '/credentials', '/secrets',
  // Shell access attempts
  '/shell', '/cmd', '/exec', '/eval',
  '/cgi-bin/luci', '/cgi-bin/',
  // Common scanners
  '/telescope', '/horizon', '/vendor/phpunit',
  '/administrator', '/manager', '/console',
  '/.aws/credentials', '/.ssh/id_rsa',
  '/etc/passwd', '/proc/self/environ',
  '/setup.php', '/install.php', '/info.php',
])

function honeypot() {
  return (req, res, next) => {
    const pathname = req.path.toLowerCase().split('?')[0]

    if (HONEYPOT_PATHS.has(pathname) || HONEYPOT_PATHS.has(pathname + '/')) {
      const ip = store.getRealIp(req)
      store.block(ip, 24 * 60 * 60 * 1000)
      store.log({ type: 'honeypot', ip, path: req.path })
      console.log(`[Honeypot] ${ip} probed ${req.path} — blocked 24h`)
      return res.status(404).send('Not Found')
    }

    next()
  }
}

module.exports = { honeypot }
