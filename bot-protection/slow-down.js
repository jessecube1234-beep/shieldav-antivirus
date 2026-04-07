const store = require('./ip-store')

// Progressive slowdown — after `threshold` requests in the window,
// start adding delay. Legitimate users barely notice; bots grind to a halt.
function slowDown({ threshold = 60, windowMs = 60_000, delayMs = 500, maxDelayMs = 10_000 } = {}) {
  return (req, res, next) => {
    const ip    = store.getRealIp(req)
    const count = store.track(ip, windowMs)

    if (count > threshold) {
      const excess = count - threshold
      const delay  = Math.min(excess * delayMs, maxDelayMs)
      setTimeout(next, delay)
    } else {
      next()
    }
  }
}

module.exports = { slowDown }
