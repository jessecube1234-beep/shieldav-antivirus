# ShieldAV Hardening Checklist

## 1) Keep signatures current
- Run `Update Signatures` daily (or leave startup auto-update enabled).
- Verify `clamav-db` updates successfully and is not blocked by AV/firewall rules.

## 2) Keep real-time protection focused
- Watch high-risk paths first:
- `C:\Users\<you>\Downloads`
- `C:\Users\<you>\Desktop`
- `C:\Users\<you>\AppData\Local\Temp`
- Avoid adding very large low-risk media libraries to watchers.

## 3) Use balanced scan performance defaults
- `SCAN_CONCURRENCY=2`
- `SCAN_FILE_TIMEOUT_MS=60000`
- `YARA_SCAN_TIMEOUT_MS=20000`
- `WATCHER_SCAN_CONCURRENCY=1`
- `SCHEDULER_SCAN_CONCURRENCY=2`

## 4) Optional policy controls (advanced)
- `SCAN_MAX_FILE_BYTES=0` keeps size filtering disabled.
- `SCAN_EXCLUDE_EXTENSIONS=` keeps extension filtering disabled.
- If needed for heavy systems, set:
- `SCAN_MAX_FILE_BYTES=536870912` (512 MB)
- `SCAN_EXCLUDE_EXTENSIONS=.mp4,.mkv,.mov,.iso`

## 5) Quarantine hygiene
- Review quarantine regularly.
- Restore only files you trust.
- Delete old quarantined files you no longer need for analysis.

## 6) OS-level layered defense
- Keep Microsoft Defender enabled as primary real-time protection.
- Keep Windows and browser updates current.
- Do not run day-to-day as local administrator.

## 7) Operational checks after updates
- Start app, run a manual scan, verify `Stop Scan` responds quickly.
- Verify threat test file is auto-quarantined and visible in Quarantine UI.
- Verify scheduled scans still run and log cleanly.
