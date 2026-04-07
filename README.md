# ShieldAV

ShieldAV is a local-first antivirus and edge-protection toolkit for Windows.

It combines:
- ClamAV file scanning
- YARA rule scanning
- Real-time folder monitoring with auto-quarantine
- Scheduled scans (cron syntax)
- A local bot-protection reverse proxy for self-hosted apps
- A React dashboard for operations and visibility

## What It Does

ShieldAV helps you inspect suspicious files and monitor high-risk folders on your own machine.

Core capabilities:
- Manual scan of a file or full directory tree
- Real-time watch mode (scan on create/change)
- Automatic quarantine for detected threats
- Quarantine restore and permanent delete actions
- Signature update trigger (`freshclam`)
- Configurable scan policy (concurrency, timeouts, extension exclusions, max file size)
- Optional proxy protection for local web services (rate-limiting, bot heuristics, honeypot checks)

## Architecture Overview

- Frontend: React + Vite (`src/`)
- Backend API: Express (`server/index.js`)
- Scan engines: ClamAV + YARA (`server/scanner.js`)
- Real-time watcher: Chokidar (`server/watcher.js`)
- Scheduler: node-cron (`server/scheduler.js`)
- Quarantine management: filesystem + JSON metadata (`server/quarantine.js`)
- Bot protection modules: (`bot-protection/`)

Data flow:
1. UI calls backend API at `http://localhost:3001/api`.
2. Backend scans files with ClamAV, then YARA.
3. Threats are auto-moved to `quarantine/`.
4. Real-time and scheduled jobs reuse the same scan + quarantine pipeline.

## Requirements

Windows 10/11 with:
- Node.js 18+ and npm
- ClamAV installed at `C:\Program Files\ClamAV`
- Optional: YARA in PATH (`yara` command)

## Quick Start

1. Install dependencies:
```powershell
npm install
```

2. Ensure runtime folders exist (already included as empty placeholders):
- `clamav-db/`
- `quarantine/`
- `server/data/`

3. Update signatures:
```powershell
"C:\Program Files\ClamAV\freshclam.exe" --config-file=freshclam.conf
```

4. Build frontend:
```powershell
npm run build
```

5. Start backend server:
```powershell
npm run server
```

6. Open app:
- Visit `http://localhost:3001`
- Or run `launch.bat` for Edge app mode

## Development Mode

Run frontend dev server:
```powershell
npm run dev
```

Run backend in another terminal:
```powershell
npm run server
```

## Configuration

### Environment Variables

Scan and watcher behavior can be tuned with environment variables:
- `SCAN_CONCURRENCY` (default: 4)
- `SCAN_FILE_TIMEOUT_MS` (default: 120000)
- `YARA_SCAN_TIMEOUT_MS` (default: 30000)
- `SCAN_MAX_FILE_BYTES` (default: 0, disabled)
- `SCAN_EXCLUDE_EXTENSIONS` (default: empty)
- `WATCHER_SCAN_CONCURRENCY` (default: 1)
- `WATCHER_MAX_QUEUE` (default: 300)
- `WATCHER_RESCAN_COOLDOWN_MS` (default: 5000)
- `WATCHER_RECENT_SCAN_WINDOW_MS` (default: 600000)
- `SCHEDULER_SCAN_CONCURRENCY` (default: 2)
- `SCHEDULER_MAX_FILES_PER_RUN` (default: 5000)
- `AUTO_UPDATE_SIGNATURES_ON_START` (default: enabled, set `0` to disable)
- `AUTO_WATCH_DEFAULTS` (default: disabled, set `1` to watch common folders on startup)

## API Summary

Main endpoints:
- `POST /api/scan/start` start tracked scan job
- `GET /api/scan/:id` scan progress + result
- `POST /api/scan/:id/stop` stop active scan
- `GET /api/quarantine` list quarantined files
- `POST /api/quarantine/restore` restore file
- `DELETE /api/quarantine` permanently delete quarantined file
- `POST /api/watch` add/remove watched directory
- `GET /api/watch` list watched directories
- `POST /api/schedule` add scheduled scan
- `GET /api/schedule` list schedules
- `POST /api/proxy` add protected proxy route
- `GET /api/proxy` list proxy routes
- `POST /api/update-signatures` run freshclam

## Security Notes

- This project is local-first and intended for defensive personal/lab use.
- It is not a replacement for enterprise endpoint security.
- Keep Windows Defender (or your primary AV) enabled.
- Review quarantine decisions before restoring files.
- Use least-privilege account practices.

## Publishing Safety

This repository is pre-configured to avoid committing local runtime/sensitive state:
- No `node_modules/`, build output, or logs
- No persisted watch paths or proxy configs
- No local ClamAV database dumps
- No quarantine contents

Before pushing:
1. Run `git status` and verify only expected source files are staged.
2. Confirm no local secrets exist in tracked files.
3. Initialize a new repo and push:
```powershell
git init
git add .
git commit -m "Initial public release"
git branch -M main
git remote add origin https://github.com/<your-user>/<your-repo>.git
git push -u origin main
```

## License

Add a license file before public release (MIT is a common default).
