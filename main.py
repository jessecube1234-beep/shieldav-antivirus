import os
import subprocess
import importlib
from datetime import datetime
from typing import Any, Optional

# Optional modules are loaded dynamically so editor warnings do not block development
# when this Python UI stack is not installed.

def optional_import(module_name: str) -> Optional[Any]:
    try:
        return importlib.import_module(module_name)
    except Exception:
        return None


eel = optional_import('eel')
pyclamd = optional_import('pyclamd')
yara = optional_import('yara')

apscheduler_bg = optional_import('apscheduler.schedulers.background')
apscheduler_cron = optional_import('apscheduler.triggers.cron')
BackgroundScheduler = getattr(apscheduler_bg, 'BackgroundScheduler', None) if apscheduler_bg else None
CronTrigger = getattr(apscheduler_cron, 'CronTrigger', None) if apscheduler_cron else None

MISSING_DEPS = []
if eel is None:
    MISSING_DEPS.append('eel')
if pyclamd is None:
    MISSING_DEPS.append('pyclamd')
if yara is None:
    MISSING_DEPS.append('yara-python')
if BackgroundScheduler is None or CronTrigger is None:
    MISSING_DEPS.append('apscheduler')

if eel:
    eel.init('web')

# ClamAV setup - Windows uses a TCP socket (ClamAV service on localhost:3310)
clamd = None
if pyclamd:
    try:
        clamd = pyclamd.ClamdNetworkSocket(host='127.0.0.1', port=3310)
        clamd.ping()
    except Exception:
        clamd = None

# YARA rules
yara_rules = None

def dependency_error(prefix: str = 'Missing dependencies') -> str:
    if not MISSING_DEPS:
        return ''
    missing = ', '.join(sorted(set(MISSING_DEPS)))
    return f"{prefix}: {missing}. Run: pip install -r requirements.txt"


def load_yara_rules() -> None:
    global yara_rules

    if yara is None:
        yara_rules = None
        return

    rules_path = 'rules.yar'
    if os.path.exists(rules_path):
        yara_rules = yara.compile(filepath=rules_path)
    else:
        rule = '''
        rule example {
            strings:
                $a = "malware"
            condition:
                $a
        }
        '''
        yara_rules = yara.compile(source=rule)


load_yara_rules()

# Scheduler
scheduler = BackgroundScheduler() if BackgroundScheduler else None
if scheduler:
    scheduler.start()


def scan_file_impl(file_path: str) -> str:
    try:
        if clamd:
            result = clamd.scan_file(file_path)
            if result:
                return f"Threat detected: {result[file_path]}"
        else:
            proc = subprocess.run(
                ['clamscan', '--no-summary', file_path],
                capture_output=True,
                text=True
            )
            if proc.returncode == 1:
                return f"Threat detected: {proc.stdout.strip()}"
            if proc.returncode != 0:
                return f"ClamAV error: {proc.stderr.strip()}"

        if yara_rules:
            matches = yara_rules.match(file_path)
            if matches:
                return f"YARA match: {matches}"

        return 'Clean'
    except Exception as exc:
        return f"Error: {str(exc)}"


def quarantine_file_impl(file_path: str) -> str:
    try:
        quarantine_dir = 'quarantine'
        if not os.path.exists(quarantine_dir):
            os.makedirs(quarantine_dir)

        new_path = os.path.join(quarantine_dir, os.path.basename(file_path))
        os.rename(file_path, new_path)
        return f"Quarantined: {new_path}"
    except Exception as exc:
        return f"Error: {str(exc)}"


def schedule_scan_impl(cron_expression: str, scan_path: str) -> str:
    if not scheduler or not CronTrigger:
        return dependency_error('Scheduler unavailable')

    scheduler.add_job(scan_directory, CronTrigger.from_crontab(cron_expression), args=[scan_path])
    return f"Scheduled scan for {scan_path} with {cron_expression}"


def scan_directory(scan_path: str) -> None:
    for root, _, files in os.walk(scan_path):
        for file_name in files:
            file_path = os.path.join(root, file_name)
            result = scan_file_impl(file_path)
            if 'Threat' in result or 'match' in result:
                print(f"Threat in {file_path}: {result}")


def update_signatures_impl() -> str:
    try:
        proc = subprocess.run(['freshclam'], capture_output=True, text=True)
        if proc.returncode == 0:
            if clamd:
                clamd.reload()
            return 'Signatures updated successfully'
        return f"freshclam error: {proc.stderr.strip() or proc.stdout.strip()}"
    except FileNotFoundError:
        return 'Error: freshclam not found - is ClamAV installed?'
    except Exception as exc:
        return f"Error: {str(exc)}"


if eel:
    @eel.expose
    def scan_file(file_path: str) -> str:
        if MISSING_DEPS:
            return dependency_error()
        return scan_file_impl(file_path)


    @eel.expose
    def quarantine_file(file_path: str) -> str:
        if MISSING_DEPS:
            return dependency_error()
        return quarantine_file_impl(file_path)


    @eel.expose
    def schedule_scan(cron_expression: str, scan_path: str) -> str:
        if MISSING_DEPS:
            return dependency_error()
        return schedule_scan_impl(cron_expression, scan_path)


    @eel.expose
    def update_signatures() -> str:
        if MISSING_DEPS:
            return dependency_error()
        return update_signatures_impl()


if __name__ == '__main__':
    if eel is None:
        print(dependency_error('Cannot start Python UI'))
    else:
        eel.start('index.html', size=(800, 600))
