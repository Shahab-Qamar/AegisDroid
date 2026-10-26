"""Expose bounded, scan-specific task events; never forward raw log text."""
from datetime import datetime, timezone
import logging
import re
import time

LABELS = {
    'apk_extract': 'APK extraction', 'manifest_analysis': 'Manifest and components',
    'framework_detect': 'Framework detection', 'secrets': 'Secret detection',
    'resource_scan': 'Resources and framework checks', 'binary_protections': 'APK protection checks',
    'semgrep': 'Semgrep analysis', 'taint': 'DEX data-flow analysis',
    'virustotal': 'VirusTotal lookup', 'strings_parallel': 'Strings, IPs and configuration',
    'cve_mapping': 'Library vulnerability lookup', 'jadx': 'JADX', 'apktool': 'Apktool',
    'sast': 'Built-in security rules', 'osv': 'Dependency vulnerability lookup',
    'elf_binaries': 'Native library protections', 'lief': 'Native binary inspection',
    'certificate': 'Certificate analysis', 'live_checks': 'Optional live checks',
    'domains': 'Domain intelligence', 'finalize': 'Evidence, correlation and scoring',
}


class ScanActivity(logging.Handler):
    def __init__(self, scan_id, publish):
        super().__init__()
        self.prefix = f'[{scan_id}] '
        self.publish = publish
        self.tasks = {}
        self.events = []
        self.loggers = [logging.getLogger(name) for name in ('aegis.android', 'aegis.decompiler')]

    def __enter__(self):
        for logger in self.loggers:
            logger.addHandler(self)
        return self

    def __exit__(self, *exc):
        for logger in self.loggers:
            logger.removeHandler(self)
        self.close()

    def emit(self, record):
        try:
            if record.name not in ('aegis.android', 'aegis.decompiler'):
                return
            message = record.getMessage()
            if not message.startswith(self.prefix):
                return
            message = message[len(self.prefix):]
            # shortcut: relies on existing structured stage logs; use callbacks if their format changes.
            match = re.fullmatch(r'stage=([a-z_]+) (start|took=(\d+)ms)', message)
            if match and match[1] in LABELS:
                self.record(match[1], 'running' if match[2] == 'start' else 'completed',
                            int(match[3]) if match[3] else None)
                return
            for tool in ('jadx', 'apktool'):
                if message.startswith(f'Running {tool}'):
                    self.record(tool, 'running')
                elif message.startswith(f'{tool} complete'):
                    self.record(tool, 'completed')
                elif message.startswith(f'{tool} timed out'):
                    self.record(tool, 'partial')
                elif message.startswith((f'{tool} not available', f'{tool} produced no', f'{tool} invocation error')):
                    self.record(tool, 'unavailable')
        except Exception:
            # Progress reporting must not change scan execution or expose log contents.
            return

    def record(self, task, state, duration_ms=None):
        now = datetime.now(timezone.utc).isoformat()
        previous = self.tasks.get(task, {})
        if previous.get('state') == state:
            return
        started = previous.get('_started', time.monotonic())
        row = {'id': task, 'label': LABELS[task], 'state': state,
               'started_at': previous.get('started_at', now), '_started': started}
        if state != 'running':
            row.update(finished_at=now, duration_ms=duration_ms if duration_ms is not None else int((time.monotonic()-started)*1000))
        self.tasks[task] = row
        self.events.append({'label': LABELS[task], 'state': state, 'at': now})
        self.events = self.events[-40:]
        self.publish({'tasks': [{k: v for k, v in item.items() if k != '_started'} for item in list(self.tasks.values())[-16:]],
                      'events': list(self.events), 'updated_at': now})
