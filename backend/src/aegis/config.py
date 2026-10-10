"""Central Aegis Droid configuration, loaded before environment consumers.

Process variables override the root .env. Legacy inputs are normalized to
AEGIS_* names before consumers run. No secret values are logged.
"""
from pathlib import Path
import os
from dotenv import dotenv_values

PROJECT_ROOT = Path(os.environ.get("AEGIS_PROJECT_ROOT") or Path(__file__).resolve().parents[3]).resolve()
_loaded = False


def load_configuration(path=None, environ=None):
    global _loaded
    target = os.environ if environ is None else environ
    if environ is None and path is None and _loaded:
        return
    values = dotenv_values(path or PROJECT_ROOT / '.env', interpolate=False)
    original = dict(target)
    for key, value in values.items():
        if value is not None:
            target.setdefault(key, value)
    suffixes = {key[7:] for key in set(values) | set(original) if key.startswith('CORTEX_')}
    suffixes |= {key[6:] for key in set(values) | set(original) if key.startswith('AEGIS_')}
    for suffix in suffixes:
        current, legacy = 'AEGIS_' + suffix, 'CORTEX_' + suffix
        # Existing process-level aliases beat values supplied by .env.
        if current in original:
            value = original[current]
        elif legacy in original:
            value = original[legacy]
        elif current in values:
            value = values[current]
        else:
            value = values.get(legacy)
        if value is not None:
            target[current] = value
        target.pop(legacy, None)
    if environ is None and path is None:
        _loaded = True


load_configuration()
