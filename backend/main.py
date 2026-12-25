"""Compatibility entry point; use aegis.app:app for new deployments."""
import sys
from aegis import app as _implementation
sys.modules[__name__] = _implementation
