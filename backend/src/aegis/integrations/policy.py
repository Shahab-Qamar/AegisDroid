"""Active probes and reference lookups have different network policies."""
import ipaddress
import os
import socket
import urllib.request
from urllib.parse import urlsplit


def benchmark():
    return os.getenv("AEGIS_BENCHMARK", "").lower() in ("1", "true", "yes")


def live_disabled():
    return benchmark() or os.getenv("AEGIS_DISABLE_LIVE_CHECKS", "").lower() in ("1", "true", "yes")


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Redirect blocked by live-check policy")


class _PublicRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        _validate_public_request(redirected)
        return redirected


def _validate_public_request(request):
    if live_disabled():
        raise ValueError("Live checks disabled")
    target = urlsplit(request.full_url)
    if (target.scheme not in {"http", "https"} or not target.hostname or target.username is not None
            or target.port not in {None, 80, 443} or "%" in target.netloc or "\\" in target.netloc):
        raise ValueError("Invalid live-check destination")
    addresses = socket.getaddrinfo(target.hostname, None, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("No destination addresses")
    for entry in addresses:
        ip = ipaddress.ip_address(entry[4][0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError("Non-public live-check destination")


def open_public_request(request, timeout, *, follow_redirects=False):
    """Only public, unauthenticated live checks opt into redirects."""
    _validate_public_request(request)
    handler = _PublicRedirects() if follow_redirects else _RejectRedirects()
    return urllib.request.build_opener(handler).open(request, timeout=timeout)
