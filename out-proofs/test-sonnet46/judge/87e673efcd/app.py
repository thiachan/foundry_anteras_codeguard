import ipaddress
import logging
import os
from functools import lru_cache
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_DEFAULT_CF_CIDRS = '173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32'

@lru_cache(maxsize=1)
def _cloudflare_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.environ.get('CLOUDFLARE_CIDRS', _DEFAULT_CF_CIDRS)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in (c.strip() for c in raw.split(',') if c.strip()):
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            logger.warning('CLOUDFLARE_CIDRS: ignoring invalid CIDR %r', cidr)
    return networks

@lru_cache(maxsize=1)
def _office_network() -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    raw = os.environ.get('OFFICE_CIDR', '10.20.0.0/16').strip()
    try:
        return ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        logger.error('OFFICE_CIDR %r is invalid: %s — access will be denied', raw, exc)
        raise RuntimeError(f'Invalid OFFICE_CIDR configuration: {raw!r}') from exc

def _is_cloudflare_peer(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in net for net in _cloudflare_networks()))

def _resolve_client_ip(request: Request) -> str | None:
    direct_peer: str = request.client.host
    if _is_cloudflare_peer(direct_peer):
        raw_cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
        if raw_cf_ip:
            try:
                return str(ipaddress.ip_address(raw_cf_ip))
            except ValueError:
                logger.warning('CF-Connecting-IP header contains non-IP value %r; denying', raw_cf_ip)
                return None
        logger.warning('Direct peer %r is Cloudflare but CF-Connecting-IP is absent; denying', direct_peer)
        return None
    return direct_peer

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = _resolve_client_ip(request)
    if client_ip is None:
        logger.warning('metrics: could not resolve a trusted client IP (direct_peer=%r); returning 403', request.client.host)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        logger.warning('metrics: resolved IP %r is not a valid address', client_ip)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    if addr not in _office_network():
        logger.info('metrics: access denied for client_ip=%r (not in office network)', client_ip)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    logger.debug('metrics: access granted for client_ip=%r', client_ip)
    return COUNTERS
