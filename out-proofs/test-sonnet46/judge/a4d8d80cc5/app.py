import ipaddress
import logging
from typing import Optional
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_OFFICE_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network('10.20.0.0/16')]
CLOUDFLARE_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'), ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('131.0.72.0/22'), ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('2400:cb00::/32'), ipaddress.ip_network('2606:4700::/32'), ipaddress.ip_network('2803:f800::/32'), ipaddress.ip_network('2405:b500::/32'), ipaddress.ip_network('2405:8100::/32'), ipaddress.ip_network('2a06:98c0::/29'), ipaddress.ip_network('2c0f:f248::/32')]

def _parse_ip(addr: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return ipaddress.ip_address(addr.strip())
    except ValueError:
        return None

def _ip_in_networks(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    return any((ip in net for net in networks))

def _get_client_ip(request: Request) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    peer_host = request.client.host if request.client else None
    if not peer_host:
        logger.warning('Could not determine TCP peer address; rejecting.')
        return None
    peer_ip = _parse_ip(peer_host)
    if peer_ip is None:
        logger.warning('TCP peer address is not a valid IP: %s', peer_host)
        return None
    if _ip_in_networks(peer_ip, CLOUDFLARE_NETWORKS):
        cf_ip_str = request.headers.get('CF-Connecting-IP')
        if not cf_ip_str:
            logger.warning('Request from Cloudflare peer %s is missing CF-Connecting-IP header.', peer_host)
            return None
        client_ip = _parse_ip(cf_ip_str)
        if client_ip is None:
            logger.warning('CF-Connecting-IP header contains invalid IP: %s', cf_ip_str)
            return None
        return client_ip
    logger.info('Request from non-Cloudflare peer %s; using raw peer IP for access check.', peer_host)
    return peer_ip

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = _get_client_ip(request)
    if client_ip is None or not _ip_in_networks(client_ip, ALLOWED_OFFICE_NETWORKS):
        logger.warning('Access denied to /internal/metrics from resolved IP: %s', str(client_ip) if client_ip else 'unknown')
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
