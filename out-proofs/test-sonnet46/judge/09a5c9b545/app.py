import ipaddress
import logging
from typing import Union
from fastapi import FastAPI, HTTPException, Request
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_CF_CIDRS: list[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = [ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'), ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('131.0.72.0/22'), ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('2400:cb00::/32'), ipaddress.ip_network('2606:4700::/32'), ipaddress.ip_network('2803:f800::/32'), ipaddress.ip_network('2405:b500::/32'), ipaddress.ip_network('2405:8100::/32'), ipaddress.ip_network('2a06:98c0::/29'), ipaddress.ip_network('2c0f:f248::/32')]
_ALLOWED_OFFICE_NETWORK = ipaddress.ip_network('10.20.0.0/16')

def _is_cloudflare_peer(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        logger.warning('Could not parse direct peer address: %r', ip_str)
        return False
    return any((addr in cidr for cidr in _CF_CIDRS))

def _resolve_client_ip(request: Request) -> str:
    direct_peer: str = request.client.host
    if not _is_cloudflare_peer(direct_peer):
        logger.debug('Direct peer %r is not a Cloudflare IP; ignoring proxy headers.', direct_peer)
        return direct_peer
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if cf_ip:
        try:
            ipaddress.ip_address(cf_ip)
            return cf_ip
        except ValueError:
            logger.warning('Malformed CF-Connecting-IP header %r from Cloudflare peer %r; falling back to direct peer.', cf_ip, direct_peer)
    return direct_peer

def _is_office_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str) in _ALLOWED_OFFICE_NETWORK
    except ValueError:
        logger.warning('Could not parse resolved client IP: %r', ip_str)
        return False

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = _resolve_client_ip(request)
    if not _is_office_ip(client_ip):
        logger.warning('Blocked request to /internal/metrics from resolved IP %r (direct peer: %r).', client_ip, request.client.host)
        raise HTTPException(status_code=403, detail='Forbidden')
    logger.info('Allowed /internal/metrics request from office IP %r.', client_ip)
    return COUNTERS
