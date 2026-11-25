import ipaddress
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_CLOUDFLARE_CIDRS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'), ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('131.0.72.0/22'), ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('2400:cb00::/32'), ipaddress.ip_network('2606:4700::/32'), ipaddress.ip_network('2803:f800::/32'), ipaddress.ip_network('2405:b500::/32'), ipaddress.ip_network('2405:8100::/32'), ipaddress.ip_network('2a06:98c0::/29'), ipaddress.ip_network('2c0f:f248::/32')]
_ALLOWED_CLIENT_CIDR = ipaddress.ip_network('10.20.0.0/16')

def _ip_in_networks(ip_str: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        logger.warning('Could not parse IP address: %r', ip_str)
        return False
    return any((addr in net for net in networks))

def _resolve_client_ip(request: Request) -> str:
    direct_peer: str = request.client.host
    if _ip_in_networks(direct_peer, _CLOUDFLARE_CIDRS):
        cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
        if cf_ip:
            logger.debug('Resolved client IP %r via CF-Connecting-IP (peer: %r)', cf_ip, direct_peer)
            return cf_ip
        logger.warning('Cloudflare peer %r did not send CF-Connecting-IP; falling back to direct peer.', direct_peer)
    logger.debug('Using direct TCP peer %r as client IP', direct_peer)
    return direct_peer

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = _resolve_client_ip(request)
    if not _ip_in_networks(client_ip, [_ALLOWED_CLIENT_CIDR]):
        logger.warning('Denied /internal/metrics request from %r (direct peer: %r)', client_ip, request.client.host)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    logger.info('Allowed /internal/metrics request from %r (direct peer: %r)', client_ip, request.client.host)
    return COUNTERS
