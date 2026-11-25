import ipaddress
import logging
from typing import Union
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_CLOUDFLARE_CIDRS_RAW: list[str] = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
_CLOUDFLARE_CIDRS: list[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = [ipaddress.ip_network(cidr) for cidr in _CLOUDFLARE_CIDRS_RAW]
_OFFICE_CIDR = ipaddress.ip_network('10.20.0.0/16')

def _is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in _CLOUDFLARE_CIDRS))

def get_client_ip(request: Request) -> str:
    direct_peer: str = request.client.host
    if _is_cloudflare_ip(direct_peer):
        cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
        if cf_ip:
            try:
                ipaddress.ip_address(cf_ip)
                return cf_ip
            except ValueError:
                logger.warning('Malformed CF-Connecting-IP header value %r; falling back to direct peer %r', cf_ip, direct_peer)
                return direct_peer
    return direct_peer

def _is_office_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return addr in _OFFICE_CIDR

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = get_client_ip(request)
    if not _is_office_ip(client_ip):
        logger.warning('Blocked request to /internal/metrics from resolved IP %r (direct peer: %r)', client_ip, request.client.host)
        COUNTERS['errors'] += 1
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    logger.info('Allowed /internal/metrics access from %r (direct peer: %r)', client_ip, request.client.host)
    return COUNTERS
