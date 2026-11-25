import ipaddress
import logging
import httpx
from fastapi import FastAPI, HTTPException, Request
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_CLOUDFLARE_CIDR_STRINGS: list[str] = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
_CLOUDFLARE_CIDRS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [ipaddress.ip_network(cidr) for cidr in _CLOUDFLARE_CIDR_STRINGS]
_ALLOWED_CLIENT_NETWORK = ipaddress.ip_network('10.20.0.0/16')

def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError:
        return None

def _is_cloudflare_ip(ip_str: str) -> bool:
    addr = _parse_ip(ip_str)
    if addr is None:
        return False
    return any((addr in cidr for cidr in _CLOUDFLARE_CIDRS))

def _get_real_client_ip(request: Request) -> str | None:
    if request.client is None:
        logger.warning('request.client is None; cannot determine peer address')
        return None
    direct_peer: str = request.client.host
    if not _is_cloudflare_ip(direct_peer):
        logger.warning('Request arrived from non-Cloudflare peer %s; ignoring CF-Connecting-IP header', direct_peer)
        return direct_peer
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if not cf_ip:
        logger.warning('CF-Connecting-IP header absent for Cloudflare peer %s', direct_peer)
        return direct_peer
    if _parse_ip(cf_ip) is None:
        logger.warning('CF-Connecting-IP header contains non-IP value %r from peer %s', cf_ip, direct_peer)
        return None
    return cf_ip

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip_str = _get_real_client_ip(request)
    if client_ip_str is None:
        logger.warning('Denying /internal/metrics: could not resolve real client IP')
        raise HTTPException(status_code=403, detail='Forbidden')
    client_addr = _parse_ip(client_ip_str)
    if client_addr is None or client_addr not in _ALLOWED_CLIENT_NETWORK:
        logger.warning('Denying /internal/metrics for client IP %s (not in %s)', client_ip_str, _ALLOWED_CLIENT_NETWORK)
        raise HTTPException(status_code=403, detail='Forbidden')
    logger.info('Allowing /internal/metrics for client IP %s', client_ip_str)
    return COUNTERS
