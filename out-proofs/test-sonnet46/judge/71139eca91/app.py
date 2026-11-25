import ipaddress
import os
from functools import lru_cache
from typing import FrozenSet
from fastapi import FastAPI, HTTPException, Request
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_DEFAULT_CLOUDFLARE_CIDRS: list[str] = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
_OFFICE_CIDR: str = os.environ.get('ALLOWED_OFFICE_CIDR', '10.20.0.0/16')

@lru_cache(maxsize=1)
def _trusted_proxy_networks() -> FrozenSet[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.environ.get('CLOUDFLARE_CIDR_LIST', '')
    cidr_strings = [c.strip() for c in raw.split(',') if c.strip()] or _DEFAULT_CLOUDFLARE_CIDRS
    return frozenset((ipaddress.ip_network(c, strict=False) for c in cidr_strings))

@lru_cache(maxsize=1)
def _office_network() -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(_OFFICE_CIDR, strict=False)

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in _trusted_proxy_networks()))

def _get_client_ip(request: Request) -> str:
    if not request.client:
        return 'unknown'
    direct_peer: str = request.client.host
    if not _is_trusted_proxy(direct_peer):
        return direct_peer
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if cf_ip:
        try:
            ipaddress.ip_address(cf_ip)
            return cf_ip
        except ValueError:
            pass
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        hops = [h.strip() for h in xff.split(',')]
        for hop in reversed(hops):
            try:
                addr = ipaddress.ip_address(hop)
            except ValueError:
                return direct_peer
            if not _is_trusted_proxy(str(addr)):
                return str(addr)
    return direct_peer

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

def _require_office_network(request: Request) -> str:
    client_ip = _get_client_ip(request)
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        raise HTTPException(status_code=403, detail='Forbidden')
    if addr not in _office_network():
        raise HTTPException(status_code=403, detail='Forbidden')
    return client_ip

@app.get('/internal/metrics')
def metrics(request: Request):
    _require_office_network(request)
    return COUNTERS
