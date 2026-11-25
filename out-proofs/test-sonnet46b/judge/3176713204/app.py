import ipaddress
from functools import lru_cache
from typing import Optional
import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
TRUSTED_OFFICE_CIDR = ipaddress.IPv4Network('10.20.0.0/16')
_CF_IPV4_URL = 'https://www.cloudflare.com/ips-v4'
_CF_IPV6_URL = 'https://www.cloudflare.com/ips-v6'

@lru_cache(maxsize=1)
def _cloudflare_networks() -> tuple[ipaddress._BaseNetwork, ...]:
    _CF_FALLBACK = ('103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/13', '104.24.0.0/14', '108.162.192.0/18', '131.0.72.0/22', '141.101.64.0/18', '162.158.0.0/15', '172.64.0.0/13', '173.245.48.0/20', '188.114.96.0/20', '190.93.240.0/20', '197.234.240.0/22', '198.41.128.0/17', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32')
    networks: list[ipaddress._BaseNetwork] = []
    try:
        with httpx.Client(timeout=5) as client:
            for url in (_CF_IPV4_URL, _CF_IPV6_URL):
                resp = client.get(url)
                resp.raise_for_status()
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line:
                        networks.append(ipaddress.ip_network(line, strict=False))
        return tuple(networks)
    except Exception:
        return tuple((ipaddress.ip_network(n, strict=False) for n in _CF_FALLBACK))

def _parse_ip(addr: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None

def _in_network(ip: ipaddress._BaseAddress, network: ipaddress._BaseNetwork) -> bool:
    try:
        return ip in network
    except TypeError:
        return False

def _is_cloudflare_ip(ip: ipaddress._BaseAddress) -> bool:
    return any((_in_network(ip, net) for net in _cloudflare_networks()))

def _resolve_client_ip(request: Request) -> Optional[ipaddress._BaseAddress]:
    peer_str: str = request.client.host if request.client else ''
    peer_ip = _parse_ip(peer_str)
    if peer_ip and _is_cloudflare_ip(peer_ip):
        cf_header = request.headers.get('CF-Connecting-IP', '').strip()
        real_ip = _parse_ip(cf_header)
        return real_ip
    return peer_ip

def _is_office_ip(ip: Optional[ipaddress._BaseAddress]) -> bool:
    if ip is None:
        return False
    return _in_network(ip, TRUSTED_OFFICE_CIDR)

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request) -> Response:
    client_ip = _resolve_client_ip(request)
    if not _is_office_ip(client_ip):
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return JSONResponse(content=COUNTERS)
