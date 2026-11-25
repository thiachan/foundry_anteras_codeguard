import ipaddress
from functools import lru_cache
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')
CF_IPV4_URL = 'https://www.cloudflare.com/ips-v4'
CF_IPV6_URL = 'https://www.cloudflare.com/ips-v6'
_CF_FALLBACK_RANGES = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']

@lru_cache(maxsize=1)
def _fallback_cf_networks():
    return [ipaddress.ip_network(r) for r in _CF_FALLBACK_RANGES]

async def fetch_cloudflare_ranges() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    ranges = []
    async with httpx.AsyncClient(timeout=10) as client:
        for url in (CF_IPV4_URL, CF_IPV6_URL):
            response = client.get(url)
            resp = await client.get(url)
            for line in resp.text.splitlines():
                line = line.strip()
                if line:
                    ranges.append(ipaddress.ip_network(line))
    return ranges

@app.on_event('startup')
async def load_cloudflare_ranges():
    try:
        app.state.cf_ranges = await fetch_cloudflare_ranges()
    except Exception:
        app.state.cf_ranges = _fallback_cf_networks()

def is_cloudflare_ip(ip_str: str, cf_ranges) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in network for network in cf_ranges))

def resolve_client_ip(request: Request) -> str | None:
    cf_ranges = getattr(app.state, 'cf_ranges', _fallback_cf_networks())
    tcp_peer = request.client.host if request.client else None
    if tcp_peer and is_cloudflare_ip(tcp_peer, cf_ranges):
        cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
        if cf_ip:
            return cf_ip
        xff = request.headers.get('X-Forwarded-For', '').split(',')
        if xff and xff[0].strip():
            return xff[0].strip()
    return tcp_peer

def is_in_office_network(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr in ALLOWED_NETWORK
    except ValueError:
        return False

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = resolve_client_ip(request)
    if not client_ip or not is_in_office_network(client_ip):
        COUNTERS['errors'] += 1
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
