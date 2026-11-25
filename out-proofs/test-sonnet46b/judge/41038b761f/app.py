import ipaddress
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_CLIENT_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')
CLOUDFLARE_IPV4_RANGES: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network(cidr) for cidr in ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22']]

def _parse_ipv4(addr: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(addr)
    except ValueError:
        return None

def _connection_is_from_cloudflare(connecting_host: str) -> bool:
    ip = _parse_ipv4(connecting_host)
    if ip is None:
        return False
    return any((ip in cidr for cidr in CLOUDFLARE_IPV4_RANGES))

def _real_client_ip(request: Request) -> ipaddress.IPv4Address | None:
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    return _parse_ipv4(cf_ip)

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    peer_host: str = request.client.host if request.client else ''
    if not _connection_is_from_cloudflare(peer_host):
        COUNTERS['errors'] += 1
        raise HTTPException(status_code=403, detail='Forbidden')
    client_ip = _real_client_ip(request)
    if client_ip is None or client_ip not in ALLOWED_CLIENT_NETWORK:
        COUNTERS['errors'] += 1
        raise HTTPException(status_code=403, detail='Forbidden')
    return COUNTERS
