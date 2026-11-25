import ipaddress
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')
_CF_CONNECTING_IP_HEADER = 'cf-connecting-ip'

def _get_real_client_ip(request: Request) -> ipaddress.IPv4Address | None:
    raw = request.headers.get(_CF_CONNECTING_IP_HEADER, '').strip()
    if not raw:
        return None
    try:
        return ipaddress.IPv4Address(raw)
    except ValueError:
        return None

def _is_office_ip(ip: ipaddress.IPv4Address | None) -> bool:
    if ip is None:
        return False
    return ip in _ALLOWED_NETWORK

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = _get_real_client_ip(request)
    if not _is_office_ip(client_ip):
        raise HTTPException(status_code=403, detail='Forbidden')
    return COUNTERS
