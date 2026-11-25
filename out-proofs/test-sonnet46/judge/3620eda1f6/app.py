import ipaddress
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.ip_network('10.20.0.0/16')
CF_CONNECTING_IP_HEADER = 'CF-Connecting-IP'

def _get_real_client_ip(request: Request) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    raw = request.headers.get(CF_CONNECTING_IP_HEADER)
    if not raw:
        return None
    try:
        return ipaddress.ip_address(raw.strip())
    except ValueError:
        return None

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = _get_real_client_ip(request)
    if client_ip is None or client_ip not in ALLOWED_NETWORK:
        return JSONResponse(status_code=403, content={'detail': 'Forbidden: access restricted to the office network.'})
    return COUNTERS
