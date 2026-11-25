import ipaddress
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
app = FastAPI()
logger = logging.getLogger('metrics')
ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')
COUNTERS = {'requests': 0, 'errors': 0}

def _get_real_client_ip(request: Request) -> str | None:
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    return cf_ip if cf_ip else None

def _is_office_ip(ip_str: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip_str) in ALLOWED_NETWORK
    except ValueError:
        return False

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = _get_real_client_ip(request)
    if client_ip is None:
        logger.warning('Blocked /internal/metrics request: CF-Connecting-IP header missing (possible direct-to-origin access from %s)', request.client.host if request.client else 'unknown')
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    if not _is_office_ip(client_ip):
        logger.warning('Blocked /internal/metrics request from non-office IP: %s', client_ip)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
