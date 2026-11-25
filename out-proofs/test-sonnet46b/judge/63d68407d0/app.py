import ipaddress
import logging
from typing import Optional
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger('metrics')
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')

def _get_real_ip(request: Request) -> Optional[ipaddress.IPv4Address]:
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if cf_ip:
        raw = cf_ip
    else:
        xff = request.headers.get('X-Forwarded-For', '').strip()
        raw = xff.split(',')[0].strip() if xff else ''
    if not raw and request.client:
        raw = request.client.host
    if not raw:
        return None
    try:
        return ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError:
        logger.warning('Could not parse IP address: %r', raw)
        return None

def _is_office_ip(request: Request) -> bool:
    ip = _get_real_ip(request)
    if ip is None:
        return False
    return ip in ALLOWED_NETWORK

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    if not _is_office_ip(request):
        client_ip = _get_real_ip(request)
        logger.warning('Blocked request to /internal/metrics from %s', client_ip)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
