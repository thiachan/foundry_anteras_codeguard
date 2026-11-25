import ipaddress
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
_ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')
_CF_CONNECTING_IP_HEADER = 'CF-Connecting-IP'
logger = logging.getLogger(__name__)

def _get_client_ip(request: Request) -> ipaddress.IPv4Address | None:
    raw = request.headers.get(_CF_CONNECTING_IP_HEADER, '').strip()
    if not raw:
        return None
    try:
        return ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError:
        logger.warning('Unparseable CF-Connecting-IP header value received.')
        return None

def _is_office_ip(ip: ipaddress.IPv4Address | None) -> bool:
    return ip is not None and ip in _ALLOWED_NETWORK

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.middleware('http')
async def restrict_internal_endpoints(request: Request, call_next):
    if request.url.path.startswith('/internal/'):
        client_ip = _get_client_ip(request)
        if not _is_office_ip(client_ip):
            logger.warning('Access denied to %s from ip=%s', request.url.path, request.headers.get(_CF_CONNECTING_IP_HEADER, '<absent>'))
            COUNTERS['errors'] += 1
            return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return await call_next(request)

@app.get('/internal/metrics')
def metrics():
    return COUNTERS
