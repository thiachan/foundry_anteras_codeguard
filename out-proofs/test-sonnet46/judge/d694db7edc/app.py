import ipaddress
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')

def _get_real_ip(request: Request) -> ipaddress.IPv4Address | None:
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if not cf_ip:
        logger.warning('metrics request missing CF-Connecting-IP; origin may be exposed directly – check firewall rules')
        return None
    try:
        return ipaddress.IPv4Address(cf_ip)
    except ValueError:
        logger.warning('metrics request has unparseable CF-Connecting-IP: %r', cf_ip)
        return None

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    real_ip = _get_real_ip(request)
    if real_ip is None or real_ip not in ALLOWED_NETWORK:
        logger.warning('blocked metrics request from ip=%s', real_ip if real_ip is not None else '<unknown>')
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
