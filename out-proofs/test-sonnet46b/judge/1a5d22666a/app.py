import ipaddress
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
logger = logging.getLogger(__name__)
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.IPv4Network('10.20.0.0/16')

def _get_real_client_ip(request: Request) -> ipaddress.IPv4Address | None:
    cf_ip = request.headers.get('CF-Connecting-IP', '').strip()
    if cf_ip:
        try:
            return ipaddress.IPv4Address(cf_ip)
        except ValueError:
            logger.warning('Unparseable CF-Connecting-IP header: %r', cf_ip)
            return None
    logger.warning('CF-Connecting-IP header missing – request likely bypassed Cloudflare. Denying access to protected endpoint.')
    return None

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
async def metrics(request: Request):
    client_ip = _get_real_client_ip(request)
    if client_ip is None or client_ip not in ALLOWED_NETWORK:
        logger.warning('Access denied to /internal/metrics for IP %s', client_ip)
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
