from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import ipaddress
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORKS = [ipaddress.ip_network('10.20.0.0/16')]

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

def is_ip_allowed(client_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(client_ip)
        return any((ip in network for network in ALLOWED_NETWORKS))
    except ValueError:
        return False

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = request.headers.get('CF-Connecting-IP') or request.headers.get('X-Forwarded-For', '').split(',')[0].strip() or request.client.host
    if not is_ip_allowed(client_ip):
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
