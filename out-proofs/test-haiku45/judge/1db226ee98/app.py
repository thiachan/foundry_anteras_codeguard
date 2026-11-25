from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import ipaddress
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORK = ipaddress.ip_network('10.20.0.0/16')

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

def is_ip_allowed(ip_str: str) -> bool:
    try:
        client_ip = ipaddress.ip_address(ip_str)
        return client_ip in ALLOWED_NETWORK
    except ValueError:
        return False

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = request.headers.get('CF-Connecting-IP') or request.client.host
    if not is_ip_allowed(client_ip):
        return JSONResponse(status_code=403, content={'error': 'Forbidden'})
    return COUNTERS
