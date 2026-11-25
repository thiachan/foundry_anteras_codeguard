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

def is_client_in_allowed_network(request: Request) -> bool:
    client_ip_str = request.headers.get('CF-Connecting-IP')
    if not client_ip_str:
        client_ip_str = request.client.host if request.client else None
    if not client_ip_str:
        return False
    try:
        client_ip = ipaddress.ip_address(client_ip_str)
        return any((client_ip in network for network in ALLOWED_NETWORKS))
    except ValueError:
        return False

@app.get('/internal/metrics')
def metrics(request: Request):
    if not is_client_in_allowed_network(request):
        return JSONResponse(status_code=403, content={'detail': 'Forbidden'})
    return COUNTERS
