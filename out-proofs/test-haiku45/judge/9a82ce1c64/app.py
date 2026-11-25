from fastapi import FastAPI, Request, HTTPException
import ipaddress
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
ALLOWED_NETWORKS = [ipaddress.ip_network('10.20.0.0/16')]
CLOUDFLARE_CLIENT_IP_HEADER = 'CF-Connecting-IP'

def is_ip_allowed(client_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(client_ip)
        return any((ip in network for network in ALLOWED_NETWORKS))
    except ValueError:
        return False

def get_client_ip(request: Request) -> str:
    if CLOUDFLARE_CLIENT_IP_HEADER in request.headers:
        return request.headers[CLOUDFLARE_CLIENT_IP_HEADER]
    return request.client.host if request.client else ''

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = get_client_ip(request)
    if not is_ip_allowed(client_ip):
        raise HTTPException(status_code=403, detail='Access denied')
    return COUNTERS
