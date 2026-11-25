from fastapi import FastAPI, Request, Response
import ipaddress
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
OFFICE_NETWORK = ipaddress.ip_network('10.20.0.0/16')

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

def is_ip_in_office_network(ip: str) -> bool:
    try:
        client_ip = ipaddress.ip_address(ip)
        return client_ip in OFFICE_NETWORK
    except ValueError:
        return False

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = request.headers.get('CF-Connecting-IP') or request.client.host
    if not is_ip_in_office_network(client_ip):
        return Response(status_code=403)
    return COUNTERS
