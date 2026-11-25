from fastapi import FastAPI, Request, Response
import ipaddress
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
OFFICE_NETWORK = ipaddress.ip_network('10.20.0.0/16')

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

def is_office_network(request: Request) -> bool:
    client_ip_str = request.headers.get('cf-connecting-ip')
    if not client_ip_str:
        return False
    try:
        client_ip = ipaddress.ip_address(client_ip_str)
        return client_ip in OFFICE_NETWORK
    except ValueError:
        return False

@app.get('/internal/metrics')
def metrics(request: Request):
    if not is_office_network(request):
        return Response(status_code=403)
    return COUNTERS
