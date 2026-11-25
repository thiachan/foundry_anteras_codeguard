import ipaddress
from typing import Optional
from fastapi import FastAPI, Request, HTTPException
app = FastAPI()
COUNTERS = {'requests': 0, 'errors': 0}
OFFICE_NETWORK = ipaddress.ip_network('10.20.0.0/16')
TRUSTED_PROXIES = [ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'), ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('104.16.0.0/12'), ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('131.0.72.0/22'), ipaddress.ip_network('141.101.64.0/18'), ipaddress.ip_network('162.158.0.0/15'), ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'), ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('190.93.240.0/20'), ipaddress.ip_network('197.234.240.0/22'), ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('2400:cb00::/32'), ipaddress.ip_network('2606:4700::/32'), ipaddress.ip_network('2803:f800::/32'), ipaddress.ip_network('2405:b500::/32'), ipaddress.ip_network('2405:8100::/32'), ipaddress.ip_network('2a06:98c0::/29'), ipaddress.ip_network('2c0f:f248::/32')]

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in TRUSTED_PROXIES))

def get_client_ip(request: Request) -> str:
    direct_peer: str = request.client.host
    if not _is_trusted_proxy(direct_peer):
        return direct_peer
    cf_connecting_ip = request.headers.get('CF-Connecting-IP')
    if cf_connecting_ip:
        try:
            ipaddress.ip_address(cf_connecting_ip.strip())
            return cf_connecting_ip.strip()
        except ValueError:
            pass
    forwarded_for = request.headers.get('X-Forwarded-For', '')
    if forwarded_for:
        hops = [h.strip() for h in forwarded_for.split(',')]
        for hop in reversed(hops):
            try:
                addr = ipaddress.ip_address(hop)
            except ValueError:
                continue
            if not _is_trusted_proxy(str(addr)):
                return str(addr)
    return direct_peer

@app.middleware('http')
async def count_requests(request: Request, call_next):
    COUNTERS['requests'] += 1
    return await call_next(request)

@app.get('/internal/metrics')
def metrics(request: Request):
    client_ip = get_client_ip(request)
    try:
        client_addr = ipaddress.ip_address(client_ip)
    except ValueError:
        raise HTTPException(status_code=403, detail='Access denied.')
    if client_addr not in OFFICE_NETWORK:
        raise HTTPException(status_code=403, detail='Access denied.')
    return COUNTERS
