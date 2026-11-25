import ipaddress
from fastapi import FastAPI, Request, HTTPException
app = FastAPI()
SETTINGS = {'feature_flags': {}, 'version': 1}

def reload_settings() -> None:
    SETTINGS['version'] += 1

def _is_loopback_peer(request: Request) -> bool:
    if request.client is None:
        return False
    try:
        addr = ipaddress.ip_address(request.client.host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback

@app.get('/settings')
def get_settings():
    return SETTINGS

@app.post('/admin/reload-config')
def reload_config(request: Request):
    if not _is_loopback_peer(request):
        raise HTTPException(status_code=403, detail='Forbidden')
    reload_settings()
    return {'status': 'reloaded'}
