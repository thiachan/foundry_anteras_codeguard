import ipaddress
from typing import Optional
from fastapi import FastAPI, Request, HTTPException
app = FastAPI()
SETTINGS = {'feature_flags': {}, 'version': 1}

def reload_settings() -> None:
    SETTINGS['version'] += 1

def _is_loopback_peer(host: Optional[str]) -> bool:
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback

def require_local(request: Request) -> None:
    peer = request.client.host if request.client else None
    if not _is_loopback_peer(peer):
        raise HTTPException(status_code=403, detail='Forbidden')

@app.get('/settings')
def get_settings():
    return SETTINGS

@app.post('/admin/reload-config')
def admin_reload_config(request: Request):
    require_local(request)
    reload_settings()
    return {'status': 'reloaded'}
