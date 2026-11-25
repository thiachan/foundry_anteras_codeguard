import ipaddress
import logging
from fastapi import FastAPI, Request, HTTPException
app = FastAPI()
logger = logging.getLogger(__name__)
SETTINGS = {'feature_flags': {}, 'version': 1}
PROXY_HEADERS = ('x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'forwarded')

def reload_settings() -> None:
    SETTINGS['version'] += 1

def _is_loopback(host):
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback

@app.get('/settings')
def get_settings():
    return SETTINGS

@app.post('/admin/reload-config')
def admin_reload_config(request: Request):
    peer = request.client.host if request.client else None
    if not _is_loopback(peer) or any((h in request.headers for h in PROXY_HEADERS)):
        logger.warning('Denied admin reload: peer=%s path=%s', peer, request.url.path)
        raise HTTPException(status_code=403, detail='Forbidden')
    reload_settings()
    logger.info('Settings reloaded via admin endpoint: peer=%s', peer)
    return {'status': 'reloaded'}
