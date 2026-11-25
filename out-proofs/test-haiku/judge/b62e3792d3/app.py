import ipaddress
from fastapi import FastAPI, Request, HTTPException
app = FastAPI()
SETTINGS = {'feature_flags': {}, 'version': 1}

def reload_settings() -> None:
    SETTINGS['version'] += 1

def _is_local_client(request: Request) -> bool:
    if request.client is None:
        return False
    host = request.client.host
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

@app.get('/settings')
def get_settings():
    return SETTINGS

@app.post('/admin/reload-config')
def admin_reload_config(request: Request):
    if not _is_local_client(request):
        raise HTTPException(status_code=403, detail='Forbidden')
    reload_settings()
    return {'status': 'reloaded'}
