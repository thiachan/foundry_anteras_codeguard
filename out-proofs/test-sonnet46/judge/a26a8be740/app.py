import ipaddress
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rl_store: dict[str, deque] = {}
_rl_lock = threading.Lock()
_PRUNE_INTERVAL = 120
_last_prune = time.monotonic()

def _prune_stale_entries(now: float) -> None:
    cutoff = now - RATE_LIMIT_WINDOW
    stale = [ip for ip, dq in _rl_store.items() if not dq or dq[-1] < cutoff]
    for ip in stale:
        del _rl_store[ip]

def _get_real_client_ip() -> str | None:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        candidate = xff.split(',')[0].strip()
        try:
            validated = str(ipaddress.ip_address(candidate))
            return validated
        except ValueError:
            pass
    return request.remote_addr

def _is_rate_limited(ip: str) -> bool:
    global _last_prune
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with _rl_lock:
        if now - _last_prune >= _PRUNE_INTERVAL:
            _prune_stale_entries(now)
            _last_prune = now
        dq = _rl_store.setdefault(ip, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_REQUESTS:
            return True
        dq.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_real_client_ip()
    if client_ip and _is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
