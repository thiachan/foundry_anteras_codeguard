import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
CLEANUP_INTERVAL = 120
_rate_limit_store: dict[str, deque] = {}
_rate_limit_lock = threading.Lock()
_last_cleanup = time.monotonic()

def _cleanup_stale_entries(now: float) -> None:
    cutoff = now - RATE_LIMIT_WINDOW
    stale_ips = [ip for ip, timestamps in _rate_limit_store.items() if not timestamps or timestamps[-1] < cutoff]
    for ip in stale_ips:
        del _rate_limit_store[ip]

def is_rate_limited(client_ip: str) -> bool:
    global _last_cleanup
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        if now - _last_cleanup >= CLEANUP_INTERVAL:
            _cleanup_stale_entries(now)
            _last_cleanup = now
        timestamps = _rate_limit_store.setdefault(client_ip, deque())
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT_REQUESTS:
            return True
        timestamps.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = request.remote_addr
    if is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests', 'message': f'Rate limit exceeded: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW} seconds.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
