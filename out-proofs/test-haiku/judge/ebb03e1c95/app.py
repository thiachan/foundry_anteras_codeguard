import math
import os
import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
try:
    TRUSTED_PROXY_HOPS = max(0, int(os.environ.get('TRUSTED_PROXY_HOPS', '1')))
except ValueError:
    TRUSTED_PROXY_HOPS = 1
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60.0
_hits: dict[str, deque] = {}
_lock = threading.Lock()
_last_sweep = 0.0

def _check_rate_limit(client_ip: str) -> tuple[bool, int]:
    global _last_sweep
    now = time.monotonic()
    cutoff = now - RATE_WINDOW_SECONDS
    with _lock:
        if now - _last_sweep >= RATE_WINDOW_SECONDS:
            idle = [ip for ip, hits in _hits.items() if not hits or hits[-1] <= cutoff]
            for ip in idle:
                del _hits[ip]
            _last_sweep = now
        hits = _hits.get(client_ip)
        if hits is None:
            hits = deque()
            _hits[client_ip] = hits
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= RATE_LIMIT:
            retry_after = RATE_WINDOW_SECONDS - (now - hits[0])
            return (False, max(1, math.ceil(retry_after)))
        hits.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    allowed, retry_after = _check_rate_limit(request.remote_addr or 'unknown')
    if not allowed:
        return (jsonify({'error': 'rate limit exceeded'}), 429, {'Retry-After': str(retry_after)})
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
