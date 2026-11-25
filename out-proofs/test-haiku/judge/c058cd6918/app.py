import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT = 30
RATE_WINDOW = 60.0
_hits = {}
_hits_lock = threading.Lock()
_SWEEP_EVERY = 1000
_request_count = 0

def _sweep(now):
    cutoff = now - RATE_WINDOW
    stale = [ip for ip, q in _hits.items() if not q or q[-1] <= cutoff]
    for ip in stale:
        del _hits[ip]

def _check_rate_limit(ip):
    global _request_count
    now = time.monotonic()
    cutoff = now - RATE_WINDOW
    with _hits_lock:
        _request_count += 1
        if _request_count % _SWEEP_EVERY == 0:
            _sweep(now)
        timestamps = _hits.setdefault(ip, deque())
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT:
            retry_after = max(1, int(timestamps[0] + RATE_WINDOW - now) + 1)
            return (False, retry_after)
        timestamps.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    allowed, retry_after = _check_rate_limit(request.remote_addr or 'unknown')
    if not allowed:
        response = jsonify({'error': 'rate limit exceeded'})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
