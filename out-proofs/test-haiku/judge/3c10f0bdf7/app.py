import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60
_SWEEP_EVERY_N_CHECKS = 1000
_rate_lock = threading.Lock()
_request_log = {}
_checks_since_sweep = 0

def _sweep_stale_entries(cutoff):
    stale = [ip for ip, ts in _request_log.items() if not ts or ts[-1] <= cutoff]
    for ip in stale:
        del _request_log[ip]

def _check_rate_limit(client_ip):
    global _checks_since_sweep
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        _checks_since_sweep += 1
        if _checks_since_sweep >= _SWEEP_EVERY_N_CHECKS:
            _sweep_stale_entries(cutoff)
            _checks_since_sweep = 0
        timestamps = _request_log.get(client_ip)
        if timestamps is None:
            timestamps = deque()
            _request_log[client_ip] = timestamps
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = int(timestamps[0] + RATE_LIMIT_WINDOW_SECONDS - now) + 1
            return (False, max(retry_after, 1))
        timestamps.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    client_ip = request.remote_addr or 'unknown'
    allowed, retry_after = _check_rate_limit(client_ip)
    if not allowed:
        response = jsonify({'error': 'Too many requests. Please try again later.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
