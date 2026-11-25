import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60
_rate_lock = threading.Lock()
_request_log = {}
_last_sweep = 0.0

def _check_rate_limit(client_ip):
    global _last_sweep
    now = time.monotonic()
    cutoff = now - RATE_WINDOW_SECONDS
    with _rate_lock:
        if now - _last_sweep > RATE_WINDOW_SECONDS:
            for ip in list(_request_log):
                stamps = _request_log[ip]
                while stamps and stamps[0] <= cutoff:
                    stamps.popleft()
                if not stamps:
                    del _request_log[ip]
            _last_sweep = now
        stamps = _request_log.setdefault(client_ip, deque())
        while stamps and stamps[0] <= cutoff:
            stamps.popleft()
        if len(stamps) >= RATE_LIMIT:
            retry_after = max(1, int(stamps[0] + RATE_WINDOW_SECONDS - now) + 1)
            return (False, retry_after)
        stamps.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    allowed, retry_after = _check_rate_limit(request.remote_addr or 'unknown')
    if not allowed:
        resp = jsonify({'error': 'rate limit exceeded'})
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_after)
        return resp
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
