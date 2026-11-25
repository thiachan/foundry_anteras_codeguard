import threading
import time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT = 30
WINDOW_SECONDS = 60
_hits = {}
_hits_lock = threading.Lock()
_last_sweep = 0.0

def _check_rate_limit(ip):
    global _last_sweep
    now = time.monotonic()
    cutoff = now - WINDOW_SECONDS
    with _hits_lock:
        if now - _last_sweep > WINDOW_SECONDS:
            for key in list(_hits):
                dq = _hits[key]
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                if not dq:
                    del _hits[key]
            _last_sweep = now
        dq = _hits.setdefault(ip, deque())
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= RATE_LIMIT:
            retry_after = max(1, int(dq[0] + WINDOW_SECONDS - now) + 1)
            return (False, retry_after)
        dq.append(now)
        return (True, 0)

@app.route('/api/search')
def search():
    allowed, retry_after = _check_rate_limit(request.remote_addr)
    if not allowed:
        response = jsonify(error='rate limit exceeded', retry_after=retry_after)
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
