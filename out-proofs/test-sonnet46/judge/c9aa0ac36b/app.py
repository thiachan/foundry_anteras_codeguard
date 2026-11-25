import threading
import time
from collections import deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_request_log: dict[str, deque] = {}
_lock = threading.Lock()
_last_cleanup = time.monotonic()
_CLEANUP_INTERVAL = 120

def _get_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        last_entry = xff.split(',')[-1].strip()
        if last_entry:
            return last_entry
    return request.remote_addr or 'unknown'

def _is_rate_limited(ip: str) -> bool:
    global _last_cleanup
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with _lock:
        if now - _last_cleanup >= _CLEANUP_INTERVAL:
            stale = [k for k, timestamps in _request_log.items() if not timestamps or timestamps[-1] < cutoff]
            for k in stale:
                del _request_log[k]
            _last_cleanup = now
        if ip not in _request_log:
            _request_log[ip] = deque()
        window = _request_log[ip]
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= RATE_LIMIT_REQUESTS:
            return True
        window.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests', 'message': f'Rate limit of {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW} seconds exceeded.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
