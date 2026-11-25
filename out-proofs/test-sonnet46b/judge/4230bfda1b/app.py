import collections
import threading
import time
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rate_limit_store: dict[str, collections.deque] = {}
_rate_limit_lock = threading.Lock()

def _get_real_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        parts = [p.strip() for p in xff.split(',')]
        return parts[-1]
    return request.remote_addr or 'unknown'

def _is_rate_limited(ip: str) -> tuple[bool, int]:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        window = _rate_limit_store.setdefault(ip, collections.deque())
        while window and window[0] <= cutoff:
            window.popleft()
        if len(window) >= RATE_LIMIT_REQUESTS:
            retry_after = int(window[0] - cutoff) + 1
            return (True, retry_after)
        window.append(now)
        return (False, 0)

@app.route('/api/search')
def search():
    client_ip = _get_real_client_ip()
    limited, retry_after = _is_rate_limited(client_ip)
    if limited:
        response = jsonify({'error': 'Too Many Requests', 'retry_after': retry_after})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
