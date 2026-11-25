import time
import threading
from collections import defaultdict
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60
_rate_limit_store: dict[str, list[float]] = defaultdict(list)
_rate_limit_lock = threading.Lock()

def _get_real_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        last_entry = xff.split(',')[-1].strip()
        if last_entry:
            return last_entry
    return request.remote_addr or 'unknown'

def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        timestamps = _rate_limit_store[client_ip]
        timestamps[:] = [t for t in timestamps if t > window_start]
        if len(timestamps) >= RATE_LIMIT_REQUESTS:
            return True
        timestamps.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_real_client_ip()
    if _is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests', 'message': 'Rate limit exceeded. Maximum 30 requests per minute.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW_SECONDS)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
