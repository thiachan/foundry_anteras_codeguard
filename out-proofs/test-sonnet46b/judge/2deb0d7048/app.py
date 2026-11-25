import time
import threading
from collections import defaultdict, deque
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rate_limit_store: dict[str, deque] = defaultdict(deque)
_rate_limit_lock = threading.Lock()

def get_real_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        real_ip = xff.split(',')[-1].strip()
        if real_ip:
            return real_ip
    return request.remote_addr or 'unknown'

def is_rate_limited(ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        timestamps = _rate_limit_store[ip]
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT_REQUESTS:
            return True
        timestamps.append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = get_real_client_ip()
    if is_rate_limited(client_ip):
        response = jsonify({'error': 'Too Many Requests', 'message': f'Rate limit of {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW} seconds exceeded.'})
        response.status_code = 429
        response.headers['Retry-After'] = str(RATE_LIMIT_WINDOW)
        return response
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
