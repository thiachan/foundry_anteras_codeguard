import time
import threading
from collections import defaultdict
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rate_limit_store: dict[str, list[float]] = defaultdict(list)
_rate_limit_lock = threading.Lock()

def get_real_client_ip() -> str:
    xff = request.headers.get('X-Forwarded-For')
    if xff:
        last_ip = xff.split(',')[-1].strip()
        if last_ip:
            return last_ip
    return request.remote_addr or 'unknown'

def is_rate_limited(ip: str) -> bool:
    now = time.monotonic()
    window_start = now - RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        timestamps = _rate_limit_store[ip]
        _rate_limit_store[ip] = [t for t in timestamps if t > window_start]
        if len(_rate_limit_store[ip]) >= RATE_LIMIT_REQUESTS:
            return True
        _rate_limit_store[ip].append(now)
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
