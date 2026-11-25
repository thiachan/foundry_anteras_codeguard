from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
from threading import Lock
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_request_times = defaultdict(list)
_rate_limit_lock = Lock()

def _get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr

def _is_rate_limited(client_ip):
    with _rate_limit_lock:
        now = time()
        window_start = now - RATE_LIMIT_WINDOW
        _request_times[client_ip] = [ts for ts in _request_times[client_ip] if ts > window_start]
        if len(_request_times[client_ip]) >= RATE_LIMIT_REQUESTS:
            return True
        _request_times[client_ip].append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
