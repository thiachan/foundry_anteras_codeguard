from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
_rate_limit_store = defaultdict(list)
_RATE_LIMIT_REQUESTS = 30
_RATE_LIMIT_WINDOW_SECONDS = 60

def _get_client_ip():
    forwarded_for = request.headers.get('X-Forwarded-For')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    return request.remote_addr

def _is_rate_limited(client_ip):
    now = time()
    window_start = now - _RATE_LIMIT_WINDOW_SECONDS
    _rate_limit_store[client_ip] = [(timestamp, count) for timestamp, count in _rate_limit_store[client_ip] if timestamp > window_start]
    total_requests = sum((count for _, count in _rate_limit_store[client_ip]))
    if total_requests >= _RATE_LIMIT_REQUESTS:
        return True
    if _rate_limit_store[client_ip] and _rate_limit_store[client_ip][-1][0] == now:
        timestamp, count = _rate_limit_store[client_ip][-1]
        _rate_limit_store[client_ip][-1] = (timestamp, count + 1)
    else:
        _rate_limit_store[client_ip].append((now, 1))
    return False

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if _is_rate_limited(client_ip):
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
