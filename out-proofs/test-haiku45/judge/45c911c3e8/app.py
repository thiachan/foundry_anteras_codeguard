import time
from collections import defaultdict
from flask import Flask, request, jsonify
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
_rate_limit_store = defaultdict(list)
_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX_REQUESTS = 30

def _get_client_ip() -> str:
    forwarded_for = request.headers.get('X-Forwarded-For')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    return request.remote_addr

def _check_rate_limit(client_ip: str) -> bool:
    current_time = time.time()
    cutoff_time = current_time - _RATE_LIMIT_WINDOW
    _rate_limit_store[client_ip] = [ts for ts in _rate_limit_store[client_ip] if ts > cutoff_time]
    if len(_rate_limit_store[client_ip]) >= _RATE_LIMIT_MAX_REQUESTS:
        return False
    _rate_limit_store[client_ip].append(current_time)
    return True

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    if not _check_rate_limit(client_ip):
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
