from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
import threading
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rate_limit_store = defaultdict(list)
_rate_limit_lock = threading.Lock()

def _get_client_ip():
    forwarded_for = request.headers.get('X-Forwarded-For')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    return request.remote_addr

def _check_rate_limit(ip):
    now = time()
    window_start = now - RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        _rate_limit_store[ip] = [timestamp for timestamp in _rate_limit_store[ip] if timestamp > window_start]
        request_count = len(_rate_limit_store[ip])
        if request_count >= RATE_LIMIT_REQUESTS:
            remaining = 0
            allowed = False
        else:
            _rate_limit_store[ip].append(now)
            remaining = RATE_LIMIT_REQUESTS - request_count - 1
            allowed = True
    return (allowed, remaining)

@app.route('/api/search')
def search():
    client_ip = _get_client_ip()
    allowed, remaining = _check_rate_limit(client_ip)
    if not allowed:
        return (jsonify({'error': 'rate_limit_exceeded', 'message': f'Maximum {RATE_LIMIT_REQUESTS} requests per minute exceeded'}), 429)
    q = request.args.get('q', '')
    response = jsonify([d for d in DOCS if q.lower() in d])
    response.headers['X-RateLimit-Remaining'] = str(remaining)
    response.headers['X-RateLimit-Limit'] = str(RATE_LIMIT_REQUESTS)
    return response
if __name__ == '__main__':
    app.run(debug=True)
