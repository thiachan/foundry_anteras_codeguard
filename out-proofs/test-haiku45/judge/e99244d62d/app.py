from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
rate_limit_store = defaultdict(list)
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60

def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr

def is_rate_limited(client_ip):
    now = time()
    rate_limit_store[client_ip] = [ts for ts in rate_limit_store[client_ip] if now - ts < RATE_LIMIT_WINDOW]
    request_count = len(rate_limit_store[client_ip])
    if request_count >= RATE_LIMIT_REQUESTS:
        return (True, 0)
    rate_limit_store[client_ip].append(now)
    return (False, RATE_LIMIT_REQUESTS - request_count - 1)

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    is_limited, remaining = is_rate_limited(client_ip)
    if is_limited:
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    response = jsonify([d for d in DOCS if q.lower() in d])
    response.headers['X-RateLimit-Remaining'] = str(remaining)
    return response
