from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
request_history = defaultdict(list)

def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr

def check_rate_limit(ip):
    current_time = time()
    request_history[ip] = [ts for ts in request_history[ip] if current_time - ts < RATE_LIMIT_WINDOW]
    if len(request_history[ip]) >= RATE_LIMIT_REQUESTS:
        return False
    request_history[ip].append(current_time)
    return True

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    if not check_rate_limit(client_ip):
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
