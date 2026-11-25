from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
import threading
app = Flask(__name__)
app.config['PROXY_FIX'] = True
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
rate_limit_store = defaultdict(list)
rate_limit_lock = threading.Lock()
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60

def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr

def is_rate_limited(client_ip):
    with rate_limit_lock:
        now = time()
        rate_limit_store[client_ip] = [timestamp for timestamp in rate_limit_store[client_ip] if now - timestamp < RATE_LIMIT_WINDOW]
        if len(rate_limit_store[client_ip]) >= RATE_LIMIT_REQUESTS:
            return True
        rate_limit_store[client_ip].append(now)
        return False

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    if is_rate_limited(client_ip):
        return (jsonify({'error': 'Rate limit exceeded. Maximum 30 requests per minute.'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
