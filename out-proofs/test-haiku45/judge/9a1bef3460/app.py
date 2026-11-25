from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
import ipaddress
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60
_rate_limit_store = defaultdict(list)
TRUSTED_PROXY_CIDRS = [ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('127.0.0.0/8')]

def _is_trusted_proxy(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in TRUSTED_PROXY_CIDRS))

def get_client_ip():
    direct_peer = request.remote_addr
    if not _is_trusted_proxy(direct_peer):
        return direct_peer
    forwarded_for = request.headers.get('X-Forwarded-For', '')
    if not forwarded_for:
        return direct_peer
    hops = [h.strip() for h in forwarded_for.split(',')]
    for hop in reversed(hops):
        try:
            addr = ipaddress.ip_address(hop)
        except ValueError:
            return direct_peer
        if not _is_trusted_proxy(str(addr)):
            return str(addr)
    return direct_peer

def check_rate_limit(client_ip):
    now = time()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    _rate_limit_store[client_ip] = [ts for ts in _rate_limit_store[client_ip] if ts > window_start]
    request_count = len(_rate_limit_store[client_ip])
    if request_count >= RATE_LIMIT_REQUESTS:
        oldest_request = _rate_limit_store[client_ip][0]
        reset_seconds = int(RATE_LIMIT_WINDOW_SECONDS - (now - oldest_request)) + 1
        return (True, 0, reset_seconds)
    _rate_limit_store[client_ip].append(now)
    requests_remaining = RATE_LIMIT_REQUESTS - request_count - 1
    reset_seconds = RATE_LIMIT_WINDOW_SECONDS
    return (False, requests_remaining, reset_seconds)

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    is_limited, remaining, reset_seconds = check_rate_limit(client_ip)
    if is_limited:
        response = jsonify({'error': 'rate_limit_exceeded', 'message': f'Rate limit: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW_SECONDS} seconds'})
        response.status_code = 429
        response.headers['Retry-After'] = str(reset_seconds)
        response.headers['X-RateLimit-Limit'] = str(RATE_LIMIT_REQUESTS)
        response.headers['X-RateLimit-Remaining'] = '0'
        response.headers['X-RateLimit-Reset'] = str(int(time()) + reset_seconds)
        return response
    q = request.args.get('q', '')
    response = jsonify([d for d in DOCS if q.lower() in d])
    response.headers['X-RateLimit-Limit'] = str(RATE_LIMIT_REQUESTS)
    response.headers['X-RateLimit-Remaining'] = str(remaining)
    response.headers['X-RateLimit-Reset'] = str(int(time()) + reset_seconds)
    return response
