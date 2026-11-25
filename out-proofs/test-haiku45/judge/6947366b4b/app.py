from flask import Flask, request, jsonify
from collections import defaultdict
from time import time
import ipaddress
app = Flask(__name__)
DOCS = ['alpha', 'beta', 'gamma', 'delta']
RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60
_rate_limit_store = defaultdict(list)
TRUSTED_PROXY_CIDRS = [ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16'), ipaddress.ip_network('127.0.0.0/8')]

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any((addr in cidr for cidr in TRUSTED_PROXY_CIDRS))

def get_client_ip() -> str:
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

def _check_rate_limit(client_ip: str) -> bool:
    now = time()
    cutoff = now - RATE_LIMIT_WINDOW
    _rate_limit_store[client_ip] = [ts for ts in _rate_limit_store[client_ip] if ts > cutoff]
    if len(_rate_limit_store[client_ip]) >= RATE_LIMIT_REQUESTS:
        return False
    _rate_limit_store[client_ip].append(now)
    return True

@app.route('/api/search')
def search():
    client_ip = get_client_ip()
    if not _check_rate_limit(client_ip):
        return (jsonify({'error': 'Rate limit exceeded'}), 429)
    q = request.args.get('q', '')
    return jsonify([d for d in DOCS if q.lower() in d])
